#!/bin/sh
# Conduit between the field and one station, for the host that runs the PEP agent.
#
#   iptables.sh print    show the rules without touching anything
#   iptables.sh apply    install or replace the rules in one step
#   iptables.sh remove   take the rules out again
#
# Nothing is ever routed into the station. Clients reach the agent, and only the agent's own
# user can open connections to the PLCs, and only to the listed ones. Everything else that
# touches the tunnel or the station is logged and dropped. Rules for other traffic on this
# host, such as SSH, are left alone.
#
# Applying replaces the rules atomically and accepts established connections first, so
# running PLC sessions are not interrupted.
#
# Settings come from the environment, or from the file named by CONDUIT_ENV:
#
#   STATION_IF      interface on the station network                      required
#   PLCS         PLCs behind this PEP, "address:port address:port"  required
#   FRONT_NET    network of the front addresses this PEP holds      required
#   PDP_IP       address the PDP sends kills from                   required
#   WG_IF        WireGuard interface                                wg0
#   WG_PORT      WireGuard UDP port                                 51820
#   FIELD_NET    addresses of the tablets inside the tunnel         10.20.0.0/24
#   CLIENT_NETS  other networks with clients, "net net"             none
#   AGENT_USER   user the agent runs as                             ztpep
#   API_PORT     port of the agent's client API                     8443
#   KILL_PORT    port of the agent's kill listener                  9443

set -eu

CONDUIT_ENV=${CONDUIT_ENV:-/etc/zt-ot/conduit.env}
if [ -r "$CONDUIT_ENV" ]; then
    . "$CONDUIT_ENV"
fi

WG_IF=${WG_IF:-wg0}
WG_PORT=${WG_PORT:-51820}
FIELD_NET=${FIELD_NET:-10.20.0.0/24}
CLIENT_NETS=${CLIENT_NETS:-}
AGENT_USER=${AGENT_USER:-ztpep}
API_PORT=${API_PORT:-8443}
KILL_PORT=${KILL_PORT:-9443}

require_settings() {
    : "${STATION_IF:?must name the interface on the station network}"
    : "${PLCS:?must list the PLCs as address:port}"
    : "${FRONT_NET:?must be the network of the front addresses}"
    : "${PDP_IP:?must be the address of the PDP}"
    case $AGENT_USER in
        *[!0-9]*) AGENT_UID=$(id -u "$AGENT_USER") ;;
        *) AGENT_UID=$AGENT_USER ;;
    esac
    for plc in $PLCS; do
        case $plc in
            *.*.*.*:[0-9]*) ;;
            *) echo "PLCS: expected address:port, got $plc" >&2; exit 2 ;;
        esac
    done
}

plc_ports() {
    for plc in $PLCS; do echo "${plc##*:}"; done | sort -nu | paste -sd, -
}

# A client may reach the API and the front addresses, nothing else.
client_rules() {
    echo "-A ZT-IN $1 -p tcp --dport $API_PORT -j ACCEPT"
    echo "-A ZT-IN $1 -d $FRONT_NET -p tcp -m multiport --dports $PORTS -j ACCEPT"
}

rules_v4() {
    PORTS=$(plc_ports)
    echo "*filter"
    echo ":ZT-IN - [0:0]"
    echo ":ZT-OUT - [0:0]"
    echo ":ZT-FWD - [0:0]"
    echo ":ZT-DROP - [0:0]"

    echo "-A ZT-DROP -m limit --limit 10/minute --limit-burst 20 -j LOG --log-prefix \"zt-ot drop: \""
    echo "-A ZT-DROP -j DROP"

    echo "-A ZT-IN -i lo -j ACCEPT"
    # The agent identifies tablets by address, so those must only come out of the tunnel,
    # even on connections that already exist.
    echo "-A ZT-IN ! -i $WG_IF -s $FIELD_NET -j ZT-DROP"
    echo "-A ZT-IN -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
    client_rules "-i $WG_IF -s $FIELD_NET"
    echo "-A ZT-IN -i $WG_IF -j ZT-DROP"
    # PLCs answer. They never start a conversation.
    echo "-A ZT-IN -i $STATION_IF -j ZT-DROP"
    for net in $CLIENT_NETS; do client_rules "-s $net"; done
    echo "-A ZT-IN -s $PDP_IP -p tcp --dport $KILL_PORT -j ACCEPT"
    echo "-A ZT-IN -p udp --dport $WG_PORT -j ACCEPT"
    echo "-A ZT-IN -p tcp -m multiport --dports $PORTS,$API_PORT,$KILL_PORT -j ZT-DROP"

    echo "-A ZT-OUT -o $STATION_IF -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
    for plc in $PLCS; do
        echo "-A ZT-OUT -o $STATION_IF -d ${plc%:*} -p tcp --dport ${plc##*:}" \
            "-m owner --uid-owner $AGENT_UID -j ACCEPT"
    done
    echo "-A ZT-OUT -o $STATION_IF -j ZT-DROP"

    forward_rules
    hooks "$1"
    echo "COMMIT"
}

# There is no IPv6 in the conduit.
rules_v6() {
    echo "*filter"
    echo ":ZT-IN - [0:0]"
    echo ":ZT-OUT - [0:0]"
    echo ":ZT-FWD - [0:0]"
    echo ":ZT-DROP - [0:0]"
    echo "-A ZT-DROP -j DROP"
    echo "-A ZT-IN -i $WG_IF -j ZT-DROP"
    echo "-A ZT-IN -i $STATION_IF -j ZT-DROP"
    echo "-A ZT-OUT -o $STATION_IF -j ZT-DROP"
    forward_rules
    hooks "$1"
    echo "COMMIT"
}

forward_rules() {
    for interface in "$WG_IF" "$STATION_IF"; do
        echo "-A ZT-FWD -i $interface -j ZT-DROP"
        echo "-A ZT-FWD -o $interface -j ZT-DROP"
    done
}

# Put our chains first, moving them there if something was inserted above them since.
hooks() {
    for pair in INPUT:ZT-IN OUTPUT:ZT-OUT FORWARD:ZT-FWD; do
        if [ "$1" != none ] && "$1" -C "${pair%:*}" -j "${pair#*:}" 2>/dev/null; then
            echo "-D ${pair%:*} -j ${pair#*:}"
        fi
        echo "-I ${pair%:*} 1 -j ${pair#*:}"
    done
}

has_ipv6() {
    [ -e /proc/net/if_inet6 ]
}

apply() {
    # Generated completely before anything is changed, so a mistake above changes nothing.
    v4=$(rules_v4 iptables)
    v6=$(rules_v6 ip6tables)
    if has_ipv6; then
        printf '%s\n' "$v6" | ip6tables-restore --noflush
    fi
    printf '%s\n' "$v4" | iptables-restore --noflush
}

remove() {
    for command in iptables ip6tables; do
        if [ "$command" = ip6tables ] && ! has_ipv6; then continue; fi
        for pair in INPUT:ZT-IN OUTPUT:ZT-OUT FORWARD:ZT-FWD; do
            while "$command" -D "${pair%:*}" -j "${pair#*:}" 2>/dev/null; do :; done
        done
        for chain in ZT-IN ZT-OUT ZT-FWD ZT-DROP; do
            "$command" -F "$chain" 2>/dev/null || true
        done
        for chain in ZT-IN ZT-OUT ZT-FWD ZT-DROP; do
            "$command" -X "$chain" 2>/dev/null || true
        done
    done
}

case ${1:-} in
    print)
        require_settings
        rules_v4 none
        rules_v6 none
        ;;
    apply)
        require_settings
        apply
        ;;
    remove)
        remove
        ;;
    *)
        echo "usage: $0 print|apply|remove" >&2
        exit 2
        ;;
esac
