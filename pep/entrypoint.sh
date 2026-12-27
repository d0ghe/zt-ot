#!/bin/sh
# Starts a PEP in a container: first the conduit and the tunnel, as root, then the agent,
# as its own user and without any capability. If the firewall cannot be put in place, the
# agent does not start.
#
#   STATION_NET   network of the station, to find STATION_IF if that is not set
#   WG_CONF    WireGuard configuration, whose PreUp applies iptables.sh
#
# The rest of the environment is for iptables.sh and for the agent.

set -eu

if [ -z "${STATION_IF:-}" ]; then
    STATION_IF=$(ip -o -4 address show to "${STATION_NET:?must be set if STATION_IF is not}" | awk '{ print $2; exit }')
    export STATION_IF
fi

wg-quick up "${WG_CONF:-/etc/zt-ot/wg0.conf}"

exec setpriv --reuid ztpep --regid ztpep --clear-groups --inh-caps=-all --bounding-set=-all --no-new-privs \
    python -m pep.agent
