# Architecture

zt-ot decides who may operate the equipment of a substation or a power plant, when, from where
and what for, and enforces it in the network in front of that equipment. It is made for devices
that speak IEC 60870-5-104, Modbus or S7 and have no login, no encryption and no log of their
own, and for crews who reach them from tablets over a mobile network that comes and goes.

These documents and the code say **PLC** for all such devices: the RTU of a feeder, a protection
relay, a turbine governor, an inverter. A **station** is one site behind one PEP. The lab has
three: a 110/20 kV substation, a hydro plant and a solar park with a battery.

Two other documents belong to this one:

- [THREAT-BOUNDARY.md](THREAT-BOUNDARY.md): what is protected, what is not, and why the last
  stretch to the PLC is a zone boundary
- [FIELD-ACCESS.md](FIELD-ACCESS.md): tablets, shifts, approvals, the offline rule and the
  rollout

## The parts

```
   office network                control network
  +----------------+            +---------------------------+
  | administrators |---HTTPS--->|  PDP                      |
  | approvers      |            |  decides, logs, issues    |
  +----------------+            |  operator certificates    |
                                +---------------------------+
                                   ^ decisions      | kills
                                   | mTLS           | mTLS
   mobile network                  |                v
  +----------------+            +---------------------------+           +------------+
  | field tablets  |=WireGuard=>|  PEP of station 1         |--IEC 104->| PLCs of    |
  |                |            |  firewall and proxy       |--Modbus-->| station 1  |
  +----------------+            +---------------------------+--S7------>+------------+
                                   one PEP per station                 plain text, no login
```

| Part | Code | What it does |
|---|---|---|
| PDP, policy decision point | `pdp/` | Knows assets, people, policies and sessions. Answers every request with allow or deny and a TTL. Writes the log. Serves the admin pages. |
| PEP, policy enforcement point | `pep/` | Holds the only path to the PLCs of its station. Asks the PDP before it opens a session, looks at every request on the way to the PLC, and drops sessions when told to. |
| Conduit | `pep/iptables.sh` | Firewall of the PEP host. Only the agent's own user can open connections to the PLCs. Nothing is routed. |
| Admin pages | `ui/`, `pdp/ui.py` | Policies, live sessions with a kill button, approvals, log, operators, certificates, tablets. |
| Lab | `lab/`, `docker-compose.yml` | Simulated PLCs and tablets, to try all of this on one machine. |

The PDP never talks to a PLC, and the PEP never decides on its own, with one exception: when
the PDP is away it refuses everything new and keeps what is open.

## A session from start to end

1. The operator logs in on the tablet with password and TOTP code. The login goes through the
   PEP to the PDP, which returns a token that is valid for one hour.
2. The tablet reports its health and gets a certificate for the rest of the shift. Both are
   needed for sessions from the field.
3. The tablet asks the PEP for a session: one PLC and one action, `read`, `write` or `program`.
4. The PEP throws away every header the client sent and builds its own request: who the PDP
   says the token belongs to, the certificate it saw proof of, the source address and the zone
   that address belongs to. The PDP accepts `X-Auth-User` only over a connection with a PEP's
   certificate.
5. The PDP decides and logs. If the policy asks for a second person, the session waits, see
   [the approval flow](FIELD-ACCESS.md#the-approval-flow).
6. The tablet connects to the PLC's front address, which the PEP holds. The PEP matches the
   connection to the session by source address and PLC, opens its own connection to the PLC and
   passes requests on one at a time. A request that needs more than the session's action
   never reaches the PLC, ends the client's connection and is logged as critical.
7. When the TTL runs out, the PEP asks again. A denial ends the session.
8. The session ends when the client ends it or stays away for 60 seconds after closing its
   connection, when its time is up, when a decision goes against it, or when an administrator
   kills it. A client whose signal was lost is not gone, see
   [the offline rule](FIELD-ACCESS.md#the-offline-rule).

There can be one session per source address and PLC. None of the three protocols carries
anything that could tell two clients behind one address apart.

## How the PDP decides

The checks run in this order, and the first that fails is the reason in the answer and the log.

| Check | Reasons |
|---|---|
| Session live. The session exists, is open and is the one the request describes. Person and PLC exist, and the PEP is the one in front of that PLC. | `unknown_session`, `session_mismatch`, `session_closed`, `session_killed`, `session_expired`, `unknown_subject`, `subject_disabled`, `unknown_asset`, `wrong_pep` |
| In the field also: tablet known and fit, certificate pinned and valid. | `unknown_tablet`, `tablet_unhealthy`, `tablet_health_unknown`, `tablet_degraded`, `cert_required`, `cert_not_pinned`, `cert_expired`, `cert_other_tablet` |
| MFA fresh, as recent as the policy asks. | `mfa_stale` |
| Exact match of group, zone, asset class, tag, action and source zone, and the person's assigned station. | `no_policy`, `no_assignment`, `wrong_station` |
| Window of the policy, and the person's own shift. | `outside_window`, `off_shift` |
| Session cap, never above 8 hours. | `session_cap` |
| Verdict of the policy, and the approval if it asks for one. | `policy_deny`, `approval_required`, `approval_pending`, `approval_denied`, `approval_expired` |

No policy means no access. If several match, a deny whose window is open beats every allow, and
between allows the strictest wins, so adding a policy can never loosen one that exists. The
database refuses an allow for `write` or `program` that does not ask for an approval.

What the three actions mean depends on the protocol. The PEP decides it for every message, and what
it does not know for certain counts as `program`:

| | IEC 104 | Modbus | S7 |
|---|---|---|---|
| `read` | interrogation, counters, test | functions 1 to 4 | read variable |
| `write` | commands, steps, set points | functions 5, 6, 15, 16, 22, 23 | write variable |
| `program` | clock, restart, parameters, files, resetting counters | everything else | stop, start, download |

An allow is good for 60 seconds, or less if the shift, the certificate, the MFA age or the
session cap ends sooner. A denial is good for 5 seconds. A tightened policy therefore reaches
open sessions within a minute.

A station can be in monitor mode, where most denials are logged and let through. That is for the
rollout and is described [there](FIELD-ACCESS.md#rollout-monitor-mode-first).

## Keys and certificates

| What | Issued by | Used for | Lives |
|---|---|---|---|
| PDP certificate, common name `pdp` | infrastructure CA | HTTPS server, and client when it sends kills | up to you, one year in the lab |
| PEP certificate, common name = PEP id | infrastructure CA | client towards the PDP, HTTPS server for tablets and for kills | up to you, one year in the lab |
| Operator certificate | operator CA, on the PDP | proves a person on a tablet, pinned to the person's record | rest of the shift, at most 8 hours |
| WireGuard key, one per tablet and PEP | nobody | tunnel, ties a tablet to its address | until replaced |
| WireGuard preshared key, one per pair of tablet and PEP | nobody | keeps recorded tunnel traffic closed to a quantum computer | until replaced |
| Token secret | generated | signs login tokens | until replaced, which ends all logins |

The two CAs are separate on purpose. An operator's certificate is worthless towards the PDP and
the kill listener, and the infrastructure CA cannot name an operator. All connections use
TLS 1.3 with a key exchange that is X25519 and ML-KEM-768 together. Why, what it costs and how
to relax it is in [POST-QUANTUM.md](POST-QUANTUM.md).

Infrastructure certificates need the usages server and client authentication. Their names must
match what the other side connects to: the PDP's certificate the host in `ZT_PDP_URL`, a PEP's
certificate the host in `ZT_PEP_URL` and the address tablets use, `10.20.0.1`.

## Ports

| Where | Port | For |
|---|---|---|
| PDP | 8443/tcp | API for PEPs, admin pages for people |
| PEP | 51820/udp | WireGuard, the only port open to the mobile network |
| PEP | 8443/tcp | API for tablets, inside the tunnel, and for `CLIENT_NETS` |
| PEP | 102, 502, 2404/tcp on the front addresses | S7, Modbus and IEC 104, only with a session |
| PEP | 9443/tcp | kills, only from the PDP |

## Data

One SQLite file on the PDP: `assets`, `subjects`, `policies`, `sessions`, `decisions`,
`client_certs` and `approvals`. Constraints and triggers in `pdp/models.py` hold the rules that
must not depend on code being right: an ended session stays ended, nobody approves their own
request, an approval is decided once, and the log can only grow.

`decisions` is the log. Besides decisions it holds logins, approvals, kills, reconnects and
everything administrators change. Each row has subject, resource, action, context, verdict and
latency. The same goes to standard output as one JSON line per event; send that to a log server
the PDP's administrators cannot write to.

The database is filled from `pdp/seed/` once, when the file is created. Policies and operators
are edited in the admin pages after that. PLCs, tablets and PEPs only come from
`pdp/seed/assets.json`, so put your own in before the first start.

## Trying it

You need Docker with Compose. In the repository:

```
docker compose up -d --build
docker compose exec pdp python -m pdp.auth enroll adm.ot
```

The second command asks for a new password and prints a TOTP secret for an authenticator app.
Then open <https://localhost:8443/ui/>. The browser warns about the certificate, because the
lab has made its own CA.

Under **Operators**, set a password for `op.lena` and one for `lead.tomas`, and set both shifts
so that they include the present. Under **Policies**, `ops-s1-rtu-write` allows switching from Monday to
Friday, 6 to 22 o'clock in Berlin; empty its time window if it is another time now. Then be Lena:

```
docker compose exec tab-s1-01 tablet login op.lena
docker compose exec tab-s1-01 tablet open rtu-s1-feeder read
docker compose exec tab-s1-01 tablet read rtu-s1-feeder
docker compose exec tab-s1-01 tablet close rtu-s1-feeder
docker compose exec tab-s1-01 tablet open rtu-s1-feeder write
```

The last one waits until Tomas approves it at <https://localhost:8443/ui/approvals>. Use a
private window for him. After that, `tablet write rtu-s1-feeder open` opens the breaker, for 30
minutes, and `tablet read` shows the current drop to zero. `closed` closes it again.

[DEMO.md](DEMO.md) goes the same way as a script for a short video, with a rogue device at the end.

Things worth trying:

| Try | What happens |
|---|---|
| `tablet write rtu-s1-feeder open` in a read session | The connection is cut and the breaker stays closed. |
| `tablet open relay-s1-trafo write` | Denied. Operators have no business in the protection relay. |
| `tablet hold rtu-s1-feeder` in one window, `docker compose stop pdp` in another | The readings go on, `tablet open` is refused. |
| **Kill** under Sessions, while `hold` runs | The readings stop within about a second. |
| `docker compose logs rtu-s1-feeder` | The PLC only ever sees the PEP. |

`docker compose down` stops the lab, and `docker compose down -v` also deletes its keys and its
database.

## In a plant

The Compose file is a lab. It has all stations on one machine, and that machine's administrator can
reach everything. In a plant:

- **One PEP host per station**, with one network interface in the station and one outside. The PLCs'
  switch must have no other way out, see
  [THREAT-BOUNDARY.md](THREAT-BOUNDARY.md#the-gap-the-plc-has-no-tls).
- **The PDP on a host of its own** in the control network, reachable from the office for the
  admin pages.
- **The infrastructure CA offline.** Its key signs a certificate when a host is added or
  renewed and is otherwise in a safe. `lab/setup.py` shows which certificates are needed; it is
  not meant to make them for a plant.
- **Clocks in sync** on all hosts. Certificates, shifts and TOTP codes depend on them.

The PDP and the PEPs need OpenSSL 3.5 or newer for the key exchange, which Debian has from
version 13. `python -c "import ssl; print(ssl.OPENSSL_VERSION)"` shows what Python uses.

A PEP host needs Linux, Python 3.12, `iptables`, `wireguard-tools` and this repository in
`/opt/zt-ot`, with a virtual environment in `/opt/zt-ot/.venv` that has
`pep/requirements.txt` installed. The agent runs as a system user of its own, `ztpep`. The
firewall recognises it by that user, so nothing else may run as `ztpep`.

1. `/etc/zt-ot/conduit.env` describes the conduit:

   ```
   STATION_IF=eth1
   PLCS="10.10.1.10:2404 10.10.1.11:502 10.10.1.12:2404"
   FRONT_NET=10.30.1.0/24
   PDP_IP=10.50.0.5
   ```

2. `/etc/wireguard/wg0.conf` follows `pep/wg0.conf.example`. Bringing the tunnel up applies the
   firewall first. If the firewall fails, there is no tunnel.
3. `/etc/zt-ot/pep.env` holds the agent's settings from the table below, and
   `OPENSSL_CONF=/opt/zt-ot/tls/openssl.cnf`, without which `ZT_TLS_GROUPS` has no effect. The
   agent notices and does not start.
4. `/etc/systemd/system/zt-ot-pep.service` runs it:

   ```ini
   [Unit]
   Description=zt-ot policy enforcement point
   Requires=wg-quick@wg0.service
   After=wg-quick@wg0.service

   [Service]
   User=ztpep
   WorkingDirectory=/opt/zt-ot
   EnvironmentFile=/etc/zt-ot/pep.env
   ExecStart=/opt/zt-ot/.venv/bin/python -m pep.agent
   Restart=always
   RestartSec=5
   AmbientCapabilities=CAP_NET_BIND_SERVICE
   CapabilityBoundingSet=CAP_NET_BIND_SERVICE
   NoNewPrivileges=true
   ProtectSystem=strict
   ProtectHome=true
   PrivateTmp=true

   [Install]
   WantedBy=multi-user.target
   ```

`pep/iptables.sh print` shows the rules without applying them. Rules for other traffic on the
host, such as SSH, are left alone and are yours to set.

## Settings

### PDP

| Variable | Meaning | Default |
|---|---|---|
| `ZT_JWT_SECRET_FILE` | File with the secret for login tokens, at least 32 bytes | |
| `ZT_JWT_SECRET` | The secret itself, if there is no file | |
| `ZT_TLS_CERT`, `ZT_TLS_KEY` | The PDP's certificate and key | required |
| `ZT_TLS_CA` | Infrastructure CA | required |
| `ZT_TLS_GROUPS` | Key exchanges to accept, `X25519MLKEM768` in the images. Needs `OPENSSL_CONF`. | whatever OpenSSL does |
| `ZT_OPERATOR_CA_CERT`, `ZT_OPERATOR_CA_KEY` | Operator CA, made with `python -m pdp.certs init-ca DIRECTORY` | required |
| `ZT_DB` | Database file | `ztot.db` |
| `ZT_TTL_S` | How long an allow is good for, in seconds | `60` |
| `ZT_PEP_URL` | Where to send kills | `https://{pep_id}:9443` |
| `ZT_HOST`, `ZT_PORT` | Address to listen on | `0.0.0.0`, `8443` |
| `ZT_TZ` | Time zone of the admin pages | `UTC` |
| `ZT_MONITOR_STATIONS` | Stations in monitor mode, separated by commas | none |

### PEP

| Variable | Meaning | Default |
|---|---|---|
| `ZT_PEP_ID` | Its id in the asset list, and the common name of its certificate | required |
| `ZT_PDP_URL` | Where the PDP is | required |
| `ZT_SOURCE_ZONES` | Which networks are which source zone: `10.20.0.0/24=field,10.40.0.0/24=engineering` | required |
| `ZT_TLS_CERT`, `ZT_TLS_KEY` | The PEP's certificate and key | required |
| `ZT_TLS_CA` | Infrastructure CA | required |
| `ZT_TLS_GROUPS` | Key exchanges to accept, as for the PDP | whatever OpenSSL does |
| `ZT_OPERATOR_CA` | Certificate of the operator CA | required |
| `ZT_PDP_NAME` | Common name that may send kills | `pdp` |
| `ZT_API_HOST`, `ZT_API_PORT` | Client API | `0.0.0.0`, `8443` |
| `ZT_KILL_HOST`, `ZT_KILL_PORT` | Kill listener | `0.0.0.0`, `9443` |

The firewall's settings are at the top of `pep/iptables.sh`. Clients outside the tunnel, such as
engineering workstations, need their network in `ZT_SOURCE_ZONES` and in `CLIENT_NETS`.

Compose passes `ZT_MONITOR_STATIONS` and `ZT_TZ` on to the PDP, and `ZT_TLS_GROUPS` to the PDP and
the PEPs. `ZT_UI_PORT` is the port of the
admin pages on your machine, `8443` by default.

## Running it

**Killing a session.** The kill button ends the session in the database and tells the PEP, which
drops both connections. If the PEP cannot be reached, the page says so, the log has
`kill_not_delivered`, and the PEP learns of it at its next question, within the TTL. Disabling an
account, revoking a certificate and marking a tablet unhealthy kill sessions the same way.

**Killing without a PDP.** Stop the agent on the PEP host, `systemctl stop zt-ot-pep`. That drops
every session of that station.

**Restarting the PDP** does not touch open sessions. Restarting a PEP ends all of its sessions,
because the connections were its own. Do that between shifts.

**Backing up the database.** Do not copy the file while the PDP runs. This makes a clean copy,
which holds password hashes and TOTP secrets and needs the same care as the original:

```
docker compose exec pdp python -c "import sqlite3; sqlite3.connect('/var/lib/zt-ot/ztot.db').backup(sqlite3.connect('/var/lib/zt-ot/backup.db'))"
docker compose cp pdp:/var/lib/zt-ot/backup.db .
docker compose exec pdp rm /var/lib/zt-ot/backup.db
```

**Losing the PDP for good.** Restore the backup, the PDP's certificate and the operator CA on a new
host with the same name and address. With a new token secret everybody logs in again. PEPs ask
every 5 seconds and carry on by themselves. Sessions that the backup does not know are ended when
they are next asked about.

**Renewing certificates.** Replace the files and restart the PDP or the PEP. A new operator CA
has to reach every PEP before the PDP uses it.

**Watching it.** These lines in the log deserve an alert: `action_blocked` and other events of
level `critical`, `kill_not_delivered`, `throttled` logins, and on the PEPs
`pdp_unreachable_session_kept` and `event_lost`.

## Limits

- One PDP. When it is down, nobody new gets in, by design. A second one needs a different
  database.
- Every session needs a person with a password and a TOTP code. Machines that poll PLCs around the
  clock are not covered, and the control centre's SCADA is the first of them. They belong inside
  the station or need a firewall rule of their own, see
  [THREAT-BOUNDARY.md](THREAT-BOUNDARY.md#what-this-does-not-protect-against).
- IEC 60870-5-104, Modbus TCP and S7 with the 0x32 header are understood. Newer Siemens tools
  speak S7comm-plus, which the PEP cannot look into and only lets through in a `program` session.
- IEC 61850 is not covered. MMS would need a filter of its own, and GOOSE does not go through any
  proxy, see [THREAT-BOUNDARY.md](THREAT-BOUNDARY.md#what-this-does-not-protect-against).
- An IEC 104 session is for a whole RTU. Whoever may command it may command every breaker it has.
- IPv4 only.
