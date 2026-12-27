# zt-ot

[![tests](https://github.com/d0ghe/zt-ot/actions/workflows/tests.yml/badge.svg)](https://github.com/d0ghe/zt-ot/actions/workflows/tests.yml)

**Zero-trust access control for substations and power plants.** Much of the equipment there speaks
protocols that ask nobody for a password: IEC 60870-5-104, Modbus, S7. Whoever reaches the network
can open a breaker. zt-ot puts a door in front of that equipment. It checks every session, looks at
every message, and lets nobody switch anything without a second person.

It runs as a lab on one computer: a 110/20 kV substation, a hydro plant and a solar park, all
simulated. It has not been tried on real equipment.

## What it looks like

An operator opens a session for reading, and tries to open a breaker with it:

```
$ tablet open rtu-s1-feeder read
Open: 10.30.1.10:2404, at most 28799 s.
$ tablet read rtu-s1-feeder
breaker closed, 212 A
$ tablet write rtu-s1-feeder open
the connection was cut
$ tablet read rtu-s1-feeder
breaker closed, 212 A
```

So she closes it and asks for a session that may switch. It waits until a colleague has said yes:

![The approval page: Lena Vogt wants to write to the 20 kV feeder RTU. Buttons for approve and deny.](docs/images/approval.png)

```
$ tablet open rtu-s1-feeder write
Waiting for approval, 599 s left.
Open: 10.30.1.10:2404, at most 1799 s.
$ tablet write rtu-s1-feeder open
Written.
$ tablet read rtu-s1-feeder
breaker open, 0 A
```

Then somebody plugs a laptop into the station's own switch, behind the door, and turns the line back
on. Nothing here can stop that. A sensor on the switch sees it, and the log of approvals tells it
apart from the operator's work:

```
{"alerts_seen": 8, "incidents": 6, "by_severity": {"high": 6}, "writes_with_approval": 2}
```

[docs/DEMO.md](docs/DEMO.md) shows how to play this yourself in ninety seconds.

## How it fits together

```mermaid
flowchart LR
    tablet["Field tablet"] -- "WireGuard" --> pep["PEP<br>one per station"]
    pep <-- "may this go on?<br>mTLS" --> pdp["PDP<br>decides and logs"]
    boss["Second person"] -- "approves" --> pdp
    pep -- "IEC 104, Modbus, S7" --> plc["RTUs, relays,<br>controllers"]
    plc -. "copy of the traffic" .-> ids["Suricata<br>and correlator"]
    pdp -. "approvals" .-> ids
    ids -.-> siem["Wazuh"]
```

- **The PDP decides.** Person, tablet, certificate, shift, station, time of day and policy all have to
  fit, and it asks again every minute. No policy means no access.
- **The PEP enforces.** It holds the only path to the equipment and reads the protocols. A command in a
  session for reading never arrives. A session can be killed from the admin pages at any moment.
- **A lost signal is not a lost session.** What is open stays open while a tablet or the PDP is away.
  Nothing new is opened.
- **Recorded today, closed tomorrow.** TLS agrees its keys with X25519 and ML-KEM-768 together, and the
  tunnel has a preshared key, against somebody who records now and has a quantum computer later.
- **It watches behind the door too.** Suricata rules find scans, commands and restarts in all three
  protocols, also when a command is cut into several packets.

## What was measured

In the lab, on one machine:

| | |
|---|---|
| Steps of the rogue device that were detected | 8 of 8 in each of five runs, two of them with every request cut in two |
| Time from a step to the alert, median | 1.4 to 1.5 ms, about 80 ms for cut requests |
| False alarms in a minute of normal work | 0, with 30 connections and 4 approved commands |
| Cost of the post-quantum key exchange | about 0.3 ms and 2.3 kB per connection |

[DETECTION.md](docs/DETECTION.md) and [POST-QUANTUM.md](docs/POST-QUANTUM.md) say how, and what these
numbers do not show.

## Trying it

You need Docker with Compose.

```
docker compose up -d --build
docker compose exec pdp python -m pdp.auth enroll adm.ot
```

The second command asks for a new password and prints a secret for an authenticator app. Then open
<https://localhost:8443/ui/>. The browser warns about the certificate, because the lab has made its
own CA. It needs to be a recent browser: the page accepts only the post-quantum key exchange.
[ARCHITECTURE.md](docs/ARCHITECTURE.md#trying-it) goes on from there.

The tests need Python 3.12 and no Docker. Without OpenSSL 3.5 the post-quantum ones are skipped.

```
pip install -r requirements-dev.txt
python -m pytest
```

IEC 104 is also tested against [c104](https://pypi.org/project/c104/), which is not mine and is built
on lib60870.

## What it does not do

- **It cannot stop a device that is already in the station.** It can only see it.
- **An approval is for a session, not for one command.** The approver sees who, where and for how long,
  not which breaker.
- **IEC 61850 is not covered.** GOOSE never leaves the station's network and passes no proxy.
- **The control centre's own polling needs another way in.** Every session here belongs to a person.

[THREAT-BOUNDARY.md](docs/THREAT-BOUNDARY.md) has the rest, and what happens if a part is taken over.

## Documents

| | |
|---|---|
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | The parts, how a decision is made, settings, running it |
| [THREAT-BOUNDARY.md](docs/THREAT-BOUNDARY.md) | What is protected and what is not |
| [FIELD-ACCESS.md](docs/FIELD-ACCESS.md) | Tablets, shifts, approvals, losing the signal, the rollout |
| [DETECTION.md](docs/DETECTION.md) | The rules, the correlator and the measurements |
| [POST-QUANTUM.md](docs/POST-QUANTUM.md) | What the key exchange protects, and its price |
| [DEMO.md](docs/DEMO.md) | The ninety seconds |
| [JURNAL.md](docs/JURNAL.md) | Why it became what it is, dead ends included. In Romanian. |
