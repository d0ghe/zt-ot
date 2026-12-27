# Detection

The PDP and the PEPs are the control plane: they decide who may reach a PLC and proxy
the traffic. They cannot see a device that ignores them. A laptop plugged into a station switch,
or an RTU that has been taken over, sits *inside* the trust zone and can talk to its neighbours
directly, with no PEP and no login. `docs/THREAT-BOUNDARY.md` marks that as the zone boundary
the control plane does not cover. This is the eyes on it.

It answers three questions on the station network:

- Is anything reaching a PLC's control port without going through the PEP?
- Is anything *changing* a PLC: a breaker, a set point, a program, a stop?
- Is anything sweeping the station for hosts and ports?

## The pieces

| Piece | File | Job |
|---|---|---|
| Sensor | `ids/suricata/zt-ot.rules` | Watch the wire, raise an alert on control-plane traffic. |
| Correlation | `ids/correlate.py` | Read each alert against the PDP's approval log; decide what is an incident. |
| SIEM | `ids/wazuh/` | Optional: collect, rank and keep the alerts. |
| Test traffic | `lab/attacker.py` | A rogue device that exercises the rules. |
| Measurement | `ids/measure.py`, `ids/compare.py` | The numbers below. |

The correlation step is the part worth the name. A sensor on the wire sees a Modbus write; it
cannot see whether anyone was allowed to make it. The PDP's log holds exactly that. Joining the
two is what separates the write an operator made through the PEP, with an approval, from the
write nobody signed off on.

## Where it watches

Each station is a Docker bridge (`ztot-s1/2/3`, fixed with `com.docker.network.bridge.name`).
Suricata runs with `network_mode: host` and sniffs those bridge interfaces. Capturing on the
bridge master sees inter-container unicast, so it stands in for a switch SPAN/mirror port, which
is how an IDS taps an OT station without sitting in the traffic path. The sensor is passive: it
cannot block, only report, which is the right posture for a network that must not stall.

## The rules

Nine rules, SIDs 3100001–3100009. They use three variables (`$PLC_NET`, `$PEPS`,
`$PLC_PORTS`), set on the command line in `docker-compose.yml`, so the same file works for any
addressing.

| SID | Catches | How |
|---|---|---|
| 3100001 | A PLC control port reached by anything that is not the PEP | `!$PEPS → $PLC_NET $PLC_PORTS`, SYN, once per source per 10 s |
| 3100002 | Reconnaissance | 6+ SYNs from one source in 10 s |
| 3100003 | A Modbus write | Suricata's own reader for Modbus: functions 5/6/15/16/22/23 |
| 3100004 | An S7 write | S7comm job with the write-var function |
| 3100005 | An S7 stop / program | S7comm PI-service function (0x1a–0x1f, 0x28, 0x29) |
| 3100006 | An IEC 104 command | types 45–51 and 58–64: breaker, tap changer, set point |
| 3100007 | An IEC 104 change of the RTU | types 103, 105, 106, 110–113, 120–127: clock, restart, parameters, files |
| 3100008 | An S7 write or stop in pieces | what 3100004 and 3100005 look for, in the reassembled connection |
| 3100009 | An IEC 104 command or change in pieces | what 3100006 and 3100007 look for, in the reassembled connection |

Rate-limiting on 3100001 and 3100002 is deliberate: one scanning source should raise one
incident, not one per port it touches.

**Requests in pieces.** TCP does not care where a packet ends. An attacker can send the first five
bytes of a command, then the rest, and the PLC executes it. The first version of these rules looked
at the start of each packet and saw nothing. Neither did it see a command that came behind a read in
the same packet. Suricata can match on the reassembled connection instead, but then it speaks once
per connection, however many commands follow. So there are two kinds: 3100004 to 3100007 look at
packets and count every command, and 3100008 and 3100009 look at the connection and speak only if
the others were silent on it. Modbus needs neither, because Suricata has a reader for it.

## Results

Measured in the running lab, on one machine, against simulated PLCs. The people at work were a
script: one operator reading an RTU in station-1 over IEC 104 and switching its breaker, with
approvals, and one reading an inverter in station-3 over Modbus, both through a tablet and the PEP.

### What the rules catch (`ids/measure.py`)

| | Run 1 | Run 2 | Run 3 | In pieces, 1 | In pieces, 2 |
|---|---|---|---|---|---|
| Steps of the attacker detected | 8 of 8 | 8 of 8 | 8 of 8 | 8 of 8 | 8 of 8 |
| Median time from the step to the alert | 1.5 ms | 1.4 ms | 1.4 ms | 82 ms | 81 ms |
| Longest | 13.8 ms | 13.7 ms | 10.1 ms | 243 ms | 244 ms |

The eight steps are, in station-1, a scan, an IEC 104 command, an IEC 104 restart and a Modbus write,
and in station-2 a scan, a Modbus write, an S7 write and an S7 stop. The commands and writes really
changed the PLC: the attacker opens the breaker and reads its position and the current back. The
simulated devices refuse the restart and the stop, which are detected all the same. The time ends
at the stamp in Suricata's log. Nobody has read it by then.

"In pieces" is the attacker with `--pieces`. Most of the longer time is the attacker's own: it
waits 20 ms after each half, and it reads before it writes.

**False alarms: none in 60 seconds**, in which the PEPs made 30 connections to PLCs and switched
the breaker 4 times. Suricata raised two alerts for each of the 4, one for selecting the breaker and
one for operating it, as it should, and the correlator found the approval for all 8. That is one
minute of a scripted station. It shows that the two do not trip over normal work and says nothing
about a month in a real one. If nobody works during that time, `ids.measure` says that it does not
know instead of saying zero.

### What the correlator adds (`ids/correlate.py`)

Suricata alerts on every command. Over these runs it raised 65 alerts. The correlator made 53
incidents out of them, all from the rogue device, and put 12 aside, the operator's 6 approved
switching operations.

It also caught something that was not planned. In an earlier run the PEP was switched off and Docker
gave the attacker the PEP's address. The rule "not the PEP" was silent, and so was the one for
scans. The three writes still became incidents, because the PDP knew of no session for them.

### Rules or a model (`ids/compare.py`)

The brief was to start with rules and to add a model only if it measurably beats them. The model
here learns what the PEP's flows look like and calls everything else an attack. It learned from
19 flows and was tried on 19 others and on 180 of the attacker's.

| | False alarms | Conversations with a PLC caught | Knocks on ports caught |
|---|---|---|---|
| Model, shape of the traffic only | 2 of 19 | 30 of 30 | 150 of 150 |
| Model, shape and source | 2 of 19 | 30 of 30 | 150 of 150 |

It catches what the rules catch and adds false alarms, so the rules stay. It is not steady either.
Two hours earlier, with 28 flows to learn from, the same model without the source had no false alarm
and missed 15 of 18 conversations. Two things to know before reading more into it:

- The rules have no row. A flow counts as legitimate here when it comes from the PEP, which is
  what the rule checks. It would score 100 % by definition.
- The model has it easy. The attacker talks to a PLC for a few milliseconds and the PEP's
  connections last seconds, and even without the duration the byte counts differ. An attacker who
  copies the PEP's traffic would look normal to it. The rule would still ask who is talking.

A model may earn its place where no rule can be written down: slow drift, odd hours, a value that
is allowed and wrong. The lab has none of that to learn from.

### Wazuh

Tried with the manager 4.9.2: an attack in station-1 gave 6 alerts from Suricata's log and 6 from
the correlator's, each once, with the levels listed in `ids/wazuh/README.md`. The dashboard was
not tried. It needs more memory than the machine had.

## Running it

```
# the lab with the sensor
docker compose --profile ids up -d

# a rogue device in station-1
docker compose --profile attack run --rm attacker

# alerts read against the PDP's log
docker compose --profile ids run --rm correlator

# the measurement; somebody should be working through the PEP meanwhile
python -m ids.measure --station station-1 --station station-2

# the same with an attacker who cuts each request in two packets
python -m ids.measure --station station-1 --station station-2 --baseline 0 --pieces

# rules or model, on a copy of Suricata's log; flows appear a minute after they end
docker compose exec -T suricata cat /var/log/suricata/eve.json > eve.json
python -m ids.compare --eve eve.json
```

## What this does and does not cover

- It sees traffic on the station bridge. A device that never puts a frame on the wire it can see —
  on another segment, or talking only to a host the sensor does not tap — is out of view. In a
  real plant that is a question of where the SPAN ports are.
- It is passive. It reports; it does not block. Blocking an OT network wrongly is worse than the
  attack, so the response (kill the PEP session, raise the incident, page a human) stays in the
  control plane and the SIEM.
- It believes addresses. A device that takes the PEP's address gets past the rules for access and
  scans. Its writes are caught by the correlator, unless an approved write session for that PLC is
  open at that moment. Its reads are not seen at all. In a plant the switch has to tie the PEP's
  address to its port.
- A connection that was open before the sensor started is picked up after one more request and
  answer. A write that comes before that is missed.
- The rules for S7 and IEC 104 look for a pattern of bytes. They catch what the simulated PLCs
  accept. No real PLC or engineering tool was tried. Somebody may still find a frame that a PLC
  accepts and the pattern does not know, which is the reason for the rule that goes by the source
  (3100001): it does not care what the payload says.
- Once a connection has raised one of the alerts 3100004 to 3100007, a later command in pieces on
  the same connection raises none.
- GOOSE and sampled values, which relays in a substation speak among themselves, are not looked at.
  They have no IP address, and these rules are for TCP.
