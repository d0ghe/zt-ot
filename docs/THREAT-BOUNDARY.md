# Threat boundary

What zt-ot protects, where that ends, and what is left over. Read this before relying on it.

## The gap: the PLC has no TLS

IEC 104, Modbus TCP and S7, as these PLCs speak them, have no encryption, no login worth the name
and no way to tell who is asking. Whoever can send a packet to port 2404 can open a breaker and
leave a district in the dark. IEC 62351 adds TLS and authenticated commands to IEC 104, but equipment
stays in service for decades and little of it has that. Such PLCs cannot be changed, so this gap
stays.

It cannot be closed, so it is fenced in. The last stretch, from the PEP to the PLC, is plain
text. Everything on that stretch is one zone, and the PEP is its only door:

```
   authenticated, encrypted, logged            |    plain text, trusted as a whole
                                               |
   tablet ==WireGuard==> PEP <==mTLS==> PDP    |
                          |                    |
                          +--------------------|----> switch ----> PLC, PLC, PLC
                                               |
                                         zone boundary
```

**Inside the zone nothing in this repository stops anyone.** A laptop plugged into the station's
switch reaches every PLC in the station, with no login. So does a PLC that has been taken over. A
sensor on the switch can see it happen, see [DETECTION.md](DETECTION.md), and cannot prevent it.
That is why the zone has to be small and has to be protected by other means:

| Rule | Enforced by |
|---|---|
| One zone is one station. A PEP has an interface in its own station only. | cabling, one PEP host per station |
| The PLCs' switch has no uplink except the PEP. No second network card, no wireless bridge, no modem of a machine supplier. | you, by walking the cables |
| Nothing is routed through the PEP host. The firewall drops everything that would be forwarded to or from the station. | `pep/iptables.sh` |
| On the PEP host only the agent's user can open connections into the station, and only to the listed PLCs and ports. Programs of every other user are refused, root's as well. (Root can change the rules. Whoever is root there has the station.) | `pep/iptables.sh` |
| PLCs answer and never start a conversation. | `pep/iptables.sh` |
| Cabinets are locked, unused switch ports are off, PLC addresses are not used anywhere else. | you |

The rules marked "you" are not optional. If a PLC can be reached some other way, everything
else here can be walked around.

In terms of IEC 62443, a station is a zone, the PEP is the conduit into it, and the missing security
of the PLCs is handled by the conduit instead of by the device.

### What the PEP does at the boundary

It ends one connection and starts another, so no packet from outside gets inside. It reads each IEC
104, Modbus or S7 request and passes it on only if the session's action covers it. What it does not
know for certain to be a read or a write needs `program`: unknown functions, fragmented requests
and S7comm-plus.

It does not check values. An operator with an approved write session can write any value to any
address of that PLC, and switch every breaker of an RTU. Interlocks, such as not opening a
disconnector under load, belong in the station's own controllers.

## What each boundary checks

| From | To | Proof | Protection |
|---|---|---|---|
| Tablet | PEP | WireGuard key, tied to one address | WireGuard with a preshared key |
| Operator | PEP and PDP | password and TOTP code, then a token and a certificate for the shift | TLS 1.3 in the tunnel |
| PEP | PDP | certificate of the infrastructure CA with the PEP's id | mTLS |
| PDP | PEP, to kill | certificate of the infrastructure CA with the name `pdp` | mTLS |
| Administrator | PDP | password and TOTP code, admin role | TLS 1.3 |
| PEP | PLC | **none** | **none, zone boundary** |

Every TLS connection agrees its keys with X25519 and ML-KEM-768 together, so that what is
recorded today stays closed to a quantum computer later. The proofs are still classical. Both are
explained in [POST-QUANTUM.md](POST-QUANTUM.md).

The PEP drops all headers a client sends, `X-Auth-User` above all, and sets its own. The PDP
accepts that header only from a PEP's certificate, and a PEP can only ask about the PLCs that the
asset list puts behind it.

## If something is taken over

| What | What the attacker gets | What stops it |
|---|---|---|
| **Tablet**, stolen while locked or switched off | At most the tunnel key, which leads to the login of one PEP. | Remove the tablet's `[Peer]` from the PEP, mark it unhealthy. |
| **Tablet**, stolen in use | What the open sessions allow, until they end. New sessions as long as the token and the certificate last. Not a write: that takes a second person. | Mark it unhealthy. That kills its sessions at once, and it cannot clear itself. |
| **Password** of an operator | Nothing without the TOTP code. In the field it also takes a tablet and a running shift. | Set a new password under **Operators**. That ends every login of that person. |
| **An operator who means harm** | Reads in their station. Writes that a second person approved. | The approver, the kill button, the log. |
| **A PEP host** | The PLCs of its station, without limits and without a log. Passwords and codes of people who log in through it, and their tokens for up to an hour. Towards the PDP it can speak for any person, about its own PLCs, and report any tablet's health. | Other stations are not affected. Pull it from the network, reissue its keys, reset the passwords used through it. |
| **A PLC** | Its neighbours in the station. | It cannot open connections to the PEP or beyond. |
| **The PDP** | Everything: it can allow anyone anything, issue operator certificates and change the log. | The JSON log on another machine. Treat the PDP like a domain controller. |
| **The infrastructure CA key** | Can pose as the PDP or as any PEP. | It is offline. |
| **An administrator** | Can edit policies and people, but no policy can match an administrator, and administrators cannot approve. One who creates a second account for themselves gets around that. | The log. Look at `subject_created` and `credentials_set`. |

## What this does not protect against

- **Whatever is already in the station.** HMIs, engineering stations and remote maintenance boxes
  behind the PEP reach the PLCs directly. List them before the rollout and decide for each one
  whether it stays inside.
- **Machine traffic from outside**, above all the control centre's SCADA, which polls every RTU
  around the clock. Sessions need a person. If such a server has to reach into a station, it needs
  its own narrow firewall rule, and that rule is a second door without a policy, a session or a log
  here.
- **A tablet that lies.** Health is what the tablet says about itself. It catches forgotten
  updates and not a tablet that has been tampered with. The one thing it cannot do is lift
  `unhealthy`: only an administrator can.
- **Two people behind one address.** Inside the tunnel, a tablet's key ties it to its address. On
  the networks in `CLIENT_NETS` nothing does. There, whoever can use the address of somebody with
  an open session can use the session. Give engineering workstations a tunnel of their own, or
  fixed ports on the switch.
- **A person sharing a tablet with the session still open.** Anyone holding it can use it.
- **Flooding.** The tunnel port drops what it cannot authenticate, but a full line is a full
  line. Sessions survive that, new ones do not start.
- **A wrong decision by the approver.** They see person, PLC, action and tablet. They do not see
  the value that will be written.
- **GOOSE and sampled values.** Relays that speak IEC 61850 trip breakers with Ethernet frames that
  never leave the station's own network and have no IP address. No proxy sees them, and the rules in
  `ids/` do not look at them. A forged GOOSE message is a problem of that network.
- **Safety.** This is access control. It does not replace protection relays, earthing or the rules
  for working on a dead line. The seed policies deny operators writes to protection relays, which is
  a second lock and not the first.

## Choices that lean towards availability

Three times the design keeps the plant running where a stricter one would stop it:

1. **Open sessions survive a PDP outage** until their own time is up, 8 hours at most. During
   that time a kill cannot arrive from the PDP, and a policy change has no effect. Stop the agent
   on the PEP host if you have to cut a session then.
2. **Traffic goes on while a decision is renewed.** A session that has just lost its right can
   run on for up to the TTL and the PDP's answer time, about a minute.
3. **Monitor mode lets things through.** It is for the rollout, one station at a time, and the admin
   pages show a banner while it is on. Never leave it on.

New sessions never lean that way. Without a PDP there are none.

## Checking the boundary

After every change to the network of a station:

1. From the office, from the mobile network and from a tablet inside the tunnel, try to open
   port 102, 502 and 2404 of each PLC's own address. All attempts must fail.
2. On the PEP host, try the same as root. It must fail as well: only the agent gets through.
3. From a port on the station's switch, try to reach the PEP's API and anything outside. That must
   fail.
4. Look at the station's switch for ports in use that nobody can explain.
