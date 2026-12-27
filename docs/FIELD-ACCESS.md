# Field access

How operators get from a tablet to a PLC, what happens when the signal is gone, and how to move a
plant over without stopping it.

## What a session from the field needs

All of it, every time:

| | Checked by |
|---|---|
| A tablet that is in the asset list, connected through its own WireGuard key | PEP host, PDP |
| Tablet health, reported in the last 8 hours and not `unhealthy`. A `degraded` tablet can only read. | PDP |
| A login with password and TOTP code, recent enough for the policy | PDP |
| The operator's certificate, issued for this tablet and still the current one | PEP, PDP |
| A PLC in the operator's assigned station | PDP |
| A time inside the operator's shift | PDP |
| A policy that allows this action | PDP |
| For `write` and `program`: the approval of a second person | PDP, PEP |

A login token is good for one hour. Opening a session after that takes a new login. Sessions that
are open are not affected, except that the policy's own limit on the age of the login counts for
them too: the seed policy for writing gives 15 minutes.

## Certificates

The tablet makes a key, sends a signing request, and the PDP issues the certificate:

- It needs a login from the last 15 minutes, a tablet that is not unhealthy, and a shift that is
  running.
- It ends with the shift, and after 8 hours at the latest.
- It is pinned to the operator's record, together with the tablet. Only this one counts. Getting a
  new one revokes the one before, so an operator has one tablet at a time, and sessions that were
  opened with the old one end within a minute. A new login does not need a new certificate.
- The private key never leaves the tablet.

Revoking a certificate kills the sessions that were opened with it.

## The tablet

A tablet is an asset with a record of its own: address, station and health.

| Health | Set by | Effect |
|---|---|---|
| `unknown` | new tablet, or no report for 8 hours | no sessions |
| `healthy` | the tablet's report | |
| `degraded` | the tablet's report, or an administrator | reading only |
| `unhealthy` | the tablet's report, or an administrator | no sessions, no certificates |

When an administrator marks a tablet unhealthy, its sessions are killed at once. When the tablet
reports it about itself, they end at the next decision, within a minute. In both cases only an
administrator can lift it, under **Tablets**.

If a tablet is lost, mark it unhealthy first and remove its `[Peer]` from the PEP after that.

## The offline rule

> If the field link or the PDP is gone, what is open stays open until its time is up, and nothing
> new is opened.

A running connection to a PLC is worth more than a decision that is a minute late. An operator who
is watching a transformer should not lose it because a server reboots.

| | Open sessions | New sessions | Waiting for approval |
|---|---|---|---|
| **The tablet has no signal** | The PEP keeps the connection to the PLC. The tablet comes back into the same session. | Not possible, the tablet cannot ask. | Keeps waiting. |
| **The PDP cannot be reached** | Go on. The PEP asks again every 5 seconds. | Refused: `pdp_unreachable`. | Stays closed. |
| **The PEP restarts** | End. The connections were its own. | As soon as it has reached the PDP. | Ends. |

**When does it end?** At the session's own limit, `max_session_s` of the policy, counted from the
start and never more than 8 hours. The PEP counts that itself and needs no PDP for it. During a PDP
outage this is the only limit, so a session can run past the end of the shift, past the life of
the certificate and past the age limit of the login. The next answer from the PDP ends it.

**How the connection is held.** The PEP probes the PLC every 5 seconds once a connection has been
silent for 10. That keeps the PLC and the switches from dropping an idle connection, and a dead PLC
is noticed within 40 seconds. Towards the tablet the PEP waits much longer: after 60 seconds of
silence it probes ten times, 30 seconds apart.

**Coming back.** If the gap was short, the tablet's connection simply goes on. After a longer one
the tablet connects again to the same address, and the PEP puts it back into its session. With
Modbus it continues on the PLC connection that was kept. With IEC 104 and S7 the PEP opens a new
one: IEC 104 numbers its messages from the start of the connection, and S7 starts with a handshake
that a PLC accepts only once. Every return is logged as
`reconnected`.

A tablet that closes its connection properly, instead of losing it, has 60 seconds to come back.

**What the log shows afterwards.** The PEP keeps up to 10,000 events and delivers them when the PDP
is back: reconnects, blocked requests, ended sessions, and requests it had to refuse, with the
time at which they happened.

**Killing during an outage.** Not possible from the admin pages. Stop the agent on the PEP host. It
drops every session of that station.

## The approval flow

Writing to a PLC or changing its program takes two people. No policy can switch that off: the
database refuses an allow for `write` or `program` without `require_approval`.

```
  operator          PEP                  PDP                approver
     |  open, write  |                    |                    |
     |-------------->|  may this start?   |                    |
     |               |------------------->|  request appears   |
     |   202, wait   |   not yet, 600 s   |------------------->|
     |<--------------|<-------------------|                    |
     |               |  asks every 5 s    |   approve or deny  |
     |  nothing gets |------------------->|<-------------------|
     |  to the PLC   |       allow        |                    |
     |               |<-------------------|                    |
     |  session open |                    |                    |
     |<--------------|                    |                    |
```

1. The operator asks for a write session. All other checks come first: nobody is asked to approve
   something that would be denied anyway.
2. The PDP answers `approval_required`, and the request appears under **Approvals** in the admin
   pages. Approvers can use the PEP's API as well.
3. The PEP holds the session back. No connection to the PLC exists yet. It asks again every
   5 seconds.
4. An approver decides, with a note if they like. After a yes the session opens within 5 seconds,
   and its time starts then.
5. After 10 minutes without an answer the request is void. The operator has to ask again.

**Who can approve.** Anyone with the approver role who has logged in within the last 15 minutes,
except the person who asked. Administrators cannot. The role and the person are checked by the
database as well.

**What an approval covers.** One session: this person, this PLC, this action, from this tablet. It
does not say which value will be written. If that matters, ask before approving and put it in the
note.

**In the log**: the request, the decision with the approver's name and note, requests that ran out
or were withdrawn, and attempts by people who may not approve. A denied write is logged as
critical, and so is a write attempt in a read session (`action_blocked`).

Plan for approvers on every shift, nights and weekends included. If there is none, nobody can write.

## Rollout: monitor mode first

Switching a running plant to "deny by default" in one step will lock out somebody who has to get
in. So a station starts in monitor mode: everything is checked and logged as if it counted, and what
would be denied is let through. When the log only shows denials you want, the station is switched
over.

`ZT_MONITOR_STATIONS` lists the stations in monitor mode. All others are enforced, so a station
that nobody thought of is a closed one. In the lab, in PowerShell:

```
$env:ZT_MONITOR_STATIONS = "station-2,station-3"
docker compose up -d pdp
```

Only the PDP restarts. Open sessions go on. The change is in the log as `monitored_stations`, and
the admin pages show a banner for as long as any station is monitored.

### What monitor mode lets through

What can go wrong because something was not set up yet is logged and let through:

| Reason | What it usually means | What to do |
|---|---|---|
| `no_policy` | Work that nobody wrote down | Add a policy, or decide that it should stop |
| `approval_required`, `approval_pending` | A write without a second person | Name approvers for that shift |
| `off_shift`, `outside_window` | The shift plan is not what people work | Correct the shift or the window |
| `wrong_station`, `no_assignment` | People help out in other stations | Correct the assignment |
| `cert_required`, `cert_expired`, `cert_not_pinned`, `cert_other_tablet` | The tablet software does not get its certificate, or tablets are swapped | Fix the tablet, or train the change of shift |
| `unknown_tablet`, `tablet_health_unknown`, `tablet_degraded` | Not in the asset list, no health report, or updates missing | Register it, fix the report |
| `mfa_stale` | Logins older than the policy allows | Log in again before writing, or allow more time |
| `session_cap` | Work takes longer than the policy allows | Raise the limit, or ask again |

What somebody decided on purpose counts from the first day: deny policies, kills, disabled
accounts, tablets marked `unhealthy` and approvals that were refused. So do these:

- People need an account and have to log in. Without a name there is nothing to learn from the
  log.
- Without a PDP there are no new sessions.
- A session can only do what it was opened for. Whoever wants to write has to ask for `write`.
- Sessions end after 8 hours.

### Step by step

1. **Take stock.** List everything that talks to the PLCs today: tablets, engineering stations, the
   control centre's SCADA, the supplier's modem. Decide what goes through the PEP, what stays
   inside the station and what has to go.
   [THREAT-BOUNDARY.md](THREAT-BOUNDARY.md#what-this-does-not-protect-against) says why this list
   matters.
2. **Build it next to what exists.** PDP, one PEP, asset list, accounts, tablets, with every
   station in `ZT_MONITOR_STATIONS`. The old way to the PLCs stays open.
3. **Move the people of one station over.** Start with the station where a mistake costs least.
   They work through the PEP, and nothing they need is denied.
4. **Close the old way** to that station, still in monitor mode. Now a problem with the network
   cannot be mistaken for a problem with the policies. Use [the
   checks](THREAT-BOUNDARY.md#checking-the-boundary).
5. **Read the report, every week.** For at least one full rotation of shifts, with a weekend and one
   planned maintenance in it:

   ```
   docker compose exec pdp python -m pdp.audit would-deny --days 7
   ```

   ```
   REASON     WHO       GROUP      PLC             ACTION  FROM   SESSIONS  LAST
   no_policy  op.marek  operators  plc-s2-turbine  write   field  1         2026-12-24T15:54Z
   ```

   Every line is a question to somebody who works there: is this work, or should it stop? The same
   entries are under **Log** in the admin pages, with the filter on monitor mode.
6. **Practise.** Stop the PDP for ten minutes during a shift. Kill a session. Let a request for
   approval run out. The people on shift should have seen each of these once before it counts.
7. **Enforce the station** by taking it off the list, at the start of a shift, with somebody there
   who can edit policies. Then go on with the next station.

A station is ready when:

- the report for the last 7 days has only lines that somebody has decided to refuse
- every operator of the station has worked with a certificate at least once
- there is an approver on every shift
- the old way to the PLCs is closed

**Going back** takes a minute: put the station on the list again and restart the PDP. Write down
why. The usual reason is one missing policy, and adding that is quicker and safer.

**Finishing.** When the last station is enforced, `ZT_MONITOR_STATIONS` is empty and the banner is
gone. Keep it that way. A station that is monitored for good looks protected and is not.
