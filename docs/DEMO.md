# The demo

Ninety seconds that show what zt-ot stops, what it lets through, and what it can only see. The first
part is done once, the second before every take, the third is the recording.

## Once

Start the lab with the sensor:

```
docker compose --profile ids up -d --build
```

Give three people a password and an authenticator secret. Each command asks for a password of at least
12 characters:

```
docker compose exec pdp python -m pdp.auth enroll adm.ot
docker compose exec pdp python -m pdp.auth enroll op.lena
docker compose exec pdp python -m pdp.auth enroll lead.tomas
```

Log in as `adm.ot` at <https://localhost:8443/ui/> and make sure that the clock does not spoil it:

- **Operators**: set the shift of `op.lena` and of `lead.tomas` to all seven days, 00:00 to 23:59.
- **Policies**, `ops-s1-rtu-write`: empty the time window. As it comes, operators may switch from Monday
  to Friday, 6 to 22 o'clock in Berlin, and not on a Sunday.

## Before every take

Empty the sensor's log, so that it shows this take and nothing else, and close the breaker:

```
docker compose --profile ids exec suricata truncate -s 0 /var/log/suricata/eve.json
docker compose restart rtu-s1-feeder
```

**Window 1, the tablet.** This opens a shell on it, with a short prompt:

```
docker compose exec -e PS1="lena> " tab-s1-01 bash --norc
```

In there, log in, end what the last take has left open, and clear the screen:

```
tablet login op.lena
tablet close rtu-s1-feeder
clear
```

The second line says `there is no such session` if there was nothing to end.

**Window 2, the browser.** Log in as `lead.tomas` and stay on **Approvals**. If `adm.ot` is still logged
in, use a private window.

**Window 3, a second terminal** in the repository. Type the first command of its scene and do not press
Enter yet.

Both logins count for 15 minutes. After that, switching and approving need a new one.

## The take

| Time | Window | Do | On the screen | Caption |
|---|---|---|---|---|
| 0:00 | | Title | | Many substations run protocols without a login. Whoever reaches the network can open a breaker. |
| 0:07 | 1 | `tablet open rtu-s1-feeder read` | `Open: …` | This is a door in front of that. An operator asks for a session to read. |
| 0:12 | 1 | `tablet read rtu-s1-feeder` | `breaker closed, 212 A` | |
| 0:17 | 1 | `tablet write rtu-s1-feeder open` | `the connection was cut` | Reading is not switching. The command never reaches the RTU. |
| 0:24 | 1 | `tablet read rtu-s1-feeder` | `breaker closed, 212 A` | |
| 0:28 | 1 | `tablet close rtu-s1-feeder` | `Closed.` | |
| 0:31 | 1 | `tablet open rtu-s1-feeder write` | `Waiting for approval, …` | Switching takes a second person. |
| 0:36 | 2 | Reload, **Review**, a note, **Approve** | the request | |
| 0:48 | 1 | wait up to 5 seconds | `Open: …` | |
| 0:51 | 1 | `tablet write rtu-s1-feeder open` | `Written.` | |
| 0:55 | 1 | `tablet read rtu-s1-feeder` | `breaker open, 0 A` | Approved, logged, and the line is off. |
| 1:01 | 3 | first command below | `0 -> 1, now breaker closed, 212 A` | Now a rogue device, plugged in behind the door, turns the line back on. |
| 1:10 | 3 | second command below | six incidents, `"writes_with_approval": 2` | No proxy can stop that. But it is seen, and told apart from the operator's work. |
| 1:23 | | Title | | A simulated lab. IEC 60870-5-104, Modbus, S7, Suricata, Wazuh, post-quantum TLS. |

Window 3:

```
docker compose --profile attack run --rm attacker
docker compose --profile ids run --rm correlator
```

Selecting the breaker and operating it are two commands, so one approved operation counts as two
writes. The incidents are the attacker's scan, its way past the PEP, and its four other messages: two for
the breaker, a restart that the RTU refuses, and a write to the tap changer.

## For the recording

- 1920 × 1080, and letters large enough for a phone: 18 points or more in the terminal. The correlator's
  table is wide, so give window 3 the whole screen.
- In PowerShell, `function prompt { "> " }` hides the path and with it your user name.
- Passwords, codes and the output of `enroll` do not belong in the picture. That is why the logins come
  before it.
- Cut the waiting out, but not the answer. The five seconds until the session opens are real.
- Most people watch without sound. The captions have to be enough.

## If it says something else

| It says | Because | Do |
|---|---|---|
| `refused: outside_window` | The policy's time window | Empty it, see [Once](#once) |
| `refused: off_shift` | The operator's shift | Set it to all day |
| `refused: mfa_stale` | The login is older than 15 minutes | `tablet login op.lena` |
| `refused: session_exists` | One is open from the last take | `tablet close rtu-s1-feeder` |
| `breaker open, 0 A` at the start | The last take | Restart `rtu-s1-feeder` |
| more than six incidents | The log still holds an older take | Empty it again |
| nothing under **Approvals** | The page reloads every 10 seconds | Reload it yourself |
