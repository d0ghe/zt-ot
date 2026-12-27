# Post-quantum key exchange

All TLS connections of zt-ot agree their keys with **X25519MLKEM768**: X25519, as before, and
ML-KEM-768 (FIPS 203) together. The key is safe as long as one of the two holds.

## Why

Whoever records an encrypted connection today can keep the recording and open it once there is
a quantum computer that breaks X25519. Substations run for decades and passwords, settings and the
layout of a station age slowly, so the recording can still be worth something then. Changing the
key exchange is what closes the recording. It has to happen before the traffic is recorded.

ML-KEM is young. The combination with X25519 means that a mistake found in it makes nothing
worse than it was.

## What is covered

| Connection | Protection |
|---|---|
| PEP to PDP, decisions | TLS 1.3, X25519MLKEM768 |
| PDP to PEP, kills | TLS 1.3, X25519MLKEM768 |
| Tablet to PEP, login and sessions | TLS 1.3, X25519MLKEM768, inside the tunnel |
| Browser to PDP, admin pages | TLS 1.3, X25519MLKEM768 |
| Tablet to PEP, the IEC 104, Modbus and S7 traffic itself | WireGuard with a preshared key |
| PEP to PLC | none, as before, see [THREAT-BOUNDARY.md](THREAT-BOUNDARY.md#the-gap-the-plc-has-no-tls) |

WireGuard knows only X25519 and has no post-quantum mode. It can mix in a key that both ends
already share, and a quantum computer does not help against that. `lab/setup.py` makes one per
pair of tablet and PEP. In a plant it has to reach the tablet in a safe way, as the tablet's
private key does; `pep/wg0.conf.example` shows where it goes. If it leaks, the tunnel is as
strong as it was without it.

## What is not

**Certificates are still classical**, ECDSA with P-256. A signature is checked at the moment of
the connection, so a recording does not help to forge one. An attacker needs the quantum
computer first, and the certificates have to be replaced before that day. The images' OpenSSL
could sign with ML-DSA. The browsers of the admin pages are what holds it up.

Login tokens are signed with HMAC-SHA256, which is not affected.

## Hybrid only

The servers accept nothing but the hybrid exchange. If they also took X25519, an old client
would go on without the protection and nobody would notice. The price is that a client has to
know it:

- PDP, PEP, tablets: OpenSSL 3.5, which is why the images are built on Debian 13.
- Browsers for the admin pages: Firefox 132, Chrome or Edge 131, or newer.

To let older clients in for a while:

```
ZT_TLS_GROUPS=X25519MLKEM768:X25519 docker compose up -d
```

Python 3.12 cannot choose the key exchange, so `tls/openssl.cnf` does it for the whole process.
OpenSSL has a trap there: if the file is missing or a name in it is misspelt, it says nothing and
uses its defaults. So the PDP and the PEP make a first TLS message at the start, read in it what
is really offered, and do not start if that is not what `ZT_TLS_GROUPS` asks for. What they offer
is in the first lines of their log.

## What it costs

Measured with `python -m tls.measure`, 500 full handshakes each way and run, X25519 and the
hybrid in turns, everything on one machine. Median in milliseconds:

| | Run 1 | Run 2 | Run 3 | |
|---|---|---|---|---|
| Both ends in one process | 1.50 → 2.08 | 1.39 → 1.62 | 1.40 → 1.69 | +0.2 to +0.6 |
| PEP to PDP, mutual TLS | 1.77 → 1.98 | 1.82 → 2.12 | 1.68 → 1.99 | +0.2 to +0.3 |
| Tablet to PEP, in the tunnel | 1.79 → 2.07 | 1.76 → 2.06 | 1.71 → 2.04 | +0.3 |

| Bytes per handshake | X25519 | X25519MLKEM768 | |
|---|---|---|---|
| PEP sends to the PDP | 1115 | 2293 | +1178 |
| PDP sends to the PEP | 1353 | 2431 | +1078 |
| Tablet sends to the PEP | 848 | 2025 | +1177 |
| PEP sends to the tablet | 946 | 2023 | +1077 |

So **about 0.3 ms and 2.3 kB per connection**. That is the ML-KEM key of 1184 bytes one way and
its answer of 1088 the other, less a few bytes that X25519 alone needs. It is paid once, when a
connection opens. IEC 104, Modbus and S7 traffic is not in TLS and is not touched by it.

There is no additional round trip. The client's first message grows from 240 to 1416 bytes,
which is still one packet on Ethernet. Inside the tunnel, with its packets of 1420 bytes, it
becomes two. On a poor mobile connection that is one more packet that can get lost; this was not
measured, and neither was a tablet's processor.

## What was checked

- Hybrid clients connect and clients with X25519 only are refused, from PEP to PDP, from tablet
  to PEP and from PDP to PEP.
- Both ends of the tunnel use the preshared key.
- A browser built on Chromium gets as far as the certificate, which TLS 1.3 sends only after the
  key exchange. Firefox was not tried.
- Logins, sessions, approvals, reads and writes work as before.
