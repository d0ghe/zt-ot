"""Which key exchange TLS uses, and proof of it.

Whoever records traffic today can decrypt it once a large quantum computer exists, if the keys
were agreed with elliptic curves alone. X25519MLKEM768 agrees them with X25519 and ML-KEM-768
together, and an attacker has to break both.

The choice is made in openssl.cnf, which OpenSSL reads by itself, and which it also skips
without a word if the file is missing or a name in it is unknown. So nothing here trusts the
setting. It looks at the bytes: the groups are in the clear in the first message of each side.
"""

import ssl

NAMES = {
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x001D: "x25519",
    0x001E: "x448",
    0x11EB: "SecP256r1MLKEM768",
    0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
}
SUPPORTED_GROUPS, KEY_SHARE = 10, 51


def group_name(number: int) -> str:
    return NAMES.get(number, f"0x{number:04x}")


def extensions(record: bytes) -> dict[int, bytes]:
    """The extensions of a ClientHello or ServerHello, from the TLS record that starts with it."""
    if record[0] != 22 or record[5] not in (1, 2):
        raise ValueError("not a TLS hello")
    from_client = record[5] == 1
    at = 5 + 4 + 2 + 32  # record header, message header, version, random
    at += 1 + record[at]  # session id
    if from_client:
        at += 2 + int.from_bytes(record[at : at + 2])  # cipher suites
        at += 1 + record[at]  # compression methods
    else:
        at += 2 + 1
    end = at + 2 + int.from_bytes(record[at : at + 2])
    at += 2
    found = {}
    while at < end:
        kind, length = int.from_bytes(record[at : at + 2]), int.from_bytes(record[at + 2 : at + 4])
        found[kind] = record[at + 4 : at + 4 + length]
        at += 4 + length
    return found


def client_hello() -> bytes:
    """What a client in this process would send first."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    outgoing = ssl.MemoryBIO()
    client = context.wrap_bio(ssl.MemoryBIO(), outgoing, server_hostname="probe")
    try:
        client.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return outgoing.read()


def offered() -> list[str]:
    """The groups this process accepts, best first."""
    groups = extensions(client_hello())[SUPPORTED_GROUPS][2:]
    return [group_name(int.from_bytes(groups[at : at + 2])) for at in range(0, len(groups), 2)]


def agreed(server_hello: bytes) -> str:
    """The group a server settled on."""
    return group_name(int.from_bytes(extensions(server_hello)[KEY_SHARE][:2]))


def require(groups: str) -> list[str]:
    """Raises unless this process offers exactly these groups, given as in ZT_TLS_GROUPS. An
    empty string asks for nothing. Returns what is on offer."""
    try:
        on_offer = offered()
    except (ssl.SSLError, KeyError, ValueError) as exc:
        raise ValueError(f"ZT_TLS_GROUPS={groups}: TLS does not start: {exc}") from exc
    if groups and [name.lower() for name in on_offer] != groups.lower().split(":"):
        raise ValueError(
            f"ZT_TLS_GROUPS asks for {groups}, but {ssl.OPENSSL_VERSION} offers {':'.join(on_offer)}."
            " It takes OpenSSL 3.5 for ML-KEM, and OPENSSL_CONF has to name tls/openssl.cnf."
        )
    return on_offer
