"""Makes the keys and certificates of the lab. Runs before everything else.

    python -m lab.setup /secrets

Each container gets a directory of its own and sees no other, so that taking over one
PEP does not hand over the keys of the next. What exists is kept; certificates of the PDP
and the PEPs are renewed when they have less than a month left.

A real plant does this differently: the CA key stays offline, and every device makes its
own private keys. docs/ARCHITECTURE.md says what the certificates have to contain.
"""

import base64
import datetime
import json
import os
import secrets
import sys
from ipaddress import ip_address
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from pdp import certs, models

CA_LIFETIME = datetime.timedelta(days=3650)
CERT_LIFETIME = datetime.timedelta(days=365)
RENEW_BEFORE = datetime.timedelta(days=30)

# Users in the images. Files for the tunnel belong to root, which reads them before the
# agent starts.
ROOT, PDP_USER, PEP_USER = 0, 10001, 10002

PEP_TUNNEL_ADDRESS = "10.20.0.1"


def write(path: Path, content: bytes | str, owner: int, secret: bool = True) -> None:
    data = content if isinstance(content, bytes) else content.encode()
    path.unlink(missing_ok=True)
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400 if secret else 0o444), "wb") as file:
        file.write(data)
    os.chown(path, owner, owner)


def pem(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def builder(name: str, issuer: x509.Name, public_key, lifetime: datetime.timedelta) -> x509.CertificateBuilder:
    now = datetime.datetime.now(datetime.UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + lifetime)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
    )


def infrastructure_ca(directory: Path) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
    """The CA that the PDP and the PEPs know each other by."""
    cert_path, key_path = directory / "ca.crt", directory / "ca.key"
    if not cert_path.exists():
        key = ec.generate_private_key(ec.SECP256R1())
        name = "zt-ot lab infrastructure CA"
        cert = (
            builder(name, x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]), key.public_key(), CA_LIFETIME)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(certs.key_usage(signs_certs=True), critical=True)
            .sign(key, hashes.SHA256())
        )
        write(key_path, pem(key), ROOT)
        write(cert_path, cert.public_bytes(serialization.Encoding.PEM), ROOT, secret=False)
    return (
        x509.load_pem_x509_certificate(cert_path.read_bytes()),
        serialization.load_pem_private_key(key_path.read_bytes(), password=None),
    )


def server_cert(directory: Path, name: str, also: list[str], owner: int, ca) -> None:
    """A certificate for both directions: PDP and PEPs are each other's clients and servers."""
    cert_path, key_path = directory / "tls.crt", directory / "tls.key"
    if cert_path.exists():
        left = x509.load_pem_x509_certificate(cert_path.read_bytes()).not_valid_after_utc
        if left - datetime.datetime.now(datetime.UTC) > RENEW_BEFORE:
            return
    ca_cert, ca_key = ca
    key = ec.generate_private_key(ec.SECP256R1())
    names = [x509.DNSName(name)]
    for other in also:
        names.append(x509.IPAddress(ip_address(other)) if other[0].isdigit() else x509.DNSName(other))
    cert = (
        builder(name, ca_cert.subject, key.public_key(), CERT_LIFETIME)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(certs.key_usage(signs_certs=False), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False
        )
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    write(key_path, pem(key), owner)
    write(cert_path, cert.public_bytes(serialization.Encoding.PEM), owner, secret=False)
    write(directory / "ca.crt", ca_cert.public_bytes(serialization.Encoding.PEM), owner, secret=False)
    print(f"{name}: new certificate")


def wireguard_keys() -> tuple[str, str]:
    key = x25519.X25519PrivateKey.generate()
    raw = (key.private_bytes_raw(), key.public_key().public_bytes_raw())
    return base64.b64encode(raw[0]).decode() + "\n", base64.b64encode(raw[1]).decode()


def tunnel(pep: Path, tablet: Path, endpoint: str, tablet_address: str, fronts: list[str]) -> None:
    """Both ends of the tunnel between a tablet and the PEP of its station."""
    if all((end / name).exists() for end in (pep, tablet) for name in ("wg0.conf", "wg0.psk")):
        return
    pep_private, pep_public = wireguard_keys()
    tablet_private, tablet_public = wireguard_keys()
    addresses = ", ".join([f"{PEP_TUNNEL_ADDRESS}/24", *(f"{front}/32" for front in fronts)])
    write(pep / "wg0.key", pep_private, ROOT)
    write(tablet / "wg0.key", tablet_private, ROOT)
    # WireGuard agrees its keys with X25519 only. IEC 104, Modbus and S7 have no TLS of their own
    # inside the tunnel, so this shared key is what keeps a recording of them closed to a
    # quantum computer. It must never travel over the network it protects.
    shared = base64.b64encode(secrets.token_bytes(32)).decode() + "\n"
    for end in (pep, tablet):
        write(end / "wg0.psk", shared, ROOT)
    write(
        pep / "wg0.conf",
        f"""[Interface]
Address = {addresses}
ListenPort = 51820
PreUp = /opt/zt-ot/pep/iptables.sh apply
PostUp = wg set %i private-key /etc/zt-ot/%i.key peer {tablet_public} preshared-key /etc/zt-ot/%i.psk

[Peer]
# {tablet.name}
PublicKey = {tablet_public}
AllowedIPs = {tablet_address}/32
""",
        ROOT,
    )
    write(
        tablet / "wg0.conf",
        f"""[Interface]
Address = {tablet_address}/32
PostUp = wg set %i private-key /etc/zt-ot/%i.key peer {pep_public} preshared-key /etc/zt-ot/%i.psk

[Peer]
# {pep.name}
PublicKey = {pep_public}
Endpoint = {endpoint}:51820
AllowedIPs = {PEP_TUNNEL_ADDRESS}/32, {", ".join(f"{front}/32" for front in fronts)}
PersistentKeepalive = 25
""",
        ROOT,
    )
    print(f"{pep.name} and {tablet.name}: new tunnel")


def main(argv: list[str] | None = None) -> int:
    base = Path((argv or sys.argv[1:])[0])
    # Name and address of each PEP on the field network, as in docker-compose.yml.
    endpoints: dict[str, str] = json.loads(os.environ["LAB_PEPS"])
    assets = models.load_seed(models.Asset)

    ca = infrastructure_ca(base / "ca")
    pdp = base / "pdp"
    server_cert(pdp, "pdp", ["localhost", "127.0.0.1"], PDP_USER, ca)
    if not (pdp / "jwt.secret").exists():
        write(pdp / "jwt.secret", secrets.token_urlsafe(48), PDP_USER)
    if not (pdp / certs.CERT_FILE).exists():
        for path in certs.create_ca(pdp):
            os.chown(path, PDP_USER, PDP_USER)
        print("pdp: new operator CA")
    operator_ca = (pdp / certs.CERT_FILE).read_bytes()

    for pep_id, endpoint in endpoints.items():
        plcs = [asset for asset in assets if asset.pep_id == pep_id]
        tablet = next(asset for asset in assets if asset.asset_class == "field_tablet" and asset.zone == plcs[0].zone)
        pep_dir, tablet_dir = base / pep_id, base / tablet.id
        server_cert(pep_dir, pep_id, [PEP_TUNNEL_ADDRESS], PEP_USER, ca)
        write(pep_dir / certs.CERT_FILE, operator_ca, PEP_USER, secret=False)
        write(tablet_dir / "ca.crt", ca[0].public_bytes(serialization.Encoding.PEM), ROOT, secret=False)
        tunnel(pep_dir, tablet_dir, endpoint, str(tablet.address), [str(plc.front_address) for plc in plcs])
    print("ready")
    return 0


if __name__ == "__main__":
    sys.exit(main())
