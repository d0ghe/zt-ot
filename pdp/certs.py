"""Client certificates for operators in the field.

    python -m pdp.certs init-ca /etc/zt-ot

creates the operator CA. It is separate from the CA that PEPs and the PDP trust each
other by, so an operator's certificate can never pass for a PEP's.

The key pair is made on the tablet and only the signing request travels. A certificate
lasts until the end of the operator's shift and for 8 hours at most. It is pinned: only
the one certificate named in the operator's record counts, so issuing a new one or
revoking it ends the old one without any revocation list.
"""

import argparse
import datetime
import os
import sqlite3
import sys
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from pdp import audit
from pdp.models import MAX_CERT_LIFETIME_S, Asset, ClientCert, Subject, insert, transaction
from pdp.policy import window_remaining

CA_NAME = "zt-ot operator CA"
CA_LIFETIME = datetime.timedelta(days=730)
CERT_FILE, KEY_FILE = "operator-ca.crt", "operator-ca.key"

# A login this recent is needed to get a certificate.
MFA_MAX_AGE_S = 900
# Certificates start a little in the past, for PEPs whose clock is slow.
CLOCK_SKEW_S = 60


class Refused(Exception):
    pass


def utc(at: int) -> datetime.datetime:
    return datetime.datetime.fromtimestamp(at, datetime.UTC)


def key_usage(*, signs_certs: bool) -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=not signs_certs,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=signs_certs,
        crl_sign=signs_certs,
        encipher_only=False,
        decipher_only=False,
    )


class Issuer:
    """The operator CA."""

    def __init__(self, cert_path: str | Path, key_path: str | Path) -> None:
        self.cert = x509.load_pem_x509_certificate(Path(cert_path).read_bytes())
        self.key = serialization.load_pem_private_key(Path(key_path).read_bytes(), password=None)
        if not self.cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise ValueError(f"{cert_path} is not a CA certificate")
        if self.key.public_key() != self.cert.public_key():
            raise ValueError(f"{key_path} does not belong to {cert_path}")

    def sign(self, public_key, subject_id: str, not_before: int, not_after: int) -> x509.Certificate:
        return (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_id)]))
            .issuer_name(self.cert.subject)
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(utc(not_before))
            .not_valid_after(utc(not_after))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(key_usage(signs_certs=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(self.cert.public_key()), critical=False
            )
            .sign(self.key, hashes.SHA256())
        )


def requested_key(csr_pem: str):
    """The public key of a signing request. Everything else in it is ignored: who the
    certificate names and what it may do is for the PDP to say."""
    try:
        csr = x509.load_pem_x509_csr(csr_pem.encode())
        key = csr.public_key()
        valid = csr.is_signature_valid
    except (ValueError, UnsupportedAlgorithm, InvalidSignature):
        raise Refused("bad_csr") from None
    strong = (
        isinstance(key, ed25519.Ed25519PublicKey)
        or (isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, (ec.SECP256R1, ec.SECP384R1)))
        or (isinstance(key, rsa.RSAPublicKey) and key.key_size >= 2048)
    )
    if not valid or not strong:
        raise Refused("bad_csr")
    return key


def issue(
    conn: sqlite3.Connection, issuer: Issuer, subject: Subject, tablet: Asset | None, csr_pem: str, now: int
) -> tuple[ClientCert, str]:
    """Issue a certificate, pin it to the operator's record and void the previous one."""
    if tablet is None:
        raise Refused("unknown_tablet")
    if tablet.health == "unhealthy":
        raise Refused("tablet_unhealthy")
    if subject.assigned_station is None or subject.shift_window is None:
        raise Refused("no_assignment")
    if subject.last_mfa_at is None or now - subject.last_mfa_at >= MFA_MAX_AGE_S:
        raise Refused("mfa_stale")
    shift_left = window_remaining(subject.shift_window, now)
    if shift_left == 0:
        raise Refused("off_shift")
    key = requested_key(csr_pem)

    not_before = now - CLOCK_SKEW_S
    not_after = min(not_before + MAX_CERT_LIFETIME_S, now + shift_left)
    signed = issuer.sign(key, subject.id, not_before, not_after)
    cert = ClientCert(
        serial=f"{signed.serial_number:x}",
        subject_id=subject.id,
        tablet_id=tablet.id,
        fingerprint_sha256=signed.fingerprint(hashes.SHA256()).hex(),
        not_before=not_before,
        not_after=not_after,
        issued_at=now,
        issued_by=subject.id,
    )
    with transaction(conn):
        conn.execute(
            "UPDATE client_certs SET revoked_at = ?, revoked_reason = 'superseded'"
            " WHERE subject_id = ? AND revoked_at IS NULL",
            (now, subject.id),
        )
        insert(conn, cert)
        conn.execute("UPDATE subjects SET pinned_cert_serial = ? WHERE id = ?", (cert.serial, subject.id))
        audit.event(
            conn,
            now,
            "admin",
            subject.id,
            subject.id,
            "issue_cert",
            "allow",
            "cert_issued",
            {"serial": cert.serial, "tablet_id": tablet.id, "not_after": not_after},
        )
    return cert, signed.public_bytes(serialization.Encoding.PEM).decode()


def revoke(conn: sqlite3.Connection, serial: str, by: str, reason: str, now: int) -> bool:
    """Revoke and unpin a certificate. Returns False if it is unknown or already void."""
    with transaction(conn):
        revoked = conn.execute(
            "UPDATE client_certs SET revoked_at = ?, revoked_reason = ? WHERE serial = ? AND revoked_at IS NULL",
            (now, reason, serial),
        )
        if revoked.rowcount != 1:
            return False
        subject_id = conn.execute("SELECT subject_id FROM client_certs WHERE serial = ?", (serial,)).fetchone()[0]
        conn.execute("UPDATE subjects SET pinned_cert_serial = NULL WHERE pinned_cert_serial = ?", (serial,))
        context = {"serial": serial, "note": reason}
        audit.event(conn, now, "admin", by, subject_id, "revoke_cert", "allow", "cert_revoked", context)
    return True


def create_ca(directory: Path) -> tuple[Path, Path]:
    """Create the operator CA. Never overwrites one that exists."""
    now = datetime.datetime.now(datetime.UTC)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, CA_NAME)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(seconds=CLOCK_SKEW_S))
        .not_valid_after(now + CA_LIFETIME)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(key_usage(signs_certs=True), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    directory.mkdir(parents=True, exist_ok=True)
    cert_path, key_path = directory / CERT_FILE, directory / KEY_FILE
    if cert_path.exists():
        raise FileExistsError(cert_path)
    with open(os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as file:
        file.write(key_pem)
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m pdp.certs")
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("init-ca", help="create the operator CA")
    command.add_argument("directory", type=Path)
    args = parser.parse_args(argv)
    try:
        cert_path, key_path = create_ca(args.directory)
    except FileExistsError as exc:
        print(f"{exc.filename or exc} already exists", file=sys.stderr)
        return 1
    print(f"{cert_path}: give this to every PEP as ZT_OPERATOR_CA")
    print(f"{key_path}: keep this on the PDP")
    return 0


if __name__ == "__main__":
    sys.exit(main())
