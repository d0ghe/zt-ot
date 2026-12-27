import time

import pytest
from conftest import signing_request
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from test_policy import NOW, berlin

from pdp import audit, certs, models, policy

TABLET = "tab-s1-01"


@pytest.fixture
def issuer(operator_ca):
    return certs.Issuer(*operator_ca)


@pytest.fixture
def ready(conn):
    """op.lena logged in a minute ago, on shift until 14:00."""
    conn.execute("UPDATE subjects SET last_mfa_at = ? WHERE id = 'op.lena'", (NOW - 60,))


@pytest.fixture
def issue(conn, issuer, ready):
    def run(subject_id="op.lena", tablet_id=TABLET, now=NOW, csr=None):
        subject = policy.fetch(conn, models.Subject, subject_id)
        tablet = policy.fetch(conn, models.Asset, tablet_id)
        return certs.issue(conn, issuer, subject, tablet, csr or signing_request()[1], now)

    return run


def pinned(conn, subject_id="op.lena"):
    return conn.execute("SELECT pinned_cert_serial FROM subjects WHERE id = ?", (subject_id,)).fetchone()[0]


# Issuing


def test_certificate_names_the_operator_whatever_the_request_says(conn, issuer, issue):
    key, csr = signing_request(name="adm.ot")
    record, pem = issue(csr=csr)
    cert = x509.load_pem_x509_certificate(pem.encode())
    cert.verify_directly_issued_by(issuer.cert)
    assert [a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)] == ["op.lena"]
    assert cert.public_key() == key.public_key()
    assert list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value) == [
        ExtendedKeyUsageOID.CLIENT_AUTH
    ]
    assert not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    assert record.fingerprint_sha256 == cert.fingerprint(hashes.SHA256()).hex()
    assert record.serial == f"{cert.serial_number:x}"
    assert (record.tablet_id, record.issued_by) == (TABLET, "op.lena")
    assert int(cert.not_valid_after_utc.timestamp()) == record.not_after


def test_certificate_ends_with_the_shift(issue):
    assert issue()[0].not_after == berlin("2026-05-27T14:00")


def test_certificate_never_lasts_longer_than_8_hours(conn, issue):
    window = models.Window(days=["wed"], start="06:00", end="23:00", tz="Europe/Berlin")
    conn.execute("UPDATE subjects SET shift_window = ? WHERE id = 'op.lena'", (window.model_dump_json(),))
    record, pem = issue()
    cert = x509.load_pem_x509_certificate(pem.encode())
    assert (cert.not_valid_after_utc - cert.not_valid_before_utc).total_seconds() == 8 * 3600
    assert record.not_after - record.not_before == 8 * 3600


def test_new_certificate_is_pinned_and_voids_the_old_one(conn, issue):
    first, _ = issue()
    assert pinned(conn) == first.serial
    second, _ = issue(now=NOW + 5)
    assert pinned(conn) == second.serial
    row = conn.execute("SELECT * FROM client_certs WHERE serial = ?", (first.serial,)).fetchone()
    assert (row["revoked_at"], row["revoked_reason"]) == (NOW + 5, "superseded")
    assert [d.reason for d in audit.search(conn, kind="admin")] == ["cert_issued"] * 2


@pytest.mark.parametrize(
    ("statement", "reason"),
    [
        ("UPDATE assets SET health = 'unhealthy', health_checked_at = 1 WHERE id = 'tab-s1-01'", "tablet_unhealthy"),
        ("UPDATE subjects SET assigned_station = NULL, shift_window = NULL WHERE id = 'op.lena'", "no_assignment"),
        ("UPDATE subjects SET last_mfa_at = NULL WHERE id = 'op.lena'", "mfa_stale"),
        (f"UPDATE subjects SET last_mfa_at = {NOW - 900} WHERE id = 'op.lena'", "mfa_stale"),
    ],
)
def test_refusals(conn, issue, statement, reason):
    conn.execute(statement)
    with pytest.raises(certs.Refused, match=reason):
        issue()
    assert conn.execute("SELECT count(*) FROM client_certs").fetchone()[0] == 0


def test_no_certificate_off_shift_or_outside_a_tablet(conn, issue):
    evening = berlin("2026-05-27T14:00")
    conn.execute("UPDATE subjects SET last_mfa_at = ? WHERE id = 'op.lena'", (evening,))
    with pytest.raises(certs.Refused, match="off_shift"):
        issue(now=evening)
    with pytest.raises(certs.Refused, match="unknown_tablet"):
        issue(tablet_id="nowhere")


@pytest.mark.parametrize("key", [ed25519.Ed25519PrivateKey.generate(), ec.generate_private_key(ec.SECP384R1())])
def test_other_strong_keys_are_accepted(issue, key):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")])
    digest = None if isinstance(key, ed25519.Ed25519PrivateKey) else hashes.SHA256()
    csr = x509.CertificateSigningRequestBuilder().subject_name(name).sign(key, digest)
    issue(csr=csr.public_bytes(certs.serialization.Encoding.PEM).decode())


def with_broken_signature(csr):
    der = bytearray(x509.load_pem_x509_csr(csr.encode()).public_bytes(certs.serialization.Encoding.DER))
    der[-1] ^= 1
    broken = x509.load_der_x509_csr(bytes(der))
    assert not broken.is_signature_valid
    return broken.public_bytes(certs.serialization.Encoding.PEM).decode()


def test_weak_keys_and_broken_requests_are_refused(issue):
    weak = [
        rsa.generate_private_key(public_exponent=65537, key_size=1024),
        ec.generate_private_key(ec.SECP192R1()),
    ]
    requests = [signing_request(key)[1] for key in weak]
    # Without a valid signature, nobody has shown that they hold the key.
    requests += ["no", with_broken_signature(signing_request()[1])]
    for csr in requests:
        with pytest.raises(certs.Refused, match="bad_csr"):
            issue(csr=csr)


# Revoking


def test_revoked_certificate_is_unpinned(conn, issue):
    record, _ = issue()
    assert certs.revoke(conn, record.serial, "adm.ot", "tablet lost", NOW + 5)
    assert pinned(conn) is None
    row = conn.execute("SELECT * FROM client_certs").fetchone()
    assert (row["revoked_at"], row["revoked_reason"]) == (NOW + 5, "tablet lost")
    entry = audit.search(conn)[0]
    assert (entry.subject_id, entry.resource, entry.reason) == ("adm.ot", "op.lena", "cert_revoked")
    assert not certs.revoke(conn, record.serial, "adm.ot", "again", NOW + 6)
    assert not certs.revoke(conn, "unknown", "adm.ot", "x", NOW + 6)


def test_revoking_an_old_certificate_leaves_the_pinned_one_alone(conn, issue):
    first, _ = issue()
    second, _ = issue()
    assert not certs.revoke(conn, first.serial, "adm.ot", "x", NOW)
    assert pinned(conn) == second.serial


# The CA


def test_ca_is_created_once(tmp_path, capsys):
    assert certs.main(["init-ca", str(tmp_path / "new")]) == 0
    cert, key = tmp_path / "new" / certs.CERT_FILE, tmp_path / "new" / certs.KEY_FILE
    before = key.read_bytes(), cert.read_bytes()
    certs.Issuer(cert, key)
    assert certs.main(["init-ca", str(tmp_path / "new")]) == 1
    cert.unlink()
    assert certs.main(["init-ca", str(tmp_path / "new")]) == 1
    assert key.read_bytes() == before[0]
    assert "already exists" in capsys.readouterr().err


def test_issuer_needs_a_ca_and_its_own_key(tmp_path, operator_ca, ca):
    other = certs.create_ca(tmp_path)
    with pytest.raises(ValueError, match="does not belong"):
        certs.Issuer(operator_ca[0], other[1])
    with pytest.raises(ValueError, match="not a CA"):
        certs.Issuer(*ca.issue(f"leaf-{time.time_ns()}"))
