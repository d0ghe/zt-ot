import base64
import json
import time

import jwt
import pytest
from conftest import JWT_SECRET, PASSWORD

from pdp import audit, auth

RFC_SECRET = base64.b32encode(b"12345678901234567890").decode()
NOW = 1_780_000_000


@pytest.fixture
def secret(conn):
    return auth.enroll(conn, "op.lena", PASSWORD)


def code(secret, now=NOW):
    return auth.totp(secret, now // auth.TOTP_STEP_S)


# TOTP


@pytest.mark.parametrize(
    ("at", "expected"),
    [(59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (20000000000, "353130")],
)
def test_totp_matches_the_rfc_6238_vectors(at, expected):
    assert auth.totp(RFC_SECRET, at // 30) == expected


def test_totp_tolerates_one_step_of_drift():
    step = NOW // 30
    for drift, accepted in [(-2, False), (-1, True), (0, True), (1, True), (2, False)]:
        found = auth.matching_step(RFC_SECRET, auth.totp(RFC_SECRET, step + drift), NOW)
        assert found == (step + drift if accepted else None)


# Login


def test_login_records_the_mfa_time(conn, secret):
    assert auth.login(conn, "op.lena", PASSWORD, code(secret), NOW)
    assert conn.execute("SELECT last_mfa_at FROM subjects WHERE id = 'op.lena'").fetchone()[0] == NOW


def test_a_code_works_once(conn, secret):
    assert auth.login(conn, "op.lena", PASSWORD, code(secret), NOW)
    assert not auth.login(conn, "op.lena", PASSWORD, code(secret), NOW + 1)
    assert not auth.login(conn, "op.lena", PASSWORD, code(secret, NOW - 30), NOW + 1)
    assert auth.login(conn, "op.lena", PASSWORD, code(secret, NOW + 30), NOW + 30)


def test_both_factors_are_required(conn, secret):
    wrong = f"{(int(code(secret)) + 1) % 1_000_000:06d}"
    assert not auth.login(conn, "op.lena", "wrong password", code(secret), NOW)
    assert not auth.login(conn, "op.lena", PASSWORD, wrong, NOW)
    assert conn.execute("SELECT last_mfa_at FROM subjects WHERE id = 'op.lena'").fetchone()[0] is None


def test_unknown_unenrolled_and_disabled_subjects_cannot_log_in(conn, secret):
    assert not auth.login(conn, "nobody", PASSWORD, "000000", NOW)
    assert not auth.login(conn, "op.marek", PASSWORD, "000000", NOW)
    conn.execute("UPDATE subjects SET active = 0 WHERE id = 'op.lena'")
    assert not auth.login(conn, "op.lena", PASSWORD, code(secret), NOW)


def test_enrolling_again_voids_the_old_credentials(conn, secret):
    assert auth.login(conn, "op.lena", PASSWORD, code(secret), NOW)
    auth.enroll(conn, "op.lena", PASSWORD)
    assert conn.execute("SELECT last_mfa_at FROM subjects WHERE id = 'op.lena'").fetchone()[0] is None
    assert not auth.login(conn, "op.lena", PASSWORD, code(secret, NOW + 60), NOW + 60)


def test_enroll_rejects_bad_input(conn):
    with pytest.raises(ValueError, match="at least"):
        auth.enroll(conn, "op.lena", "short")
    with pytest.raises(ValueError, match="unknown subject"):
        auth.enroll(conn, "nobody", PASSWORD)


def test_password_hashes_are_salted():
    first, second = auth.hash_password(PASSWORD), auth.hash_password(PASSWORD)
    assert first != second
    assert PASSWORD not in first
    assert auth.verify_password(PASSWORD, first) and auth.verify_password(PASSWORD, second)


def test_enroll_command(conn, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ZT_DB", str(tmp_path / "ztot.db"))
    monkeypatch.setattr(auth.getpass, "getpass", lambda prompt: PASSWORD)
    assert auth.main(["enroll", "adm.ot"]) == 0
    printed = capsys.readouterr().out
    secret = conn.execute("SELECT totp_secret FROM subjects WHERE id = 'adm.ot'").fetchone()[0]
    assert f"otpauth://totp/zt-ot:adm.ot?secret={secret}" in printed
    logged = audit.search(conn)[0]
    assert (logged.kind, logged.resource, logged.action) == ("admin", "adm.ot", "enroll")
    assert auth.main(["enroll", "nobody"]) == 1
    answers = iter([PASSWORD, PASSWORD + "x"])
    monkeypatch.setattr(auth.getpass, "getpass", lambda prompt: next(answers))
    assert auth.main(["enroll", "adm.ot"]) == 1


def test_throttle():
    throttle = auth.LoginThrottle(max_attempts=2, period_s=60)
    assert throttle.attempt("a", "ip", 0) and throttle.attempt("a", "ip", 1)
    assert not throttle.attempt("a", "ip", 2)
    assert throttle.attempt("b", "ip", 2) and throttle.attempt("a", "other", 2)
    assert throttle.attempt("a", "ip", 60)
    throttle.succeeded("a", "ip")
    assert throttle.attempt("a", "ip", 61) and throttle.attempt("a", "ip", 61)


# Tokens


def test_token_names_its_subject(conn):
    token = auth.issue_token(JWT_SECRET, "adm.ot", int(time.time()))
    assert auth.token_subject(conn, JWT_SECRET, token).id == "adm.ot"


def b64(data):
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


def test_forged_tokens_are_rejected(conn):
    now = int(time.time())
    claims = {"sub": "adm.ot", "aud": auth.TOKEN_AUDIENCE, "iat": now, "exp": now + 600}
    assert auth.token_subject(conn, JWT_SECRET, jwt.encode(claims, JWT_SECRET, "HS256"))
    forged = {
        "alg none": f"{b64({'alg': 'none', 'typ': 'JWT'})}.{b64(claims)}.",
        "alg NONE": f"{b64({'alg': 'NONE', 'typ': 'JWT'})}.{b64(claims)}.",
        "other algorithm": jwt.encode(claims, JWT_SECRET * 2, "HS512"),
        "other key": jwt.encode(claims, "x" * 40, "HS256"),
        "expired": jwt.encode(claims | {"exp": now - 1}, JWT_SECRET, "HS256"),
        "other audience": jwt.encode(claims | {"aud": "pep"}, JWT_SECRET, "HS256"),
        "unknown subject": jwt.encode(claims | {"sub": "nobody"}, JWT_SECRET, "HS256"),
        "garbage": "not-a-token",
    }
    for missing in claims:
        rest = {key: value for key, value in claims.items() if key != missing}
        forged[f"no {missing}"] = jwt.encode(rest, JWT_SECRET, "HS256")
    accepted = [name for name, token in forged.items() if auth.token_subject(conn, JWT_SECRET, token)]
    assert accepted == []


def test_token_dies_with_its_subject(conn):
    token = auth.issue_token(JWT_SECRET, "eng.karl", int(time.time()))
    conn.execute("UPDATE subjects SET active = 0 WHERE id = 'eng.karl'")
    assert auth.token_subject(conn, JWT_SECRET, token) is None


# PEP identity


def cert(*names):
    return {auth.PEER_CERT_KEY: {"subject": tuple((("commonName", name),) for name in names)}}


def test_peer_name():
    assert auth.peer_name(cert("pep-station-1")) == "pep-station-1"
    assert auth.peer_name(cert("pep-station-1", "pep-station-2")) is None
    assert auth.peer_name({}) is None
    assert auth.peer_name({auth.PEER_CERT_KEY: None}) is None
    assert auth.peer_name({auth.PEER_CERT_KEY: {}}) is None


def test_only_names_that_front_assets_are_peps(conn):
    assert auth.is_pep(conn, "pep-station-1")
    assert not auth.is_pep(conn, "pdp")
    assert not auth.is_pep(conn, None)
