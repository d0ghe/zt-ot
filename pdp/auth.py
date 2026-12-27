"""Identity: PEPs by mTLS client certificate, people by password, TOTP and bearer token.

    python -m pdp.auth enroll adm.ot

sets a subject's password and prints the TOTP secret for their authenticator app.
"""

import argparse
import base64
import getpass
import hashlib
import hmac
import os
import secrets
import sqlite3
import struct
import sys
import threading
import time
from collections.abc import Mapping
from typing import Any
from urllib.parse import quote

import jwt

from pdp import audit, models

TOKEN_TTL_S = 3600
TOKEN_ALGORITHM = "HS256"
TOKEN_AUDIENCE = "zt-ot-pdp"
MIN_SECRET_BYTES = 32
MIN_PASSWORD_LENGTH = 12

TOTP_STEP_S = 30
SCRYPT = {"n": 2**14, "r": 8, "p": 5}

# Set on the ASGI scope by the server from the verified TLS client certificate.
# Clients control headers, not the scope, so they cannot forge it.
PEER_CERT_KEY = "zt_ot.peer_cert"


# PEPs


def peer_name(scope: Mapping[str, Any]) -> str | None:
    """Common name of the verified client certificate, if there is exactly one."""
    cert = scope.get(PEER_CERT_KEY) or {}
    names = [value for rdn in cert.get("subject", ()) for key, value in rdn if key == "commonName"]
    return names[0] if len(names) == 1 else None


def is_pep(conn: sqlite3.Connection, name: str | None) -> bool:
    return conn.execute("SELECT 1 FROM assets WHERE pep_id = ?", (name,)).fetchone() is not None


# Passwords and TOTP


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    return f"{salt.hex()}${hashlib.scrypt(password.encode(), salt=salt, **SCRYPT).hex()}"


def verify_password(password: str, stored: str) -> bool:
    salt, digest = (bytes.fromhex(part) for part in stored.split("$"))
    return hmac.compare_digest(hashlib.scrypt(password.encode(), salt=salt, **SCRYPT), digest)


def totp(secret: str, step: int) -> str:
    """RFC 6238 code: SHA-1, 6 digits, which is what authenticator apps expect."""
    digest = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{number % 1_000_000:06d}"


def matching_step(secret: str, code: str, now: int) -> int | None:
    """Time step the code belongs to, allowing one step of clock drift either way."""
    current = now // TOTP_STEP_S
    for step in (current, current - 1, current + 1):
        if hmac.compare_digest(totp(secret, step).encode(), code.encode()):
            return step
    return None


# Checked when the subject is unknown, so that response time does not reveal who exists.
DUMMY_HASH = hash_password(secrets.token_hex(16))


def login(conn: sqlite3.Connection, subject_id: str, password: str, code: str, now: int) -> bool:
    """Check both factors and record the MFA time. Each TOTP code works once."""
    row = conn.execute(
        "SELECT password_hash, totp_secret FROM subjects WHERE id = ? AND active = 1", (subject_id,)
    ).fetchone()
    enrolled = row is not None and row["password_hash"] is not None and row["totp_secret"] is not None
    password_ok = verify_password(password, row["password_hash"] if enrolled else DUMMY_HASH)
    if not (enrolled and password_ok):
        return False
    step = matching_step(row["totp_secret"], code, now)
    if step is None:
        return False
    updated = conn.execute(
        "UPDATE subjects SET last_mfa_at = ?, last_totp_step = ?"
        " WHERE id = ? AND active = 1 AND (last_totp_step IS NULL OR last_totp_step < ?)",
        (now, step, subject_id, step),
    )
    return updated.rowcount == 1


def enroll(conn: sqlite3.Connection, subject_id: str, password: str) -> str:
    """Set new credentials and return the TOTP secret. Voids the previous MFA and tokens."""
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"password must have at least {MIN_PASSWORD_LENGTH} characters")
    secret = base64.b32encode(secrets.token_bytes(20)).decode()
    updated = conn.execute(
        "UPDATE subjects SET password_hash = ?, totp_secret = ?, last_mfa_at = NULL, last_totp_step = NULL,"
        " tokens_valid_from = ? WHERE id = ?",
        (hash_password(password), secret, int(time.time()), subject_id),
    )
    if updated.rowcount != 1:
        raise ValueError(f"unknown subject: {subject_id}")
    return secret


class LoginThrottle:
    """Limits login attempts per subject and address. An attempt counts before it is
    checked, so parallel guesses cannot slip past; a successful login clears the count."""

    def __init__(self, max_attempts: int = 5, period_s: int = 300) -> None:
        self.max_attempts = max_attempts
        self.period_s = period_s
        self._attempts: dict[tuple[str, str], list[int]] = {}
        self._lock = threading.Lock()

    def attempt(self, subject_id: str, address: str, now: int) -> bool:
        cutoff = now - self.period_s
        with self._lock:
            recent = {key: [at for at in times if at > cutoff] for key, times in self._attempts.items()}
            self._attempts = {key: times for key, times in recent.items() if times}
            times = self._attempts.setdefault((subject_id, address), [])
            if len(times) >= self.max_attempts:
                return False
            times.append(now)
            return True

    def succeeded(self, subject_id: str, address: str) -> None:
        with self._lock:
            self._attempts.pop((subject_id, address), None)


# Bearer tokens


def issue_token(secret: str, subject_id: str, now: int) -> str:
    claims = {"sub": subject_id, "aud": TOKEN_AUDIENCE, "iat": now, "exp": now + TOKEN_TTL_S}
    return jwt.encode(claims, secret, algorithm=TOKEN_ALGORITHM)


def void_tokens(conn: sqlite3.Connection, subject_id: str, now: int) -> None:
    """Make every token issued so far useless."""
    conn.execute("UPDATE subjects SET tokens_valid_from = ? WHERE id = ?", (now + 1, subject_id))


def token_subject(conn: sqlite3.Connection, secret: str, token: str) -> models.Subject | None:
    """The active subject a token belongs to. Role and status come from the database, not
    from the token, so disabling a subject takes effect at once."""
    try:
        claims = jwt.decode(
            token,
            secret,
            algorithms=[TOKEN_ALGORITHM],
            audience=TOKEN_AUDIENCE,
            options={"require": ["sub", "aud", "iat", "exp"]},
        )
    except jwt.InvalidTokenError:
        return None
    row = conn.execute(
        "SELECT * FROM subjects WHERE id = ? AND active = 1 AND tokens_valid_from <= ?", (claims["sub"], claims["iat"])
    ).fetchone()
    return models.Subject.from_row(row) if row else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m pdp.auth")
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("enroll", help="set a subject's password and TOTP secret")
    command.add_argument("subject_id")
    args = parser.parse_args(argv)

    password = getpass.getpass(f"New password for {args.subject_id}: ")
    if getpass.getpass("Repeat password: ") != password:
        print("passwords do not match", file=sys.stderr)
        return 1
    conn = models.connect(os.environ.get("ZT_DB", "ztot.db"))
    try:
        models.init_db(conn)
        with models.transaction(conn):
            secret = enroll(conn, args.subject_id, password)
            now = int(time.time())
            audit.event(
                conn, now, "admin", "local-console", args.subject_id, "enroll", "allow", "credentials_set", {}
            )
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 1
    finally:
        conn.close()
    print(f"TOTP secret: {secret}")
    print(f"otpauth://totp/zt-ot:{quote(args.subject_id)}?secret={secret}&issuer=zt-ot")
    return 0


if __name__ == "__main__":
    sys.exit(main())
