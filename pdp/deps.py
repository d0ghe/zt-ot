"""What the API and the admin pages share: settings, database access, login and logging."""

import logging
import os
import sqlite3
import ssl
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Any
from zoneinfo import ZoneInfo

import httpx2
from fastapi import Depends, Request
from pydantic import BaseModel, ConfigDict, Field

from pdp import audit, auth, models, policy

logger = logging.getLogger("pdp")

KILL_TIMEOUT_S = 3


@dataclass(frozen=True)
class Settings:
    jwt_secret: str = field(repr=False)
    db_path: str = "ztot.db"
    ttl_s: int = policy.DEFAULT_TTL_S
    pep_url: str = "https://{pep_id}:9443"
    tls_cert: str = ""
    tls_key: str = ""
    tls_ca: str = ""
    operator_ca_cert: str = ""
    operator_ca_key: str = ""
    # Key exchange that TLS must offer, and nothing else. Empty leaves it to OpenSSL.
    tls_groups: str = ""
    host: str = "0.0.0.0"
    port: int = 8443
    # Time zone of the admin pages.
    tz: str = "UTC"
    # Stations whose denials are only logged, for the time a plant is being moved over.
    monitor_stations: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if len(self.jwt_secret.encode()) < auth.MIN_SECRET_BYTES:
            raise ValueError(f"ZT_JWT_SECRET must have at least {auth.MIN_SECRET_BYTES} bytes")
        if self.ttl_s <= 0:
            raise ValueError("ZT_TTL_S must be positive")
        try:
            ZoneInfo(self.tz)
        except (KeyError, ValueError, OSError):
            raise ValueError(f"ZT_TZ is not a time zone: {self.tz}") from None

    @classmethod
    def from_env(cls) -> "Settings":
        env = os.environ
        secret_file = env.get("ZT_JWT_SECRET_FILE")
        return cls(
            jwt_secret=Path(secret_file).read_text().strip() if secret_file else env.get("ZT_JWT_SECRET", ""),
            db_path=env.get("ZT_DB", cls.db_path),
            ttl_s=int(env.get("ZT_TTL_S", cls.ttl_s)),
            pep_url=env.get("ZT_PEP_URL", cls.pep_url),
            tls_cert=env.get("ZT_TLS_CERT", ""),
            tls_key=env.get("ZT_TLS_KEY", ""),
            tls_ca=env.get("ZT_TLS_CA", ""),
            operator_ca_cert=env.get("ZT_OPERATOR_CA_CERT", ""),
            operator_ca_key=env.get("ZT_OPERATOR_CA_KEY", ""),
            tls_groups=env.get("ZT_TLS_GROUPS", ""),
            host=env.get("ZT_HOST", cls.host),
            port=int(env.get("ZT_PORT", cls.port)),
            tz=env.get("ZT_TZ", cls.tz),
            monitor_stations=frozenset(env.get("ZT_MONITOR_STATIONS", "").replace(",", " ").split()),
        )


def push_kill(settings: Settings, pep_id: str, session_id: str, reason: str) -> bool:
    """Tell a PEP to drop a session. Returns whether the PEP confirmed it."""
    url = settings.pep_url.format(pep_id=pep_id) + "/kill"
    try:
        context = ssl.create_default_context(cafile=settings.tls_ca)
        context.load_cert_chain(settings.tls_cert, settings.tls_key)
        response = httpx2.post(
            url,
            json={"session_id": session_id, "reason": reason},
            verify=context,
            timeout=KILL_TIMEOUT_S,
            trust_env=False,
        )
    except (httpx2.HTTPError, OSError) as exc:
        logger.error("kill of session %s not delivered to %s: %s", session_id, pep_id, exc)
        return False
    if response.status_code != 200:
        logger.error("kill of session %s refused by %s: HTTP %s", session_id, pep_id, response.status_code)
        return False
    return True


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_conn(settings: Annotated[Settings, Depends(get_settings)]) -> Iterator[sqlite3.Connection]:
    conn = models.connect(settings.db_path)
    try:
        yield conn
    finally:
        conn.close()


SettingsDep = Annotated[Settings, Depends(get_settings)]
Conn = Annotated[sqlite3.Connection, Depends(get_conn)]


def client_address(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def log_event(
    conn: sqlite3.Connection,
    request: Request,
    kind: str,
    subject_id: str,
    resource: str,
    action: str,
    verdict: str,
    reason: str,
    ttl_s: int = 0,
    started: float | None = None,
    **context: Any,
) -> None:
    """Log something other than an access decision: a login or an administrative act."""
    audit.event(
        conn,
        int(time.time()),
        kind,
        subject_id,
        resource,
        action,
        verdict,
        reason,
        {"source_ip": client_address(request)} | context,
        log_level="info" if verdict == "allow" and kind == "login" else "warning",
        ttl_s=ttl_s,
        started=started,
    )


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)
    totp: str = Field(pattern=r"^[0-9]{6}$")


class LoginFailed(Exception):
    """With the reason: throttled or bad_credentials."""


def log_in(request: Request, conn: sqlite3.Connection, settings: Settings, login: LoginRequest, address: str) -> str:
    """Check a login, log it and return a token."""
    started = time.perf_counter()
    now = int(time.time())
    throttle: auth.LoginThrottle = request.app.state.throttle

    def log(verdict: str, reason: str, ttl_s: int = 0) -> None:
        name = login.username
        log_event(conn, request, "login", name, "pdp", "login", verdict, reason, ttl_s, started, source_ip=address)

    if not throttle.attempt(login.username, address, now):
        log("deny", "throttled")
        raise LoginFailed("throttled")
    if not auth.login(conn, login.username, login.password, login.totp, now):
        log("deny", "bad_credentials")
        raise LoginFailed("bad_credentials")
    throttle.succeeded(login.username, address)
    log("allow", "mfa_ok", auth.TOKEN_TTL_S)
    return auth.issue_token(settings.jwt_secret, login.username, now)
