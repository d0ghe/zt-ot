"""Policy decision point: HTTP API and TLS server.

    python -m pdp.main

PEPs authenticate with a client certificate signed by ZT_TLS_CA. The certificate is
optional at the TLS layer, because administrators use the same port with a bearer
token, but /decide refuses every caller that does not present one.
"""

import json
import logging
import ssl
import time
from collections.abc import Callable
from ipaddress import AddressValueError, IPv4Address
from pathlib import Path
from typing import Annotated, Literal

import uvicorn
from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field
from uvicorn.protocols.http.h11_impl import H11Protocol

import tls
from pdp import audit, auth, certs, manage, models, policy, ui
from pdp.deps import (
    Conn,
    LoginFailed,
    LoginRequest,
    Settings,
    SettingsDep,
    client_address,
    log_event,
    log_in,
    logger,
    push_kill,
)
from pdp.manage import Actor, KillResponse

# How long requests in progress get when the PDP stops. Enough for a kill.
SHUTDOWN_TIMEOUT_S = 5


class LoginResponse(BaseModel):
    token: str
    expires_in: int


class WhoamiResponse(BaseModel):
    subject_id: str


class CertRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    csr_pem: str = Field(min_length=1, max_length=8192)


class CertResponse(BaseModel):
    serial: str
    certificate_pem: str
    not_after: int


class ReasonRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1, max_length=256)


class RevokeResponse(BaseModel):
    serial: str
    killed_sessions: list[KillResponse]


class ApprovalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approve: bool
    note: str = Field(default="", max_length=256)


class ApprovalResponse(BaseModel):
    state: Literal["approved", "denied"]


class TabletReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    health: Literal["healthy", "degraded", "unhealthy"]
    detail: str = Field(default="", max_length=256)


class HealthRequest(ReasonRequest):
    health: models.Health


class HealthResponse(BaseModel):
    asset_id: str
    health: models.Health
    killed_sessions: list[KillResponse]


# Dependencies


def require_pep(request: Request, conn: Conn) -> str:
    """X-Auth-User is only as good as whoever sent it, so only a PEP may send it."""
    name = auth.peer_name(request.scope)
    if not auth.is_pep(conn, name):
        logger.warning("refused %s from %s: peer certificate %r", request.url.path, client_address(request), name)
        raise HTTPException(403, "a PEP client certificate is required")
    return name


def field_address(request: Request, pep_id: Annotated[str, Depends(require_pep)]) -> IPv4Address:
    """Address of the client a PEP is speaking for."""
    try:
        return IPv4Address(request.headers.get("X-Client-IP", ""))
    except AddressValueError:
        raise HTTPException(422, "X-Client-IP must be an IPv4 address") from None


def login_address(request: Request, conn: Conn) -> str:
    """Where a login comes from. People in the field log in through their PEP, which
    reports their address; from anyone else the header means nothing."""
    if auth.is_pep(conn, auth.peer_name(request.scope)):
        return request.headers.get("X-Client-IP", client_address(request))[:64]
    return client_address(request)


BearerDep = Annotated[HTTPAuthorizationCredentials | None, Depends(HTTPBearer(auto_error=False))]


def token_subject(conn: Conn, settings: SettingsDep, credentials: BearerDep) -> models.Subject:
    subject = auth.token_subject(conn, settings.jwt_secret, credentials.credentials) if credentials else None
    if subject is None:
        raise HTTPException(401, "a valid bearer token is required", {"WWW-Authenticate": "Bearer"})
    return subject


TokenSubject = Annotated[models.Subject, Depends(token_subject)]


def require_admin(
    request: Request,
    conn: Conn,
    subject: TokenSubject,
) -> models.Subject:
    if subject.role != "admin":
        log_event(conn, request, "admin", subject.id, request.url.path, request.method, "deny", "not_admin")
        raise HTTPException(403, "the admin role is required")
    return subject


Pep = Annotated[str, Depends(require_pep)]
FieldAddress = Annotated[IPv4Address, Depends(field_address)]
Admin = Annotated[models.Subject, Depends(require_admin)]


def actor(request: Request, admin: models.Subject) -> Actor:
    return Actor(admin.id, client_address(request))


# Routes

router = APIRouter()


@router.post("/auth/login")
def login(
    body: LoginRequest,
    request: Request,
    conn: Conn,
    settings: SettingsDep,
    address: Annotated[str, Depends(login_address)],
) -> LoginResponse:
    try:
        token = log_in(request, conn, settings, body, address)
    except LoginFailed as exc:
        if str(exc) == "throttled":
            raise HTTPException(429, "too many attempts, try again later") from None
        raise HTTPException(401, "wrong username, password or code") from None
    return LoginResponse(token=token, expires_in=auth.TOKEN_TTL_S)


@router.get("/auth/whoami")
def whoami(pep_id: Pep, subject: TokenSubject) -> WhoamiResponse:
    """Lets a PEP find out whose token it was handed."""
    return WhoamiResponse(subject_id=subject.id)


@router.post("/pep/register")
def register_pep(pep_id: Pep, conn: Conn) -> list[models.Asset]:
    return policy.register_pep(conn, pep_id, int(time.time()))


@router.post("/pep/events", status_code=204)
def pep_event(body: policy.PepEvent, pep_id: Pep, conn: Conn) -> None:
    if not policy.record_event(conn, pep_id, body, int(time.time())):
        raise HTTPException(404, "no such session")


@router.post("/decide")
def decide(
    body: policy.DecideRequest,
    pep_id: Pep,
    conn: Conn,
    settings: SettingsDep,
    x_auth_user: Annotated[str, Header(min_length=1, max_length=64)],
) -> policy.DecideResponse:
    return policy.decide(
        conn, x_auth_user, pep_id, body, int(time.time()), settings.ttl_s, settings.monitor_stations
    )


@router.get("/policies")
def list_policies(admin: Admin, conn: Conn) -> list[models.Policy]:
    return [models.Policy.from_row(row) for row in conn.execute("SELECT * FROM policies ORDER BY id")]


@router.post("/policies", status_code=201)
def create_policy(body: models.Policy, request: Request, admin: Admin, conn: Conn) -> models.Policy:
    try:
        manage.create_policy(conn, body, actor(request, admin))
    except manage.Refused as exc:
        raise HTTPException(409, str(exc)) from None
    return body


@router.get("/decisions")
def list_decisions(
    admin: Admin,
    conn: Conn,
    kind: models.DecisionKind | None = None,
    subject_id: str | None = None,
    resource: str | None = None,
    action: str | None = None,
    verdict: models.Effect | None = None,
    mode: models.Mode | None = None,
    reason: str | None = None,
    session_id: str | None = None,
    since: Annotated[int | None, Query(ge=0)] = None,
    until: Annotated[int | None, Query(ge=0)] = None,
    before_id: Annotated[int | None, Query(ge=1)] = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
) -> list[models.Decision]:
    return audit.search(
        conn,
        since=since,
        until=until,
        before_id=before_id,
        limit=limit,
        kind=kind,
        subject_id=subject_id,
        resource=resource,
        action=action,
        verdict=verdict,
        mode=mode,
        reason=reason,
        session_id=session_id,
    )


@router.post("/sessions/{session_id}/kill")
def kill_session(session_id: str, body: ReasonRequest, request: Request, admin: Admin, conn: Conn) -> KillResponse:
    try:
        return manage.kill_and_push(conn, request.app.state.push_kill, session_id, admin.id, body.reason)
    except policy.SessionNotFound:
        raise HTTPException(404, "no such session") from None
    except policy.SessionEnded:
        raise HTTPException(409, "the session has already ended") from None


# Field access


@router.post("/certs", status_code=201)
def issue_cert(
    body: CertRequest, request: Request, address: FieldAddress, subject: TokenSubject, conn: Conn
) -> CertResponse:
    issuer: certs.Issuer = request.app.state.issuer
    tablet = policy.tablet_at(conn, address)
    try:
        cert, pem = certs.issue(conn, issuer, subject, tablet, body.csr_pem, int(time.time()))
    except certs.Refused as exc:
        reason = str(exc)
        log_event(
            conn, request, "admin", subject.id, subject.id, "issue_cert", "deny", reason, source_ip=str(address)
        )
        raise HTTPException(403, reason) from None
    return CertResponse(serial=cert.serial, certificate_pem=pem, not_after=cert.not_after)


@router.post("/certs/{serial}/revoke")
def revoke_cert(serial: str, body: ReasonRequest, request: Request, admin: Admin, conn: Conn) -> RevokeResponse:
    try:
        killed = manage.revoke_cert(conn, request.app.state.push_kill, serial, actor(request, admin), body.reason)
    except manage.NotFound:
        raise HTTPException(404, "no such valid certificate") from None
    return RevokeResponse(serial=serial, killed_sessions=killed)


@router.get("/approvals")
def list_approvals(subject: TokenSubject, conn: Conn) -> list[policy.PendingApproval]:
    if subject.role not in ("approver", "admin"):
        raise HTTPException(403, "the approver role is required")
    return policy.pending_approvals(conn, int(time.time()))


@router.post("/approvals/{approval_id}")
def decide_approval(approval_id: str, body: ApprovalRequest, subject: TokenSubject, conn: Conn) -> ApprovalResponse:
    try:
        outcome = policy.decide_approval(conn, approval_id, subject, body.approve, body.note, int(time.time()))
    except policy.ApprovalNotFound:
        raise HTTPException(404, "no such approval") from None
    if outcome not in ("approved", "denied"):
        raise HTTPException(409 if outcome == "approval_closed" else 403, outcome)
    return ApprovalResponse(state=outcome)


@router.post("/pep/refusals", status_code=204)
def report_refusal(refusal: policy.PepRefusal, pep_id: Pep, conn: Conn) -> None:
    policy.record_refusal(conn, pep_id, refusal, int(time.time()))


@router.post("/pep/tablet-health", status_code=204)
def report_tablet_health(body: TabletReport, address: FieldAddress, conn: Conn) -> None:
    tablet = policy.tablet_at(conn, address)
    if tablet is None:
        raise HTTPException(404, "unknown_tablet")
    if not policy.set_tablet_health(conn, tablet.id, body.health, tablet.id, body.detail, int(time.time())):
        raise HTTPException(409, "tablet_quarantined")


@router.post("/assets/{asset_id}/health")
def set_tablet_health(asset_id: str, body: HealthRequest, request: Request, admin: Admin, conn: Conn) -> HealthResponse:
    push = request.app.state.push_kill
    try:
        killed = manage.set_tablet_health(conn, push, asset_id, body.health, actor(request, admin), body.reason)
    except manage.NotFound:
        raise HTTPException(404, "no such tablet") from None
    return HealthResponse(asset_id=asset_id, health=body.health, killed_sessions=killed)


def require_files(settings: Settings, *names: str) -> None:
    for name in names:
        if not Path(getattr(settings, name)).is_file():
            raise ValueError(f"ZT_{name.upper()} must name an existing file")


def create_app(settings: Settings, push: Callable[[str, str, str], bool] | None = None) -> FastAPI:
    require_files(settings, "operator_ca_cert", "operator_ca_key")
    conn = models.connect(settings.db_path)
    try:
        models.init_db(conn)
        policy.monitor_stations(conn, settings.monitor_stations, int(time.time()))
    finally:
        conn.close()

    app = FastAPI(title="zt-ot PDP", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = settings
    app.state.throttle = auth.LoginThrottle()
    app.state.issuer = certs.Issuer(settings.operator_ca_cert, settings.operator_ca_key)
    app.state.push_kill = push or (lambda *args: push_kill(settings, *args))
    app.include_router(router)
    ui.install(app)
    return app


# Server


class PeerCertProtocol(H11Protocol):
    """Hands the verified client certificate to the application on the ASGI scope."""

    def connection_made(self, transport) -> None:
        super().connection_made(transport)
        ssl_object = transport.get_extra_info("ssl_object")
        cert = ssl_object.getpeercert() if ssl_object else None
        app = self.app

        async def with_peer_cert(scope, receive, send):
            scope[auth.PEER_CERT_KEY] = cert
            await app(scope, receive, send)

        self.app = with_peer_cert

    def shutdown(self) -> None:
        idle = self.cycle is None or self.cycle.response_complete
        super().shutdown()
        if idle:
            # A PEP does not answer the TLS goodbye on an idle connection. Waiting for it
            # would hold up a restart of the PDP for half a minute.
            self.transport.abort()


def server_config(settings: Settings, app: FastAPI) -> uvicorn.Config:
    require_files(settings, "tls_cert", "tls_key", "tls_ca")
    logger.info(json.dumps({"event": "tls", "groups": tls.require(settings.tls_groups)}))

    def tls13_only(config: uvicorn.Config, default: Callable[[], ssl.SSLContext]) -> ssl.SSLContext:
        context = default()
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        return context

    return uvicorn.Config(
        app,
        host=settings.host,
        port=settings.port,
        http=PeerCertProtocol,
        ws="none",
        ssl_certfile=settings.tls_cert,
        ssl_keyfile=settings.tls_key,
        ssl_ca_certs=settings.tls_ca,
        ssl_cert_reqs=ssl.CERT_OPTIONAL,
        ssl_context_factory=tls13_only,
        proxy_headers=False,
        server_header=False,
        timeout_graceful_shutdown=SHUTDOWN_TIMEOUT_S,
    )


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    settings = Settings.from_env()
    uvicorn.Server(server_config(settings, create_app(settings))).run()


if __name__ == "__main__":
    main()
