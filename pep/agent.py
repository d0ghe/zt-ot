"""Policy enforcement point: the only way to a PLC.

    python -m pep.agent

A client asks the HTTPS API for a session, and the PEP asks the PDP. If the PDP allows
it, the client may connect to the PLC's front address, which this process holds. The PEP
opens its own connection to the PLC and passes requests on one by one, as long as the
session's action permits them. Sessions that need a second person's approval are held
back in pep/approval.py until they have it.

When the PDP cannot be reached, no session is opened. Sessions that are already open stay
up until their cap, because cutting a running PLC connection is worse than a late decision.
"""

import asyncio
import hashlib
import json
import logging
import os
import signal
import socket
import ssl
import time
from collections import OrderedDict
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager, suppress
from dataclasses import dataclass, replace
from functools import partial
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import Annotated, Any, Literal

import httpx2
import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi import Path as UrlPath
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError
from uvicorn.protocols.http.h11_impl import H11Protocol

import tls
from pep.approval import PendingSession
from pep.protocols import PROTOCOLS, Malformed, permits

logger = logging.getLogger("pep")

PEER_CERT_KEY = "zt_ot.peer_cert"
PEER_CERT_SHA256_KEY = "zt_ot.peer_cert_sha256"
PLC_CONNECT_TIMEOUT_S = 5
MAX_WAITING_EVENTS = 10_000
MAX_REMEMBERED_ENDS = 1_000

# Seconds idle before the first probe, seconds between probes, probes before giving up.
# The PLC side is probed often: it keeps an idle connection from being timed out by the
# PLC or a switch while the PDP is away, and a dead PLC is noticed within 40 seconds.
PLC_KEEPALIVE = (10, 5, 6)
# The field side is patient, since a tablet may be out of coverage for minutes.
CLIENT_KEEPALIVE = (60, 30, 10)


def log(level: int, event: str, **fields: Any) -> None:
    logger.log(level, json.dumps({"event": event} | fields, default=str))


@dataclass(frozen=True)
class Settings:
    pep_id: str
    pdp_url: str
    tls_cert: str
    tls_key: str
    tls_ca: str
    # Issues the operators' client certificates, and nothing else.
    operator_ca: str
    source_zones: tuple[tuple[IPv4Network, str], ...]
    pdp_name: str = "pdp"
    # Key exchange that TLS must offer, and nothing else. Empty leaves it to OpenSSL.
    tls_groups: str = ""
    api_host: str = "0.0.0.0"
    api_port: int = 8443
    kill_host: str = "0.0.0.0"
    kill_port: int = 9443
    pdp_timeout_s: float = 3
    # How often to try an unreachable PDP again.
    retry_s: float = 5
    # How long a session waits for its client to connect, or to come back after closing.
    grace_s: float = 60
    tick_s: float = 1

    def __post_init__(self) -> None:
        for name in ("tls_cert", "tls_key", "tls_ca", "operator_ca"):
            if not Path(getattr(self, name)).is_file():
                raise ValueError(f"ZT_{name.upper()} must name an existing file")
        if not self.source_zones:
            raise ValueError("ZT_SOURCE_ZONES must name at least one network")

    @classmethod
    def from_env(cls) -> "Settings":
        env = os.environ
        missing = [name for name in ("ZT_PEP_ID", "ZT_PDP_URL", "ZT_SOURCE_ZONES") if not env.get(name)]
        if missing:
            raise ValueError(f"{', '.join(missing)} must be set")
        return cls(
            pep_id=env["ZT_PEP_ID"],
            pdp_url=env["ZT_PDP_URL"],
            tls_cert=env.get("ZT_TLS_CERT", ""),
            tls_key=env.get("ZT_TLS_KEY", ""),
            tls_ca=env.get("ZT_TLS_CA", ""),
            operator_ca=env.get("ZT_OPERATOR_CA", ""),
            source_zones=parse_zones(env["ZT_SOURCE_ZONES"]),
            pdp_name=env.get("ZT_PDP_NAME", cls.pdp_name),
            tls_groups=env.get("ZT_TLS_GROUPS", ""),
            api_host=env.get("ZT_API_HOST", cls.api_host),
            api_port=int(env.get("ZT_API_PORT", cls.api_port)),
            kill_host=env.get("ZT_KILL_HOST", cls.kill_host),
            kill_port=int(env.get("ZT_KILL_PORT", cls.kill_port)),
        )


def parse_zones(text: str) -> tuple[tuple[IPv4Network, str], ...]:
    """Parse "10.20.0.0/24=field,10.40.0.0/24=engineering", most specific network first."""
    zones = []
    for item in text.split(","):
        network, _, name = item.strip().partition("=")
        if not name:
            raise ValueError(f"expected network=zone, got {item!r}")
        zones.append((IPv4Network(network), name))
    return tuple(sorted(zones, key=lambda zone: -zone[0].prefixlen))


def source_zone(zones: tuple[tuple[IPv4Network, str], ...], address: str) -> str | None:
    return next((name for network, name in zones if IPv4Address(address) in network), None)


# Talking to the PDP


class PdpUnreachable(Exception):
    """No usable answer: a network or TLS error, a timeout, or a failure inside the PDP."""


class Asset(BaseModel):
    id: str
    asset_class: Literal["iec104_rtu", "modbus_plc", "s7_plc"]
    address: IPv4Address
    port: int
    front_address: IPv4Address


class Decision(BaseModel):
    verdict: Literal["allow", "deny"]
    reason: str
    ttl_s: int = Field(ge=0)
    session_id: str | None = None
    expires_in_s: int | None = None
    # Set while the session waits for a second person.
    approval_expires_in_s: int | None = None


class Pdp:
    """Client for the PDP. Every request starts from an empty set of headers, so nothing a
    client sent, X-Auth-User above all, reaches the PDP unless it is set here."""

    def __init__(self, settings: Settings) -> None:
        context = ssl.create_default_context(cafile=settings.tls_ca)
        context.load_cert_chain(settings.tls_cert, settings.tls_key)
        self.timeout_s = settings.pdp_timeout_s
        self.http = httpx2.AsyncClient(base_url=settings.pdp_url, verify=context, trust_env=False)

    async def close(self) -> None:
        await self.http.aclose()

    async def call(
        self, method: str, path: str, headers: Mapping[str, str] = {}, body: Any = None, timeout_s: float | None = None
    ) -> httpx2.Response:
        try:
            async with asyncio.timeout(timeout_s or self.timeout_s):
                response = await self.http.request(method, path, headers=dict(headers), json=body, timeout=None)
        except (httpx2.HTTPError, OSError) as exc:
            raise PdpUnreachable(f"{type(exc).__name__}: {exc}") from exc
        if response.status_code >= 500:
            raise PdpUnreachable(f"HTTP {response.status_code}")
        return response

    async def register(self) -> list[Asset]:
        response = await self.call("POST", "/pep/register")
        if response.status_code != 200:
            raise PdpUnreachable(f"registration refused: HTTP {response.status_code}")
        try:
            return TypeAdapter(list[Asset]).validate_json(response.content)
        except ValidationError as exc:
            raise PdpUnreachable("unusable asset list") from exc

    async def forward(
        self, method: str, path: str, source_ip: str, authorization: str | None = None, body: Any = None
    ) -> httpx2.Response:
        """Pass on a request that the PDP answers itself, with the address it came from."""
        headers = {"X-Client-IP": source_ip}
        if authorization is not None:
            headers["Authorization"] = authorization
        return await self.call(method, path, headers, body)

    async def whoami(self, authorization: str) -> str | None:
        response = await self.call("GET", "/auth/whoami", {"Authorization": authorization})
        return response.json()["subject_id"] if response.status_code == 200 else None

    async def decide(self, subject_id: str, body: dict[str, Any], timeout_s: float | None = None) -> Decision:
        response = await self.call("POST", "/decide", {"X-Auth-User": subject_id}, body, timeout_s)
        if response.status_code != 200:
            # The PDP is there and did not allow it.
            return Decision(verdict="deny", reason=f"pdp_http_{response.status_code}", ttl_s=5)
        try:
            decision = Decision.model_validate_json(response.content)
        except ValidationError as exc:
            raise PdpUnreachable("unusable decision") from exc
        if decision.verdict == "allow" and (decision.session_id is None or decision.expires_in_s is None):
            raise PdpUnreachable("incomplete decision")
        if decision.approval_expires_in_s is not None and decision.session_id is None:
            raise PdpUnreachable("incomplete decision")
        return decision

    async def report(self, path: str, entry: dict[str, Any]) -> int:
        return (await self.call("POST", path, body=entry)).status_code


# Sessions


@dataclass(frozen=True)
class Access:
    """What a client wants, as the PEP sees it. The client only chooses asset and action."""

    subject_id: str
    asset_id: str
    action: str
    source_ip: str
    zone: str
    cert_sha256: str | None = None

    @property
    def peer(self) -> tuple[str, str]:
        return self.source_ip, self.asset_id

    def body(self, session_id: str | None = None) -> dict[str, Any]:
        body = {
            "asset_id": self.asset_id,
            "action": self.action,
            "source_ip": self.source_ip,
            "source_zone": self.zone,
            "client_cert_sha256": self.cert_sha256,
        }
        return body if session_id is None else body | {"session_id": session_id}


def keep_alive(writer: asyncio.StreamWriter, timing: tuple[int, int, int], give_up_early: bool) -> None:
    idle, interval, count = timing
    sock = writer.get_extra_info("socket")
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, idle)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, interval)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, count)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    if give_up_early and hasattr(socket, "TCP_USER_TIMEOUT"):
        # Keepalive probes are not sent while data is unacknowledged. This limits that case.
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_USER_TIMEOUT, (idle + interval * count) * 1000)


class Session:
    """One allowed session. It outlives its client connection: when the field link drops,
    the PLC connection stays up until the cap and the client can come back."""

    def __init__(self, agent: "Agent", asset: Asset, access: Access, decision: Decision, asked_at: float) -> None:
        self.agent = agent
        self.asset = asset
        self.protocol = PROTOCOLS[asset.asset_class]
        self.id = decision.session_id
        self.access = access
        self.client: asyncio.StreamWriter | None = None
        self.plc: asyncio.StreamWriter | None = None
        self.plc_lock = asyncio.Lock()
        self.connections = 0
        self.offline = False
        self.ended = False
        self.idle_deadline: float | None = asked_at + agent.settings.grace_s
        self.renew(decision, asked_at)

    def renew(self, decision: Decision, asked_at: float) -> None:
        self.ttl_deadline = asked_at + decision.ttl_s
        self.cap_deadline = asked_at + decision.expires_in_s

    def log(self, level: int, event: str, **fields: Any) -> None:
        log(level, event, session_id=self.id, subject_id=self.access.subject_id, asset_id=self.asset.id, **fields)

    # Time limits

    async def supervise(self) -> None:
        """Enforce cap, TTL and idle limits. Whatever goes wrong in here ends the session."""
        reason = "pep_error"
        try:
            reason = await self.wait_for_the_end()
        except Exception:
            logger.exception("session %s failed", self.id)
        finally:
            self.end(reason)

    async def wait_for_the_end(self) -> str:
        while not self.ended:
            now = time.monotonic()
            if now >= self.cap_deadline:
                return "session_cap"
            if self.idle_deadline is not None and now >= self.idle_deadline:
                return "client_gone"
            if now >= self.ttl_deadline:
                await self.reevaluate(now)
                continue
            until = min(self.cap_deadline, self.ttl_deadline, self.idle_deadline or self.cap_deadline)
            await asyncio.sleep(min(until - now, self.agent.settings.tick_s))
        return "ended"

    async def reevaluate(self, now: float) -> None:
        # Traffic keeps flowing while the question is open. Holding it back would stall the
        # PLC's clients for a full timeout, over and over, for as long as the PDP is away.
        settings = self.agent.settings
        access = self.access
        try:
            decision = await self.agent.pdp.decide(
                access.subject_id, access.body(self.id), min(settings.pdp_timeout_s, self.cap_deadline - now)
            )
        except PdpUnreachable as exc:
            if not self.offline:
                self.log(logging.WARNING, "pdp_unreachable_session_kept", error=str(exc))
            self.offline = True
            self.ttl_deadline = time.monotonic() + settings.retry_s
            return
        if self.offline:
            self.log(logging.INFO, "pdp_reachable_again")
        self.offline = False
        if decision.verdict == "allow":
            self.renew(decision, now)
        else:
            self.end(decision.reason, report=False)

    def end(self, reason: str, report: bool = True) -> None:
        """Drop both connections at once, including anything not yet sent to the PLC."""
        if self.ended:
            return
        self.ended = True
        self.agent.forget(self, reason)
        for writer in (self.client, self.plc):
            if writer is not None:
                writer.transport.abort()
        self.log(logging.INFO, "session_ended", reason=reason)
        if report:
            self.agent.report(self.id, "closed", reason)

    # Traffic

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Pass one client connection's requests to the PLC."""
        if self.client is not None:
            # The client is back before its old connection was noticed to be dead.
            self.client.transport.abort()
        self.client = writer
        self.idle_deadline = None
        self.connections += 1
        self.log(logging.INFO, "client_connected", connection=self.connections)
        if self.connections > 1:
            self.agent.report(self.id, "reconnect", f"connection {self.connections}")
        link_lost = False
        try:
            if await self.connect_plc(writer):
                link_lost = await self.pass_requests(reader)
        finally:
            writer.transport.abort()
            if self.client is writer:
                self.client = None
                # A client that closed gets a grace period. One whose link was lost keeps its
                # session until the cap.
                if not link_lost:
                    self.idle_deadline = time.monotonic() + self.agent.settings.grace_s
                self.log(logging.INFO, "client_disconnected", link_lost=link_lost)

    async def connect_plc(self, client: asyncio.StreamWriter) -> bool:
        async with self.plc_lock:
            if self.ended or self.client is not client:
                return False
            if self.plc is not None:
                if self.protocol.resumable:
                    return True
                self.plc.transport.abort()
                self.plc = None
            try:
                async with asyncio.timeout(PLC_CONNECT_TIMEOUT_S):
                    reader, writer = await asyncio.open_connection(str(self.asset.address), self.asset.port)
            except OSError as exc:
                self.log(logging.ERROR, "plc_unreachable", error=str(exc) or type(exc).__name__)
                return False
            if self.ended:
                writer.transport.abort()
                return False
            keep_alive(writer, PLC_KEEPALIVE, give_up_early=True)
            self.plc = writer
            self.agent.spawn(self.pass_responses(reader, writer))
            return True

    async def pass_requests(self, reader: asyncio.StreamReader) -> bool:
        """Returns whether the client was lost, rather than having closed the connection."""
        while True:
            try:
                frame = await self.protocol.read_frame(reader)
                needed, name = self.protocol.classify(frame)
            except asyncio.IncompleteReadError:
                return False
            except Malformed as exc:
                self.block(str(exc))
                return False
            except OSError as exc:
                # A reset proves that the link works. Timeouts and unreachable networks do not.
                return not isinstance(exc, ConnectionError)
            if not permits(self.access.action, needed):
                self.block(f"{name} needs {needed}, session has {self.access.action}")
                return False
            plc = self.plc
            if self.ended or plc is None:
                return False
            plc.write(frame)
            try:
                await plc.drain()
            except OSError:
                return False

    def block(self, detail: str) -> None:
        self.log(logging.WARNING, "request_blocked", detail=detail)
        self.agent.report(self.id, "blocked", detail)

    async def pass_responses(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Pass the PLC's answers to whichever client connection is current, if any."""
        reason = "closed by the PLC"
        try:
            while True:
                frame = await self.protocol.read_frame(reader)
                client = self.client
                if client is not None:
                    client.write(frame)
                    with suppress(OSError):
                        await client.drain()
        except asyncio.IncompleteReadError:
            pass
        except (Malformed, OSError) as exc:
            reason = str(exc) or type(exc).__name__
        finally:
            writer.transport.abort()
            if self.plc is writer:
                self.plc = None
                if not self.ended:
                    self.log(logging.WARNING, "plc_disconnected", reason=reason)
                if self.client is not None:
                    self.client.transport.abort()


# Agent


class Refused(Exception):
    def __init__(self, status: int, reason: str, ttl_s: int = 0, logged: bool = False) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason
        self.ttl_s = ttl_s
        # Whether the PDP made this decision, and so has it in its log already.
        self.logged = logged


class Agent:
    def __init__(self, settings: Settings, pdp: Pdp) -> None:
        self.settings = settings
        self.pdp = pdp
        self.assets: dict[str, Asset] = {}
        self.sessions: dict[str, Session] = {}
        self.pending: dict[str, PendingSession] = {}
        # Source address and reason of sessions that are over, for clients that ask.
        self.ended: OrderedDict[str, tuple[str, str]] = OrderedDict()
        # Raw PLC protocols carry no credentials, so a connection is matched to its session
        # by source address and asset. That allows one session per pair.
        self.by_peer: dict[tuple[str, str], Session] = {}
        self.opening: set[tuple[str, str]] = set()
        self.events: asyncio.Queue[tuple[str, dict[str, Any]]] = asyncio.Queue()
        self.listeners: list[asyncio.Server] = []
        self.tasks: set[asyncio.Task] = set()

    def spawn(self, coroutine) -> None:
        task = asyncio.create_task(coroutine)
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def start(self) -> None:
        """Wait for the PDP, then listen on the front address of every asset it names."""
        while True:
            try:
                assets = await self.pdp.register()
                break
            except PdpUnreachable as exc:
                log(logging.WARNING, "registration_failed", error=str(exc))
                await asyncio.sleep(self.settings.retry_s)
        self.assets = {asset.id: asset for asset in assets}
        for asset in assets:
            accept = partial(self.accept, asset)
            self.listeners.append(await asyncio.start_server(accept, str(asset.front_address), asset.port))
            log(logging.INFO, "listening", asset_id=asset.id, front=f"{asset.front_address}:{asset.port}")
        self.spawn(self.deliver_events())

    async def stop(self) -> None:
        for listener in self.listeners:
            listener.close()
        for session in list(self.sessions.values()):
            session.end("pep_stopped", report=False)
        for task in list(self.tasks):
            task.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)
        await self.pdp.close()

    async def open(self, access: Access) -> Session | PendingSession:
        if access.peer in self.by_peer or access.peer in self.opening:
            raise Refused(409, "session_exists")
        self.opening.add(access.peer)
        waiting = False
        try:
            asked_at = time.monotonic()
            decision = await self.pdp.decide(access.subject_id, access.body())
            if decision.verdict == "allow":
                return self.release(access, decision, asked_at)
            if decision.approval_expires_in_s is None:
                raise Refused(403, decision.reason, decision.ttl_s, logged=not decision.reason.startswith("pdp_http_"))
            pending = PendingSession(decision.session_id, access.source_ip, asked_at + decision.approval_expires_in_s)
            self.pending[pending.id] = pending
            self.spawn(self.await_approval(pending, access, decision))
            waiting = True
            return pending
        finally:
            if not waiting:
                self.opening.discard(access.peer)

    def release(self, access: Access, decision: Decision, asked_at: float) -> Session:
        """Let the client through to the PLC."""
        asset = self.assets.get(access.asset_id)
        if asset is None:
            self.report(decision.session_id, "closed", "asset_not_served")
            raise Refused(503, "asset_not_served")
        session = Session(self, asset, access, decision, asked_at)
        self.sessions[session.id] = self.by_peer[access.peer] = session
        session.log(logging.INFO, "session_opened", action=access.action, source_ip=access.source_ip)
        self.spawn(session.supervise())
        return session

    async def await_approval(self, pending: PendingSession, access: Access, first: Decision) -> None:
        async def ask() -> Decision | None:
            try:
                return await self.pdp.decide(access.subject_id, access.body(pending.id))
            except PdpUnreachable:
                return None

        fields = {"session_id": pending.id, "subject_id": access.subject_id, "asset_id": access.asset_id}
        log(logging.INFO, "approval_awaited", **fields)
        try:
            released = await pending.wait(first, ask, self.settings.retry_s)
            if released is not None:
                self.release(access, *released)
        except Refused as exc:
            self.remember_end(pending.id, pending.source_ip, exc.reason)
        except Exception:
            logger.exception("waiting for approval of session %s failed", pending.id)
            pending.refuse("pep_error")
        finally:
            del self.pending[pending.id]
            self.opening.discard(access.peer)
            if pending.reason is not None:
                self.remember_end(pending.id, pending.source_ip, pending.reason)
                log(logging.INFO, "approval_ended", reason=pending.reason, **fields)
                if not pending.ended_by_pdp:
                    self.report(pending.id, "closed", pending.reason)

    def forget(self, session: Session, reason: str) -> None:
        self.sessions.pop(session.id, None)
        self.by_peer.pop(session.access.peer, None)
        self.remember_end(session.id, session.access.source_ip, reason)

    def remember_end(self, session_id: str, source_ip: str, reason: str) -> None:
        self.ended[session_id] = (source_ip, reason)
        while len(self.ended) > MAX_REMEMBERED_ENDS:
            self.ended.popitem(last=False)

    async def accept(self, asset: Asset, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        source_ip = writer.get_extra_info("peername")[0]
        session = self.by_peer.get((source_ip, asset.id))
        if session is None:
            log(logging.WARNING, "connection_without_session", asset_id=asset.id, source_ip=source_ip)
            writer.transport.abort()
            return
        keep_alive(writer, CLIENT_KEEPALIVE, give_up_early=False)
        await session.serve(reader, writer)

    def report(self, session_id: str, event: str, detail: str) -> None:
        """Queue an event for the PDP's log. It waits here for as long as the PDP is away."""
        entry = {"session_id": session_id, "event": event, "detail": detail[:256], "occurred_at": int(time.time())}
        self.queue("/pep/events", entry)

    def report_refusal(self, access: Access, reason: str) -> None:
        """Queue a refusal that the PDP does not know of, because it never got to decide."""
        entry = access.body() | {
            "subject_id": access.subject_id,
            "reason": reason,
            "occurred_at": int(time.time()),
        }
        # Anyone in the field can cause refusals. They must not crowd out what sessions did.
        self.queue("/pep/refusals", entry, limit=MAX_WAITING_EVENTS // 2)

    def queue(self, path: str, entry: dict[str, Any], limit: int | None = None) -> None:
        if self.events.qsize() >= (limit or MAX_WAITING_EVENTS):
            log(logging.CRITICAL, "event_lost", lost_event=entry)
        else:
            self.events.put_nowait((path, entry))

    async def deliver_events(self) -> None:
        while True:
            path, entry = await self.events.get()
            while True:
                try:
                    status = await self.pdp.report(path, entry)
                    break
                except PdpUnreachable:
                    await asyncio.sleep(self.settings.retry_s)
            if status >= 400:
                log(logging.ERROR, "event_refused", status=status, refused_event=entry)


# HTTPS APIs


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(max_length=64)
    password: str = Field(max_length=256)
    totp: str = Field(max_length=6)


class SessionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_id: str = Field(min_length=1, max_length=64)
    action: str = Field(min_length=1, max_length=64)


class SessionResponse(BaseModel):
    session_id: str
    state: Literal["pending_approval", "active", "ended"]
    # Where to connect to, once the session is active.
    host: str | None = None
    port: int | None = None
    ttl_s: int | None = None
    expires_in_s: int | None = None
    approval_expires_in_s: int | None = None
    reason: str | None = None


class CertRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    csr_pem: str = Field(max_length=8192)


class ApprovalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approve: bool
    note: str = Field(default="", max_length=256)


class TabletReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    health: str = Field(max_length=16)
    detail: str = Field(default="", max_length=256)


class KillRequest(BaseModel):
    session_id: str
    reason: str


# It becomes part of a URL on the PDP, which trusts the PEP with more than it trusts a client.
ApprovalId = Annotated[str, UrlPath(pattern=r"^[0-9a-f]{32}$")]


def client_api(agent: Agent) -> FastAPI:
    """What tablets and workstations talk to."""
    app = FastAPI(title="zt-ot PEP", docs_url=None, redoc_url=None, openapi_url=None)

    def client_zone(request: Request) -> str:
        zone = source_zone(agent.settings.source_zones, request.client.host)
        if zone is None:
            log(logging.WARNING, "unknown_source", source_ip=request.client.host)
            raise Refused(403, "unknown_source_zone")
        return zone

    Zone = Annotated[str, Depends(client_zone)]

    @app.exception_handler(Refused)
    async def refused(request: Request, exc: Refused) -> JSONResponse:
        body = {"verdict": "deny", "reason": exc.reason, "ttl_s": exc.ttl_s}
        return JSONResponse(body, exc.status, {"Retry-After": str(exc.ttl_s)} if exc.ttl_s else None)

    @app.exception_handler(PdpUnreachable)
    async def fail_closed(request: Request, exc: PdpUnreachable) -> JSONResponse:
        log(logging.ERROR, "pdp_unreachable", path=request.url.path, error=str(exc))
        return JSONResponse({"verdict": "deny", "reason": "pdp_unreachable", "ttl_s": 0}, 503)

    async def forward(method: str, path: str, request: Request, body: BaseModel | None = None) -> Response:
        response = await agent.pdp.forward(
            method,
            path,
            request.client.host,
            request.headers.get("Authorization"),
            None if body is None else body.model_dump(),
        )
        return Response(response.content, response.status_code, media_type=response.headers.get("Content-Type"))

    @app.post("/auth/login")
    async def login(body: LoginRequest, request: Request, zone: Zone) -> Response:
        return await forward("POST", "/auth/login", request, body)

    @app.post("/certs")
    async def issue_cert(body: CertRequest, request: Request, zone: Zone) -> Response:
        return await forward("POST", "/certs", request, body)

    @app.post("/tablet/health")
    async def report_health(body: TabletReport, request: Request, zone: Zone) -> Response:
        return await forward("POST", "/pep/tablet-health", request, body)

    @app.get("/approvals")
    async def list_approvals(request: Request, zone: Zone) -> Response:
        return await forward("GET", "/approvals", request)

    @app.post("/approvals/{approval_id}")
    async def decide_approval(approval_id: ApprovalId, body: ApprovalRequest, request: Request, zone: Zone) -> Response:
        return await forward("POST", f"/approvals/{approval_id}", request, body)

    def describe(session: Session) -> SessionResponse:
        now = time.monotonic()
        return SessionResponse(
            session_id=session.id,
            state="active",
            host=str(session.asset.front_address),
            port=session.asset.port,
            ttl_s=max(0, int(session.ttl_deadline - now)),
            expires_in_s=max(0, int(session.cap_deadline - now)),
        )

    def describe_pending(pending: PendingSession) -> SessionResponse:
        left = max(0, int(pending.deadline - time.monotonic()))
        return SessionResponse(session_id=pending.id, state="pending_approval", approval_expires_in_s=left)

    @app.post("/sessions", status_code=201, response_model_exclude_none=True)
    async def open_session(body: SessionRequest, request: Request, response: Response, zone: Zone) -> SessionResponse:
        # Until the token is checked, the certificate is all there is to tell who is asking.
        access = Access(
            subject_id=peer_name(request.scope) or "unknown",
            asset_id=body.asset_id,
            action=body.action,
            source_ip=request.client.host,
            zone=zone,
            cert_sha256=request.scope.get(PEER_CERT_SHA256_KEY),
        )
        try:
            authorization = request.headers.get("Authorization")
            subject_id = await agent.pdp.whoami(authorization) if authorization else None
            if subject_id is None:
                raise Refused(401, "login_required")
            access = replace(access, subject_id=subject_id)
            session = await agent.open(access)
        except PdpUnreachable:
            agent.report_refusal(access, "pdp_unreachable")
            raise
        except Refused as exc:
            if not exc.logged:
                agent.report_refusal(access, exc.reason)
            raise
        if isinstance(session, PendingSession):
            response.status_code = 202
            return describe_pending(session)
        return describe(session)

    # The two below need no token, so that they also work while the PDP is away. A session
    # belongs to its source address, and only that address can see or close it.

    @app.get("/sessions/{session_id}", response_model_exclude_none=True)
    async def show_session(session_id: str, request: Request, zone: Zone) -> SessionResponse:
        source_ip = request.client.host
        session = agent.sessions.get(session_id)
        if session is not None and session.access.source_ip == source_ip:
            return describe(session)
        pending = agent.pending.get(session_id)
        if pending is not None and pending.source_ip == source_ip:
            return describe_pending(pending)
        ended_ip, reason = agent.ended.get(session_id, (None, None))
        if ended_ip == source_ip:
            return SessionResponse(session_id=session_id, state="ended", reason=reason)
        raise Refused(404, "unknown_session")

    @app.delete("/sessions/{session_id}", status_code=204)
    async def close_session(session_id: str, request: Request, zone: Zone) -> None:
        source_ip = request.client.host
        session = agent.sessions.get(session_id)
        pending = agent.pending.get(session_id)
        if session is not None and session.access.source_ip == source_ip:
            session.end("closed_by_client")
        elif pending is not None and pending.source_ip == source_ip:
            pending.refuse("closed_by_client")
        else:
            raise Refused(404, "unknown_session")

    return app


def kill_api(agent: Agent) -> FastAPI:
    """What the PDP talks to. The server demands a client certificate and this checks its name."""
    app = FastAPI(title="zt-ot PEP kill listener", docs_url=None, redoc_url=None, openapi_url=None)

    def require_pdp(request: Request) -> None:
        name = peer_name(request.scope)
        if name != agent.settings.pdp_name:
            log(logging.WARNING, "kill_refused", source_ip=request.client.host, peer=name)
            raise HTTPException(403, "only the PDP may do this")

    @app.post("/kill", dependencies=[Depends(require_pdp)])
    async def kill(body: KillRequest) -> dict[str, bool]:
        session = agent.sessions.get(body.session_id)
        pending = agent.pending.get(body.session_id)
        if session is not None:
            session.end(f"killed: {body.reason}", report=False)
        elif pending is not None:
            pending.refuse(f"killed: {body.reason}", by_pdp=True)
        # A session that is already gone is as dead as the PDP wants it to be.
        return {"dropped": session is not None or pending is not None}

    return app


# Servers


def peer_name(scope: Mapping[str, Any]) -> str | None:
    """Common name of the verified client certificate, if there is exactly one."""
    cert = scope.get(PEER_CERT_KEY) or {}
    names = [value for rdn in cert.get("subject", ()) for key, value in rdn if key == "commonName"]
    return names[0] if len(names) == 1 else None


class PeerCertProtocol(H11Protocol):
    """Hands the verified client certificate to the application on the ASGI scope."""

    def connection_made(self, transport) -> None:
        super().connection_made(transport)
        ssl_object = transport.get_extra_info("ssl_object")
        cert = ssl_object.getpeercert() if ssl_object else None
        der = ssl_object.getpeercert(binary_form=True) if ssl_object else None
        app = self.app

        async def with_peer_cert(scope, receive, send):
            scope[PEER_CERT_KEY] = cert
            scope[PEER_CERT_SHA256_KEY] = hashlib.sha256(der).hexdigest() if der else None
            await app(scope, receive, send)

        self.app = with_peer_cert


class Server(uvicorn.Server):
    """Leaves signals to asyncio, since two servers share this process."""

    @contextmanager
    def capture_signals(self) -> Iterator[None]:
        yield


def https_server(
    settings: Settings, app: FastAPI, host: str, port: int, client_ca: str, client_certs: ssl.VerifyMode
) -> Server:
    def tls13_only(config: uvicorn.Config, default: Callable[[], ssl.SSLContext]) -> ssl.SSLContext:
        context = default()
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        return context

    return Server(
        uvicorn.Config(
            app,
            host=host,
            port=port,
            http=PeerCertProtocol,
            ws="none",
            lifespan="off",
            ssl_certfile=settings.tls_cert,
            ssl_keyfile=settings.tls_key,
            ssl_ca_certs=client_ca,
            ssl_cert_reqs=client_certs,
            ssl_context_factory=tls13_only,
            proxy_headers=False,
            server_header=False,
        )
    )


async def run(settings: Settings) -> None:
    log(logging.INFO, "tls", groups=tls.require(settings.tls_groups))
    agent = Agent(settings, Pdp(settings))
    kill_server = https_server(
        settings, kill_api(agent), settings.kill_host, settings.kill_port, settings.tls_ca, ssl.CERT_REQUIRED
    )
    # Optional, because a tablet needs this API to get its certificate in the first place.
    # The PDP refuses sessions from the field without one.
    api_server = https_server(
        settings, client_api(agent), settings.api_host, settings.api_port, settings.operator_ca, ssl.CERT_OPTIONAL
    )
    try:
        async with asyncio.TaskGroup() as servers:
            # The kill listener comes first: no session exists before it can be killed.
            servers.create_task(kill_server.serve())
            await agent.start()
            servers.create_task(api_server.serve())
    finally:
        await agent.stop()


async def run_until_terminated(settings: Settings) -> None:
    with suppress(NotImplementedError):  # Windows
        asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, asyncio.current_task().cancel)
    await run(settings)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    logging.getLogger("httpx2").setLevel(logging.WARNING)
    with suppress(KeyboardInterrupt, asyncio.CancelledError):
        asyncio.run(run_until_terminated(Settings.from_env()))


if __name__ == "__main__":
    main()
