"""Decision engine. Everything that is not explicitly allowed is denied.

The gates run in a fixed order and the first one that fails names the reason:
session live, MFA fresh, exact tuple match, window, session cap, verdict.

Stations can be put in monitor mode while a plant is being moved behind this. There, what
an enforced station would deny is logged as denied and let through. See MONITORED_REASONS
for what that covers, and docs/FIELD-ACCESS.md for how to use it.
"""

import sqlite3
import time
import uuid
from collections.abc import Callable, Collection
from dataclasses import dataclass
from datetime import datetime, timedelta
from datetime import time as clock
from ipaddress import IPv4Address
from typing import Any, Literal, get_args
from zoneinfo import ZoneInfo

from pydantic import BaseModel, ConfigDict, Field

from pdp import audit
from pdp.models import (
    MAX_SESSION_S,
    WRITE_ACTIONS,
    Approval,
    Asset,
    ClientCert,
    Day,
    Effect,
    Health,
    LogLevel,
    Mode,
    Policy,
    Row,
    Session,
    Subject,
    Window,
    insert,
    transaction,
)

DEFAULT_TTL_S = 60
DENY_TTL_S = 5
# Limit for a request that matches no policy, and so has no mfa_max_age_s of its own.
# It is denied either way; this only decides which reason is reported.
UNMATCHED_MFA_MAX_AGE_S = 8 * 3600

FIELD_ZONE = "field"
# A tablet has to report its health once per shift.
HEALTH_MAX_AGE_S = 8 * 3600
APPROVAL_TTL_S = 600
APPROVER_MFA_MAX_AGE_S = 900
WAITING_REASONS = ("approval_required", "approval_pending")
EXPIRY_REASONS = ("session_cap", "approval_expired")
# What a station in monitor mode only logs: everything that a missing certificate, a missing
# policy or a wrong shift plan can cause. Not in here, and so enforced from the first day,
# is what somebody decided on purpose: deny policies, kills, disabled accounts, blocked
# tablets and refused approvals. The same goes for requests that make no sense.
MONITORED_REASONS = frozenset(
    {
        "unknown_tablet",
        "tablet_health_unknown",
        "tablet_degraded",
        "cert_required",
        "cert_not_pinned",
        "cert_expired",
        "cert_other_tablet",
        "mfa_stale",
        "no_policy",
        "no_assignment",
        "wrong_station",
        "outside_window",
        "off_shift",
        "session_cap",
        "approval_required",
        "approval_pending",
    }
)

DAYS = get_args(Day)
LEVEL_ORDER = get_args(LogLevel)


class DecideRequest(BaseModel):
    """What the PEP observed. The subject is not in here: it arrives in X-Auth-User."""

    model_config = ConfigDict(extra="forbid")

    asset_id: str = Field(min_length=1, max_length=64)
    action: str = Field(min_length=1, max_length=64)
    source_zone: str = Field(min_length=1, max_length=64)
    source_ip: IPv4Address
    # Fingerprint of the operator's client certificate, whose key the PEP saw proof of.
    client_cert_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    session_id: str | None = Field(default=None, max_length=64)


class DecideResponse(BaseModel):
    verdict: Effect
    reason: str
    ttl_s: int
    # In monitor mode an allow may carry the reason why it would have been denied.
    mode: Mode = "enforce"
    policy_id: str | None = None
    session_id: str | None = None
    expires_at: int | None = None
    # Relative, so that the PEP can enforce the cap without trusting its own clock.
    expires_in_s: int | None = None
    # Set while the session waits for a second person.
    approval_expires_in_s: int | None = None


class SessionNotFound(Exception):
    pass


class SessionEnded(Exception):
    pass


@dataclass(frozen=True)
class Verdict:
    effect: Effect
    reason: str
    ttl_s: int
    policy: Policy | None = None
    # Set only for a live session that belongs to this very request.
    session: Session | None = None
    approval: Approval | None = None
    cap_at: int | None = None
    mode: Mode = "enforce"
    # Everything that only monitor mode let through. The first one is the reason.
    let_through: tuple[str, ...] = ()


class Denied(Exception):
    def __init__(self, verdict: Verdict) -> None:
        super().__init__(verdict.reason)
        self.verdict = verdict


def window_remaining(window: Window, now: int) -> int:
    """Seconds until the window closes, or 0 if it is not open."""
    tz = ZoneInfo(window.tz)
    start, end = clock.fromisoformat(window.start), clock.fromisoformat(window.end)
    today = datetime.fromtimestamp(now, tz).date()
    # Yesterday's window may still be running if it goes past midnight.
    for day in (today, today - timedelta(days=1)):
        if DAYS[day.weekday()] not in window.days:
            continue
        opens = datetime.combine(day, start, tz).timestamp()
        closes = datetime.combine(day + timedelta(days=end < start), end, tz).timestamp()
        if opens <= now < closes:
            return int(closes) - now
    return 0


def is_open(policy: Policy, now: int) -> bool:
    return policy.window is None or window_remaining(policy.window, now) > 0


def select(policies: list[Policy], now: int) -> Policy | None:
    """Pick the policy that governs a request out of all that match its tuple.

    An open deny beats any allow. Between allows the strictest one wins, so adding a
    second policy can never loosen the first. A deny outside its window has no effect.
    """

    def strictness(policy: Policy):
        return (not policy.require_approval, policy.mfa_max_age_s, policy.max_session_s, policy.id)

    denies = [policy for policy in policies if policy.effect == "deny" and is_open(policy, now)]
    allows = [policy for policy in policies if policy.effect == "allow"]
    open_allows = [policy for policy in allows if is_open(policy, now)]
    candidates = denies or open_allows or allows
    return min(candidates, key=strictness, default=None)


def match(conn: sqlite3.Connection, subject: Subject, asset: Asset, action: str, source_zone: str) -> list[Policy]:
    rows = conn.execute(
        "SELECT * FROM policies WHERE subject_group = ? AND zone = ? AND asset_class = ? AND tag = ?"
        " AND source_zone = ?",
        (subject.subject_group, asset.zone, asset.asset_class, asset.tag, source_zone),
    )
    return [policy for policy in map(Policy.from_row, rows) if action in policy.actions]


def fetch[R: Row](conn: sqlite3.Connection, model: type[R], row_id: str | None) -> R | None:
    row = conn.execute(f"SELECT * FROM {model.table} WHERE id = ?", (row_id,)).fetchone()
    return model.from_row(row) if row else None


def tablet_at(conn: sqlite3.Connection, address: IPv4Address) -> Asset | None:
    """WireGuard only accepts an address from the tablet that owns its key, so inside the
    tunnel the source address identifies the tablet."""
    row = conn.execute(
        "SELECT * FROM assets WHERE address = ? AND asset_class = 'field_tablet'", (str(address),)
    ).fetchone()
    return Asset.from_row(row) if row else None


def check_field(
    conn: sqlite3.Connection,
    subject: Subject,
    tablet: Asset | None,
    request: DecideRequest,
    now: int,
    require: Callable[[bool, str], None],
) -> ClientCert | None:
    """What a request from the field has to prove on top of everything else. Returns the
    operator's certificate, if it is in order."""
    require(tablet is not None, "unknown_tablet")
    if tablet is not None:
        require(tablet.health != "unhealthy", "tablet_unhealthy")
        checked = tablet.health != "unknown" and now - tablet.health_checked_at < HEALTH_MAX_AGE_S
        require(checked, "tablet_health_unknown")
        require(tablet.health != "degraded" or request.action == "read", "tablet_degraded")

    require(request.client_cert_sha256 is not None, "cert_required")
    if request.client_cert_sha256 is None:
        return None
    row = conn.execute(
        "SELECT * FROM client_certs WHERE fingerprint_sha256 = ?", (request.client_cert_sha256,)
    ).fetchone()
    cert = ClientCert.from_row(row) if row else None
    pinned = cert is not None and cert.serial == subject.pinned_cert_serial and cert.revoked_at is None
    require(pinned, "cert_not_pinned")
    if not pinned:
        return None
    current = cert.not_before <= now < cert.not_after
    require(current, "cert_expired")
    require(tablet is None or cert.tablet_id == tablet.id, "cert_other_tablet")
    return cert if current else None


def check_approval(
    conn: sqlite3.Connection, session: Session | None, now: int
) -> tuple[str | None, Approval | None]:
    """Why a session that needs approval may not start yet, if so, and the approval."""
    row = session and conn.execute(
        "SELECT * FROM approvals WHERE session_id = ? ORDER BY rowid DESC LIMIT 1", (session.id,)
    ).fetchone()
    if not row:
        return "approval_required", None
    approval = Approval.from_row(row)
    if session.state == "pending_approval" and now >= approval.expires_at:
        # An approval is for now. One that was not used in time does not start a session later.
        return "approval_expired", approval
    return (None if approval.state == "approved" else f"approval_{approval.state}"), approval


def evaluate(
    conn: sqlite3.Connection,
    subject_id: str,
    pep_id: str,
    request: DecideRequest,
    now: int,
    max_ttl_s: int,
    monitored_stations: Collection[str] = (),
) -> Verdict:
    try:
        return judge(conn, subject_id, pep_id, request, now, max_ttl_s, monitored_stations)
    except Denied as exc:
        return exc.verdict


def judge(
    conn: sqlite3.Connection,
    subject_id: str,
    pep_id: str,
    request: DecideRequest,
    now: int,
    max_ttl_s: int,
    monitored_stations: Collection[str],
) -> Verdict:
    session = policy = approval = None
    monitored = False
    let_through: list[str] = []

    def require(ok: bool, reason: str) -> None:
        """Deny unless ok. In a monitored station most reasons are only noted and the other
        gates still get their say, so that a missing certificate cannot hide a deny policy
        or a second thing that is missing."""
        if ok:
            return
        if not monitored or reason not in MONITORED_REASONS:
            raise Denied(Verdict("deny", reason, DENY_TTL_S, policy=policy, session=session, approval=approval))
        let_through.append(reason)

    # Session live: a session being re-evaluated is open and is the one this request
    # describes, the parties exist, and the asking PEP fronts the asset. In the field, the
    # tablet and the operator's certificate have to be in order as well.
    if request.session_id is not None:
        found = fetch(conn, Session, request.session_id)
        require(found is not None, "unknown_session")
        opened_as = (found.subject_id, found.asset_id, found.action, found.source_zone, found.source_ip)
        asked_as = (subject_id, request.asset_id, request.action, request.source_zone, request.source_ip)
        require(opened_as == asked_as and found.pep_id == pep_id, "session_mismatch")
        require(found.ended_at is None, f"session_{found.state}")
        session = found
    subject = fetch(conn, Subject, subject_id)
    require(subject is not None, "unknown_subject")
    require(subject.active, "subject_disabled")
    asset = fetch(conn, Asset, request.asset_id)
    require(asset is not None, "unknown_asset")
    require(asset.pep_id == pep_id, "wrong_pep")
    monitored = asset.zone in monitored_stations
    tablet = tablet_at(conn, request.source_ip)
    in_field = request.source_zone == FIELD_ZONE or tablet is not None
    cert = check_field(conn, subject, tablet, request, now, require) if in_field else None

    policy = select(match(conn, subject, asset, request.action, request.source_zone), now)

    # MFA fresh.
    mfa_max_age_s = policy.mfa_max_age_s if policy else UNMATCHED_MFA_MAX_AGE_S
    mfa_left = 0 if subject.last_mfa_at is None else subject.last_mfa_at + mfa_max_age_s - now
    require(mfa_left > 0, "mfa_stale")

    # Exact tuple match, in the station the subject is assigned to.
    require(policy is not None, "no_policy")
    require(subject.assigned_station is not None or not in_field, "no_assignment")
    require(subject.assigned_station in (None, asset.zone), "wrong_station")

    # Window: the policy's and the subject's own shift.
    limits = [mfa_left]
    if policy is not None and policy.window is not None:
        limits.append(window_remaining(policy.window, now))
        require(limits[-1] > 0, "outside_window")
    if subject.shift_window is not None:
        limits.append(window_remaining(subject.shift_window, now))
        require(limits[-1] > 0, "off_shift")
    if cert is not None:
        limits.append(cert.not_after - now)

    # Session cap. A policy tightened mid-session shortens the session; a loosened one
    # does not lengthen it. In a monitored station the policy's cap is only noted, and the
    # session ends at the limit that holds for every policy.
    running = session is not None and session.state == "active"
    opened_at = session.started_at if running else now
    if policy is not None:
        require(opened_at + policy.max_session_s > now, "session_cap")
    cap_at = opened_at + (MAX_SESSION_S if monitored else policy.max_session_s)
    if running:
        cap_at = min(cap_at, session.expires_at)
    if cap_at <= now:
        raise Denied(Verdict("deny", "session_cap", DENY_TTL_S, policy=policy, session=session))
    limits.append(cap_at - now)

    # Verdict.
    if policy is not None:
        require(policy.effect == "allow", "policy_deny")
        if policy.require_approval:
            reason, approval = check_approval(conn, session, now)
            require(reason is None, reason)
    return Verdict(
        "allow",
        let_through[0] if let_through else "policy_allow",
        min([max_ttl_s, *(left for left in limits if left > 0)]),
        policy=policy,
        session=session,
        cap_at=cap_at,
        mode="monitor" if monitored else "enforce",
        let_through=tuple(let_through),
    )


# Sessions


def open_session(
    conn: sqlite3.Connection, subject_id: str, pep_id: str, request: DecideRequest, verdict: Verdict, now: int
) -> Session:
    """Record a new session: active if allowed, otherwise waiting for approval."""
    tablet = tablet_at(conn, request.source_ip)
    cert = conn.execute(
        "SELECT serial FROM client_certs WHERE fingerprint_sha256 = ?", (request.client_cert_sha256,)
    ).fetchone()
    started = {
        "state": "active",
        "started_at": now,
        "ttl_expires_at": now + verdict.ttl_s,
        "expires_at": verdict.cap_at,
    }
    session = Session(
        id=uuid.uuid4().hex,
        subject_id=subject_id,
        asset_id=request.asset_id,
        action=request.action,
        policy_id=verdict.policy.id if verdict.policy else None,
        pep_id=pep_id,
        source_zone=request.source_zone,
        source_ip=request.source_ip,
        tablet_id=tablet.id if tablet else None,
        client_cert_serial=cert["serial"] if cert else None,
        created_at=now,
        last_seen_at=now,
        **(started if verdict.effect == "allow" else {"state": "pending_approval"}),
    )
    insert(conn, session)
    return session


def end_session(conn: sqlite3.Connection, session: Session, state: str, by: str, reason: str, now: int) -> None:
    conn.execute(
        "UPDATE sessions SET state = ?, ended_at = ?, ended_by = ?, end_reason = ? WHERE id = ?",
        (state, now, by, reason, session.id),
    )
    withdraw_approval(conn, session, reason, now)


def expire_overdue(conn: sqlite3.Connection, now: int) -> None:
    """End what ran out while no PEP was asking. Call inside a transaction."""
    rows = conn.execute(
        "SELECT * FROM sessions WHERE (state = 'active' AND expires_at <= ?)"
        " OR (state = 'pending_approval' AND created_at <= ?)",
        (now, now - APPROVAL_TTL_S),
    ).fetchall()
    for session in map(Session.from_row, rows):
        reason = "session_cap" if session.state == "active" else "approval_expired"
        end_session(conn, session, "expired", "pdp", reason, now)


def decide(
    conn: sqlite3.Connection,
    subject_id: str,
    pep_id: str,
    request: DecideRequest,
    now: int,
    max_ttl_s: int = DEFAULT_TTL_S,
    monitored_stations: Collection[str] = (),
) -> DecideResponse:
    """Evaluate a request, update its session and log the decision, all or nothing."""
    started = time.perf_counter()
    with transaction(conn):
        verdict = evaluate(conn, subject_id, pep_id, request, now, max_ttl_s, monitored_stations)
        policy_id = verdict.policy.id if verdict.policy else None
        session_id = request.session_id
        approval = verdict.approval
        if verdict.effect == "allow" and verdict.session is None:
            session_id = open_session(conn, subject_id, pep_id, request, verdict, now).id
        elif verdict.effect == "allow":
            # Also what turns an approved session from pending into active.
            conn.execute(
                "UPDATE sessions SET state = 'active', started_at = coalesce(started_at, ?), last_seen_at = ?,"
                " ttl_expires_at = ?, expires_at = ?, policy_id = ? WHERE id = ?",
                (now, now, now + verdict.ttl_s, verdict.cap_at, policy_id, session_id),
            )
            withdraw_approval(conn, verdict.session, "not_needed_any_more", now)
        elif verdict.reason == "approval_required" and verdict.session is None:
            session = open_session(conn, subject_id, pep_id, request, verdict, now)
            session_id = session.id
            approval = request_approval(conn, session, now)
        elif verdict.reason == "approval_pending":
            conn.execute("UPDATE sessions SET last_seen_at = ? WHERE id = ?", (now, session_id))
        elif verdict.session is not None:
            state = "expired" if verdict.reason in EXPIRY_REASONS else "closed"
            end_session(conn, verdict.session, state, "pdp", verdict.reason, now)

        tablet = tablet_at(conn, request.source_ip)
        context = {
            "pep_id": pep_id,
            "source_zone": request.source_zone,
            "source_ip": str(request.source_ip),
            "tablet_id": tablet.id if tablet else None,
            "client_cert_sha256": request.client_cert_sha256,
        }
        audit.event(
            conn,
            now,
            "decision",
            subject_id,
            request.asset_id,
            request.action,
            # The log says what the policies say, also where monitor mode let it through.
            "deny" if verdict.let_through else verdict.effect,
            verdict.reason,
            context | ({"let_through": verdict.let_through} if verdict.let_through else {}),
            mode=verdict.mode,
            log_level=log_level(verdict, request.action),
            ttl_s=verdict.ttl_s,
            policy_id=policy_id,
            session_id=session_id,
            started=started,
        )
    waiting = verdict.reason in WAITING_REASONS and approval is not None
    return DecideResponse(
        verdict=verdict.effect,
        reason=verdict.reason,
        ttl_s=verdict.ttl_s,
        mode=verdict.mode,
        policy_id=policy_id,
        session_id=session_id,
        expires_at=verdict.cap_at,
        expires_in_s=verdict.cap_at - now if verdict.cap_at is not None else None,
        approval_expires_in_s=approval.expires_at - now if waiting else None,
    )


def log_level(verdict: Verdict, action: str) -> str:
    """At least what the policy asks for. Denials are warnings, and a denied write is
    critical unless it is only waiting for its approval or was let through."""
    level = verdict.policy.log_level if verdict.policy else "warning"
    if verdict.let_through:
        return "warning"
    if verdict.effect == "allow":
        return level
    if verdict.reason in WAITING_REASONS:
        return "info"
    return "critical" if action in WRITE_ACTIONS else max(level, "warning", key=LEVEL_ORDER.index)


def kill(conn: sqlite3.Connection, session_id: str, admin_id: str, reason: str, now: int) -> Session:
    """End a session for good and return it as it was before."""
    started = time.perf_counter()
    with transaction(conn):
        session = fetch(conn, Session, session_id)
        if session is None:
            raise SessionNotFound(session_id)
        if session.ended_at is not None:
            raise SessionEnded(session_id)
        end_session(conn, session, "killed", admin_id, reason, now)
        record_kill(conn, session, admin_id, "session_killed", reason, now, started)
    return session


def record_kill(
    conn: sqlite3.Connection, session: Session, admin_id: str, reason: str, note: str, now: int, started: float
) -> None:
    audit.event(
        conn,
        now,
        "kill",
        session.subject_id,
        session.asset_id,
        session.action,
        "deny",
        reason,
        {"pep_id": session.pep_id, "killed_by": admin_id, "note": note},
        log_level="critical",
        policy_id=session.policy_id,
        session_id=session.id,
        started=started,
    )


def monitor_stations(conn: sqlite3.Connection, stations: Collection[str], now: int) -> None:
    """Check the list of stations in monitor mode, and log it if it is not what it was."""
    zones = {row["zone"] for row in conn.execute("SELECT zone FROM assets WHERE pep_id IS NOT NULL")}
    unknown = sorted(set(stations) - zones)
    if unknown:
        raise ValueError(f"ZT_MONITOR_STATIONS names stations that have no PLC: {', '.join(unknown)}")
    with transaction(conn):
        last = audit.search(conn, kind="admin", reason="monitored_stations", limit=1)
        before, after = (last[0].context["after"] if last else []), sorted(stations)
        if before != after:
            context = {"before": before, "after": after}
            audit.event(conn, now, "admin", "pdp", "pdp", "configure", "allow", "monitored_stations", context)


def live_sessions(
    conn: sqlite3.Connection, column: Literal["client_cert_serial", "tablet_id", "subject_id"], value: str
) -> list[str]:
    rows = conn.execute(f"SELECT id FROM sessions WHERE {column} = ? AND ended_at IS NULL", (value,))
    return [row["id"] for row in rows]


def list_live_sessions(conn: sqlite3.Connection, now: int) -> list[sqlite3.Row]:
    """Open and waiting sessions with the names behind their ids, newest first."""
    with transaction(conn):
        expire_overdue(conn, now)
    return conn.execute(
        "SELECT sessions.*, display_name, assets.name AS asset_name FROM sessions"
        " JOIN subjects ON subjects.id = subject_id JOIN assets ON assets.id = asset_id"
        " WHERE ended_at IS NULL ORDER BY created_at DESC, sessions.rowid DESC"
    ).fetchall()


# Approvals


class ApprovalNotFound(Exception):
    pass


class PendingApproval(BaseModel):
    """What an approver needs to know to decide."""

    id: str
    session_id: str
    requested_by: str
    display_name: str
    asset_id: str
    asset_name: str
    action: str
    source_zone: str
    tablet_id: str | None
    policy_id: str | None
    requested_at: int
    expires_at: int


def request_approval(conn: sqlite3.Connection, session: Session, now: int) -> Approval:
    approval = Approval(
        id=uuid.uuid4().hex,
        session_id=session.id,
        requested_by=session.subject_id,
        requested_at=now,
        expires_at=now + APPROVAL_TTL_S,
    )
    insert(conn, approval)
    log_approval(conn, session, approval.id, session.subject_id, "deny", "approval_requested", now)
    return approval


def withdraw_approval(conn: sqlite3.Connection, session: Session, why: str, now: int) -> None:
    """Close a request that nobody decided, because its session is over or needs it no more."""
    row = conn.execute("SELECT id FROM approvals WHERE session_id = ? AND state = 'pending'", (session.id,)).fetchone()
    if row is not None:
        conn.execute("UPDATE approvals SET state = 'expired', decided_at = ? WHERE id = ?", (now, row["id"]))
        log_approval(conn, session, row["id"], "pdp", "deny", "approval_withdrawn", now, note=why)


def pending_approvals(conn: sqlite3.Connection, now: int) -> list[PendingApproval]:
    with transaction(conn):
        expire_overdue(conn, now)
    rows = conn.execute(
        "SELECT approvals.id, session_id, requested_by, display_name, asset_id, assets.name AS asset_name, action,"
        " source_zone, tablet_id, policy_id, requested_at, approvals.expires_at"
        " FROM approvals JOIN sessions ON sessions.id = session_id"
        " JOIN subjects ON subjects.id = requested_by JOIN assets ON assets.id = asset_id"
        " WHERE approvals.state = 'pending' ORDER BY requested_at"
    )
    return [PendingApproval(**row) for row in rows]


def decide_approval(
    conn: sqlite3.Connection, approval_id: str, approver: Subject, approve: bool, note: str, now: int
) -> str:
    """Returns "approved" or "denied", or the reason why this person may not decide."""
    with transaction(conn):
        approval = fetch(conn, Approval, approval_id)
        if approval is None:
            raise ApprovalNotFound(approval_id)
        session = fetch(conn, Session, approval.session_id)
        if approver.role != "approver":
            outcome = "not_approver"
        elif approver.id == approval.requested_by:
            outcome = "own_request"
        elif approver.last_mfa_at is None or now - approver.last_mfa_at >= APPROVER_MFA_MAX_AGE_S:
            outcome = "mfa_stale"
        elif approval.state != "pending" or now >= approval.expires_at:
            outcome = "approval_closed"
        else:
            outcome = "approved" if approve else "denied"
            conn.execute(
                "UPDATE approvals SET state = ?, approver_id = ?, decided_at = ?, note = ? WHERE id = ?",
                (outcome, approver.id, now, note, approval.id),
            )
        verdict = "allow" if outcome == "approved" else "deny"
        log_approval(conn, session, approval.id, approver.id, verdict, outcome, now, note=note, wanted=approve)
    return outcome


def log_approval(
    conn: sqlite3.Connection,
    session: Session,
    approval_id: str,
    by: str,
    verdict: Effect,
    reason: str,
    now: int,
    **details: Any,
) -> None:
    audit.event(
        conn,
        now,
        "approval",
        by,
        session.asset_id,
        session.action,
        verdict,
        reason,
        {"approval_id": approval_id, "requested_by": session.subject_id} | details,
        policy_id=session.policy_id,
        session_id=session.id,
    )


# Tablets


def set_tablet_health(
    conn: sqlite3.Connection, tablet_id: str, health: Health, by: str, detail: str, now: int
) -> bool:
    """Record a tablet's health. An unhealthy tablet cannot clear itself: only an admin,
    who is named in by, lifts that state. Returns False if the report was refused."""
    with transaction(conn):
        tablet = fetch(conn, Asset, tablet_id)
        accepted = by != tablet.id or tablet.health != "unhealthy" or health == "unhealthy"
        if accepted:
            conn.execute(
                "UPDATE assets SET health = ?, health_checked_at = ? WHERE id = ?", (health, now, tablet.id)
            )
        if health != tablet.health:
            audit.event(
                conn,
                now,
                "admin",
                by,
                tablet.id,
                "set_health",
                "allow" if accepted else "deny",
                f"health_{health}" if accepted else "tablet_quarantined",
                {"before": tablet.health, "detail": detail},
            )
    return accepted


# Reports from the PEP


class PepEvent(BaseModel):
    """Something the PEP saw or did on its own. It may arrive long after it happened,
    because the PEP keeps events until the PDP is reachable."""

    model_config = ConfigDict(extra="forbid")

    session_id: str = Field(min_length=1, max_length=64)
    event: Literal["closed", "reconnect", "blocked"]
    detail: str = Field(min_length=1, max_length=256)
    occurred_at: int = Field(ge=0)


def record_event(conn: sqlite3.Connection, pep_id: str, event: PepEvent, now: int) -> bool:
    """Apply a PEP's report. Returns False if the session is not one of that PEP's."""
    started = time.perf_counter()
    with transaction(conn):
        session = fetch(conn, Session, event.session_id)
        if session is None or session.pep_id != pep_id:
            return False
        if event.event == "closed":
            if session.ended_at is None:
                state = "expired" if event.detail in EXPIRY_REASONS else "closed"
                end_session(conn, session, state, pep_id, event.detail, now)
            return True
        blocked = event.event == "blocked"
        audit.event(
            conn,
            now,
            "decision" if blocked else "reconnect",
            session.subject_id,
            session.asset_id,
            session.action,
            "deny" if blocked else "allow",
            "action_blocked" if blocked else "reconnected",
            {
                "pep_id": pep_id,
                "source_zone": session.source_zone,
                "source_ip": str(session.source_ip),
                "tablet_id": session.tablet_id,
                "occurred_at": event.occurred_at,
                "detail": event.detail,
            },
            log_level="critical" if blocked else "info",
            policy_id=session.policy_id,
            session_id=session.id,
            started=started,
        )
    return True


class PepRefusal(DecideRequest):
    """A request the PEP turned down without a decision, because the PDP was away or the
    client was not logged in. The subject is only as certain as the PEP could tell."""

    subject_id: str = Field(min_length=1, max_length=64)
    reason: str = Field(min_length=1, max_length=64)
    occurred_at: int = Field(ge=0)


def record_refusal(conn: sqlite3.Connection, pep_id: str, refusal: PepRefusal, now: int) -> None:
    tablet = tablet_at(conn, refusal.source_ip)
    audit.event(
        conn,
        now,
        "decision",
        refusal.subject_id,
        refusal.asset_id,
        refusal.action,
        "deny",
        refusal.reason,
        {
            "pep_id": pep_id,
            "source_zone": refusal.source_zone,
            "source_ip": str(refusal.source_ip),
            "tablet_id": tablet.id if tablet else None,
            "client_cert_sha256": refusal.client_cert_sha256,
            "occurred_at": refusal.occurred_at,
            "decided_by": pep_id,
        },
        log_level="critical" if refusal.action in WRITE_ACTIONS else "warning",
    )


def register_pep(conn: sqlite3.Connection, pep_id: str, now: int) -> list[Asset]:
    """A PEP that has just started holds no connections, so its old sessions are over."""
    with transaction(conn):
        rows = conn.execute("SELECT * FROM sessions WHERE pep_id = ? AND ended_at IS NULL", (pep_id,)).fetchall()
        for session in map(Session.from_row, rows):
            end_session(conn, session, "closed", pep_id, "pep_restarted", now)
        rows = conn.execute("SELECT * FROM assets WHERE pep_id = ? ORDER BY id", (pep_id,))
        return [Asset.from_row(row) for row in rows]
