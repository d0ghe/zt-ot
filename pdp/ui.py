"""Admin pages under /ui. Rendered here, without any script in the browser.

Administrators see everything. Approvers see the requests that wait for them. The login is
a cookie that no script can read and that is sent to this site only; every form also
carries a token derived from it, so that no other site can submit one.
"""

import hashlib
import hmac
import json
import re
import sqlite3
import time
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any, get_args
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.responses import RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from jinja2 import Environment, FileSystemLoader, StrictUndefined
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import FormData

from pdp import audit, auth, manage, models, policy
from pdp.deps import (
    Conn,
    LoginFailed,
    LoginRequest,
    Settings,
    SettingsDep,
    client_address,
    log_event,
    log_in,
)

UI_DIR = Path(__file__).resolve().parent.parent / "ui"
# The prefix makes browsers insist on HTTPS and on this very host.
COOKIE = "__Host-zt-ot"
PAGE_SIZE = 100
REFRESH_S = 10
# How long after its TTL a session may go unconfirmed before the page says so.
OVERDUE_S = 15

HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    ),
    "Referrer-Policy": "same-origin",
    "X-Content-Type-Options": "nosniff",
}

# Shown after a redirect. The address carries the key only, never a text.
# Shown after an act. The ones about a silent PEP are warnings: a connection may still be open.
NOTES = {
    "killed": "Session killed. Its connection is closed.",
    "killed-undelivered": (
        "Session killed, but its PEP did not answer. The connection closes when the PEP next asks the PDP."
    ),
    "approved": "Approved. The session starts within a few seconds.",
    "denied": "Denied. The session will not start.",
    "saved": "Saved.",
    "saved-undelivered": (
        "Saved, but a PEP did not answer. The sessions there close when it next asks the PDP."
    ),
    "deleted": "Deleted.",
    "revoked": "Certificate revoked and its sessions killed.",
    "revoked-undelivered": (
        "Certificate revoked, but a PEP did not answer. Its connections close when it next asks the PDP."
    ),
}

REFUSALS = {
    "own_request": "This is your own request. Someone else has to decide it.",
    "not_approver": "Only approvers can decide requests.",
    "mfa_stale": "Your login is too old to decide requests. Log in again, then come back to this one.",
    "approval_closed": "This request is no longer open.",
}

FIELD_NAMES = {
    "id": "ID",
    "display_name": "Name",
    "subject_group": "Group",
    "role": "Role",
    "assigned_station": "Station",
    "shift_window": "Shift",
    "zone": "Zone",
    "asset_class": "Asset class",
    "tag": "Tag",
    "actions": "Actions",
    "source_zone": "Source zone",
    "mfa_max_age_s": "Login valid for",
    "max_session_s": "Longest session",
    "effect": "Effect",
    "log_level": "Log level",
    "window": "Time window",
    "days": "days",
    "start": "start",
    "end": "end",
    "tz": "time zone",
}

router = APIRouter(prefix="/ui")


# Formatting


def show_window(window: models.Window | None) -> str:
    if window is None:
        return "always"
    order = get_args(models.Day)
    days = sorted(window.days, key=order.index)
    first, last = order.index(days[0]), order.index(days[-1])
    if len(days) > 2 and last - first == len(days) - 1:
        text = f"{days[0]}–{days[-1]}"
    else:
        text = ", ".join(days)
    return f"{text.title()} {window.start}–{window.end}"


def show_duration(seconds: int) -> str:
    """The two largest units: 7 h 59 min, 14 min 5 s, 20 s."""
    if seconds <= 0:
        return "now"
    hours, minutes, rest = seconds // 3600, seconds % 3600 // 60, seconds % 60
    parts = [(hours, "h"), (minutes, "min"), (rest if not hours else 0, "s")]
    return " ".join(f"{amount} {unit}" for amount, unit in parts if amount) or "0 s"


def make_templates(tz: str, monitor_stations: Collection[str]) -> Jinja2Templates:
    zone = ZoneInfo(tz)
    env = Environment(
        loader=FileSystemLoader(UI_DIR / "templates"),
        autoescape=True,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["when"] = lambda at: f"{datetime.fromtimestamp(at, zone):%Y-%m-%d %H:%M:%S}" if at else "–"
    env.filters["left"] = lambda at: show_duration(at - int(time.time()))
    env.filters["duration"] = show_duration
    env.filters["window"] = show_window
    env.filters["words"] = lambda text: text.replace("_", " ")
    env.filters["pretty"] = lambda value: json.dumps(value, indent=2, ensure_ascii=False)
    env.globals.update(tz=tz, refresh_s=REFRESH_S, choices=CHOICES, monitor_stations=sorted(monitor_stations))
    return Jinja2Templates(env=env)


CHOICES = {
    "days": get_args(models.Day),
    "roles": get_args(models.Role),
    "asset_classes": get_args(models.AssetClass),
    "actions": get_args(models.Action),
    "effects": get_args(models.Effect),
    "modes": get_args(models.Mode),
    "log_levels": get_args(models.LogLevel),
    "kinds": get_args(models.DecisionKind),
    "healths": get_args(models.Health),
}


# Login


class NotLoggedIn(Exception):
    pass


class PageError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass(frozen=True)
class Visitor:
    subject: models.Subject
    csrf: str

    @property
    def is_admin(self) -> bool:
        return self.subject.role == "admin"


def csrf_token(settings: Settings, cookie: str) -> str:
    return hmac.new(settings.jwt_secret.encode(), b"csrf:" + cookie.encode(), hashlib.sha256).hexdigest()


def visitor(request: Request, conn: Conn, settings: SettingsDep) -> Visitor:
    cookie = request.cookies.get(COOKIE)
    subject = auth.token_subject(conn, settings.jwt_secret, cookie) if cookie else None
    if subject is None or subject.role not in ("admin", "approver"):
        raise NotLoggedIn
    return Visitor(subject, csrf_token(settings, cookie))


AnyVisitor = Annotated[Visitor, Depends(visitor)]


def admin_visitor(request: Request, conn: Conn, who: AnyVisitor) -> Visitor:
    if not who.is_admin:
        path = request.url.path
        log_event(conn, request, "admin", who.subject.id, path, request.method, "deny", "not_admin")
        raise PageError(403, "Only administrators can open this page.")
    return who


Admin = Annotated[Visitor, Depends(admin_visitor)]


async def checked_form(request: Request, who: AnyVisitor) -> FormData:
    form = await request.form(max_files=0, max_fields=100)
    if not hmac.compare_digest(str(form.get("csrf", "")).encode(), who.csrf.encode()):
        raise PageError(403, "This form belongs to an earlier login. Go back, reload the page and send it again.")
    return form


Form = Annotated[FormData, Depends(checked_form)]


def text(form: Mapping[str, Any], name: str) -> str:
    return str(form.get(name, "")).strip()


def reason_in(form: FormData) -> str:
    reason = text(form, "reason")
    if not 1 <= len(reason) <= 256:
        raise ValueError("Give a reason of at most 256 characters.")
    return reason


def actor(request: Request, who: Visitor) -> manage.Actor:
    return manage.Actor(who.subject.id, client_address(request))


def render(request: Request, name: str, who: Visitor | None, status: int = 200, **context: Any) -> Response:
    templates: Jinja2Templates = request.app.state.templates
    note = request.query_params.get("note", "")
    tone = "wait" if note.endswith("-undelivered") else "good"
    context = {"who": who, "note": NOTES.get(note), "tone": tone, "error": None} | context
    return templates.TemplateResponse(request, name, context, status_code=status, headers=HEADERS)


def go(path: str, note: str | None = None) -> Response:
    url = f"/ui/{path}" + (f"?{urlencode({'note': note})}" if note else "")
    return RedirectResponse(url, 303, HEADERS)


def told(note: str, killed: list[manage.KillResponse]) -> str:
    return note if all(entry.delivered for entry in killed) else f"{note}-undelivered"


def next_page(value: str) -> str:
    """Where to go after the login: a page of this site or the front page."""
    return value if re.fullmatch(r"/ui/[A-Za-z0-9/.-]*", value) else "/ui/"


@router.get("/login")
def login_page(request: Request) -> Response:
    return render(request, "login.html", None, username="", next=next_page(request.query_params.get("next", "")))


@router.post("/login")
async def login(request: Request, conn: Conn, settings: SettingsDep) -> Response:
    form = await request.form(max_files=0, max_fields=10)
    username, target = text(form, "username"), next_page(text(form, "next"))

    def again(status: int, error: str) -> Response:
        return render(request, "login.html", None, status, username=username, next=target, error=error)

    wrong = "Wrong username, password or code. Each code works only once."
    try:
        credentials = LoginRequest(
            username=username, password=str(form.get("password", "")), totp=text(form, "totp").replace(" ", "")
        )
        token = await run_in_threadpool(log_in, request, conn, settings, credentials, client_address(request))
    except ValidationError:
        return again(401, wrong)
    except LoginFailed as exc:
        if str(exc) == "throttled":
            return again(429, "Too many attempts. Wait five minutes and try again.")
        return again(401, wrong)
    subject = auth.token_subject(conn, settings.jwt_secret, token)
    if subject is None or subject.role not in ("admin", "approver"):
        return again(403, "These pages are for administrators and approvers.")
    response = RedirectResponse(target, 303, HEADERS)
    response.set_cookie(COOKIE, token, max_age=auth.TOKEN_TTL_S, secure=True, httponly=True, samesite="strict")
    return response


@router.post("/logout")
def logout(who: AnyVisitor, form: Form, conn: Conn) -> Response:
    auth.void_tokens(conn, who.subject.id, int(time.time()))
    response = go("login")
    response.delete_cookie(COOKIE, secure=True, httponly=True, samesite="strict")
    return response


@router.get("/")
def front_page(who: AnyVisitor) -> Response:
    return go("sessions" if who.is_admin else "approvals")


# Sessions


@router.get("/sessions")
def sessions_page(request: Request, who: Admin, conn: Conn) -> Response:
    now = int(time.time())
    rows = policy.list_live_sessions(conn, now)
    return render(request, "sessions.html", who, sessions=rows, overdue_before=now - OVERDUE_S)


def confirm(
    request: Request, who: Visitor, title: str, facts: dict[str, str], button: str, back: str, **extra: Any
) -> Response:
    """A page that asks for a reason before something is ended."""
    context = {"warning": None, "ask_reason": True} | extra
    return render(request, "confirm.html", who, title=title, facts=facts, button=button, back=back, **context)


def live_session(conn: sqlite3.Connection, session_id: str) -> models.Session:
    session = policy.fetch(conn, models.Session, session_id)
    if session is None:
        raise PageError(404, "There is no such session.")
    if session.ended_at is not None:
        raise PageError(409, f"This session has already ended: {session.end_reason}.")
    return session


def ask_kill(request: Request, who: Visitor, session: models.Session, **extra: Any) -> Response:
    facts = {
        "Operator": session.subject_id,
        "PLC": session.asset_id,
        "Action": session.action,
        "From": f"{session.source_ip} ({session.source_zone})",
    }
    warning = "The connection to the PLC is cut at once, even in the middle of a transfer."
    return confirm(request, who, "Kill session", facts, "Kill session", "/ui/sessions", warning=warning, **extra)


@router.get("/sessions/{session_id}/kill")
def kill_page(session_id: str, request: Request, who: Admin, conn: Conn) -> Response:
    return ask_kill(request, who, live_session(conn, session_id))


@router.post("/sessions/{session_id}/kill")
def kill(session_id: str, request: Request, who: Admin, form: Form, conn: Conn) -> Response:
    session = live_session(conn, session_id)
    try:
        reason = reason_in(form)
    except ValueError as exc:
        return ask_kill(request, who, session, status=422, error=str(exc))
    try:
        killed = manage.kill_and_push(conn, request.app.state.push_kill, session_id, who.subject.id, reason)
    except policy.SessionEnded:
        raise PageError(409, "This session has already ended.") from None
    return go("sessions", told("killed", [killed]))


# Approvals


@router.get("/approvals")
def approvals_page(request: Request, who: AnyVisitor, conn: Conn) -> Response:
    return render(request, "approvals.html", who, approvals=policy.pending_approvals(conn, int(time.time())))


def show_approval(
    request: Request, who: Visitor, conn: sqlite3.Connection, approval_id: str, **extra: Any
) -> Response:
    pending = policy.pending_approvals(conn, int(time.time()))
    approval = next((entry for entry in pending if entry.id == approval_id), None)
    if approval is None:
        raise PageError(404, REFUSALS["approval_closed"])
    return render(request, "approval.html", who, **({"approval": approval, "relogin": False} | extra))


@router.get("/approvals/{approval_id}")
def approval_page(approval_id: str, request: Request, who: AnyVisitor, conn: Conn) -> Response:
    return show_approval(request, who, conn, approval_id)


@router.post("/approvals/{approval_id}")
def decide_approval(approval_id: str, request: Request, who: AnyVisitor, form: Form, conn: Conn) -> Response:
    decision, note = text(form, "decision"), text(form, "note")[:256]
    if decision not in ("approve", "deny"):
        raise PageError(422, "Choose either Approve or Deny.")
    try:
        outcome = policy.decide_approval(
            conn, approval_id, who.subject, decision == "approve", note, int(time.time())
        )
    except policy.ApprovalNotFound:
        raise PageError(404, REFUSALS["approval_closed"]) from None
    if outcome in ("approved", "denied"):
        return go("approvals", outcome)
    stale = outcome == "mfa_stale"
    return show_approval(request, who, conn, approval_id, status=403, error=REFUSALS[outcome], relogin=stale)


# Policies and operators: shared by their forms


def window_in(form: FormData) -> dict[str, Any] | None:
    """The window fields, or None if all but the time zone are empty."""
    window = {"days": form.getlist("days"), "start": text(form, "start"), "end": text(form, "end")}
    return window | {"tz": text(form, "tz")} if any(window.values()) else None


def sentence(message: object) -> str:
    text = str(message)
    return f"{text[:1].upper()}{text[1:]}."


def explain(exc: ValidationError) -> list[str]:
    lines = []
    for error in exc.errors():
        where = " ".join(FIELD_NAMES.get(str(part), str(part)) for part in error["loc"] if isinstance(part, str))
        kind, message = error["type"], error["msg"].removeprefix("Value error, ")
        if kind == "string_pattern_mismatch":
            clock = error["loc"][-1] in ("start", "end")
            message = "use the form 06:00" if clock else "use lower-case letters, digits, dots and hyphens only"
        elif kind in ("string_too_short", "too_short"):
            message = "must not be empty"
        elif kind in ("int_parsing", "literal_error"):
            message = "is not valid"
        for column, name in FIELD_NAMES.items():
            message = re.sub(rf"\b{column}\b", name, message) if "_" in column else message
        lines.append(sentence(f"{where}: {message}" if where else message))
    return lines


def known(conn: sqlite3.Connection) -> dict[str, list[str]]:
    """Names already in use, offered as suggestions."""

    def values(query: str) -> list[str]:
        return [row[0] for row in conn.execute(query)]

    return {
        "groups": values(
            "SELECT subject_group FROM subjects WHERE subject_group IS NOT NULL"
            " UNION SELECT subject_group FROM policies ORDER BY 1"
        ),
        "zones": values("SELECT zone FROM assets UNION SELECT zone FROM policies ORDER BY 1"),
        "tags": values("SELECT tag FROM assets UNION SELECT tag FROM policies ORDER BY 1"),
        "source_zones": values("SELECT DISTINCT source_zone FROM policies ORDER BY 1"),
    }


# Policies

NEW_POLICY = {
    "id": "",
    "subject_group": "",
    "mfa_max_age_s": 900,
    "zone": "",
    "asset_class": "iec104_rtu",
    "tag": "",
    "actions": ["read"],
    "source_zone": "",
    "window": None,
    "max_session_s": 1800,
    "require_pep": True,
    "require_approval": False,
    "effect": "allow",
    "log_level": "info",
}


def policy_in(form: FormData, policy_id: str) -> dict[str, Any]:
    names = ("subject_group", "mfa_max_age_s", "zone", "asset_class", "tag", "source_zone")
    names += ("max_session_s", "effect", "log_level")
    return {name: text(form, name) for name in names} | {
        "id": policy_id,
        "actions": form.getlist("actions"),
        "window": window_in(form),
        "require_pep": "require_pep" in form,
        "require_approval": "require_approval" in form,
    }


def policy_form(
    request: Request, who: Visitor, conn: sqlite3.Connection, values: dict[str, Any], is_new: bool, **extra: Any
) -> Response:
    context = {"values": values, "is_new": is_new, "known": known(conn), "errors": []} | extra
    return render(request, "policy_form.html", who, **context)


def existing_policy(conn: sqlite3.Connection, policy_id: str) -> models.Policy:
    found = policy.fetch(conn, models.Policy, policy_id)
    if found is None:
        raise PageError(404, "There is no such policy.")
    return found


@router.get("/policies")
def policies_page(request: Request, who: Admin, conn: Conn) -> Response:
    rows = conn.execute("SELECT * FROM policies ORDER BY zone, subject_group, id")
    return render(request, "policies.html", who, policies=[models.Policy.from_row(row) for row in rows])


@router.get("/policies/new")
def new_policy_page(request: Request, who: Admin, conn: Conn) -> Response:
    return policy_form(request, who, conn, NEW_POLICY, True)


@router.post("/policies/new")
def create_policy(request: Request, who: Admin, form: Form, conn: Conn) -> Response:
    values = policy_in(form, text(form, "id"))
    try:
        manage.create_policy(conn, models.Policy(**values), actor(request, who))
    except ValidationError as exc:
        return policy_form(request, who, conn, values, True, status=422, errors=explain(exc))
    except manage.Refused as exc:
        return policy_form(request, who, conn, values, True, status=409, errors=[sentence(exc)])
    return go("policies", "saved")


@router.get("/policies/{policy_id}/edit")
def edit_policy_page(policy_id: str, request: Request, who: Admin, conn: Conn) -> Response:
    return policy_form(request, who, conn, existing_policy(conn, policy_id).model_dump(mode="json"), False)


@router.post("/policies/{policy_id}/edit")
def edit_policy(policy_id: str, request: Request, who: Admin, form: Form, conn: Conn) -> Response:
    values = policy_in(form, policy_id)
    try:
        manage.update_policy(conn, models.Policy(**values), actor(request, who))
    except ValidationError as exc:
        return policy_form(request, who, conn, values, False, status=422, errors=explain(exc))
    except manage.NotFound:
        raise PageError(404, "There is no such policy.") from None
    return go("policies", "saved")


@router.get("/policies/{policy_id}/delete")
def delete_policy_page(policy_id: str, request: Request, who: Admin, conn: Conn) -> Response:
    old = existing_policy(conn, policy_id)
    facts = {"Policy": old.id, "Effect": old.effect, "Group": old.subject_group, "Actions": ", ".join(old.actions)}
    if old.effect == "deny":
        warning = "This is a deny. Without it, a policy that allows the same access takes effect."
    else:
        warning = "Sessions that depend on this policy end at their next check."
    return confirm(
        request, who, "Delete policy", facts, "Delete policy", "/ui/policies", warning=warning, ask_reason=False
    )


@router.post("/policies/{policy_id}/delete")
def delete_policy(policy_id: str, request: Request, who: Admin, form: Form, conn: Conn) -> Response:
    try:
        manage.delete_policy(conn, policy_id, actor(request, who))
    except manage.NotFound:
        raise PageError(404, "There is no such policy.") from None
    return go("policies", "deleted")


# Decision log


@router.get("/decisions")
def decisions_page(request: Request, who: Admin, conn: Conn, settings: SettingsDep) -> Response:
    names = ("subject_id", "resource", "kind", "action", "verdict", "reason", "mode", "session_id", "since", "until")
    values = {name: text(request.query_params, name) for name in names}
    query: dict[str, Any] = {name: value or None for name, value in values.items()}
    error, rows = None, []
    try:
        for name in ("since", "until"):
            if query[name]:
                at = datetime.fromisoformat(query[name])
                query[name] = int((at if at.tzinfo else at.replace(tzinfo=ZoneInfo(settings.tz))).timestamp())
        before = text(request.query_params, "before_id")
        # One more than fits tells whether there is another page.
        rows = audit.search(conn, **query, before_id=int(before) if before else None, limit=PAGE_SIZE + 1)
    except (ValueError, OverflowError):
        error = "The filter has a time or a page that cannot be read."
    older = None
    if len(rows) > PAGE_SIZE:
        rows = rows[:PAGE_SIZE]
        older = "?" + urlencode({name: value for name, value in values.items() if value} | {"before_id": rows[-1].id})
    return render(
        request, "decisions.html", who, 422 if error else 200, rows=rows, values=values, older=older, error=error
    )


# Operators

NEW_SUBJECT = {
    "id": "",
    "display_name": "",
    "role": "user",
    "subject_group": "",
    "assigned_station": "",
    "shift_window": None,
    "active": True,
}


def subject_in(form: FormData, subject_id: str) -> dict[str, Any]:
    return {
        "id": subject_id,
        "display_name": text(form, "display_name"),
        "role": text(form, "role"),
        "subject_group": text(form, "subject_group") or None,
        "assigned_station": text(form, "assigned_station") or None,
        "shift_window": window_in(form),
        "active": "active" in form,
    }


def subject_form(
    request: Request, who: Visitor, conn: sqlite3.Connection, values: dict[str, Any], is_new: bool, **extra: Any
) -> Response:
    context = {"values": values, "is_new": is_new, "known": known(conn), "errors": []} | extra
    return render(request, "operator_form.html", who, **context)


def existing_subject(conn: sqlite3.Connection, subject_id: str) -> models.Subject:
    found = policy.fetch(conn, models.Subject, subject_id)
    if found is None:
        raise PageError(404, "There is no such operator.")
    return found


@router.get("/operators")
def operators_page(request: Request, who: Admin, conn: Conn) -> Response:
    rows = conn.execute("SELECT * FROM subjects ORDER BY active DESC, id").fetchall()
    enrolled = {row["id"] for row in rows if row["password_hash"] is not None}
    people = [models.Subject.from_row(row) for row in rows]
    return render(request, "operators.html", who, people=people, enrolled=enrolled)


@router.get("/operators/new")
def new_operator_page(request: Request, who: Admin, conn: Conn) -> Response:
    return subject_form(request, who, conn, NEW_SUBJECT, True)


@router.post("/operators/new")
def create_operator(request: Request, who: Admin, form: Form, conn: Conn) -> Response:
    values = subject_in(form, text(form, "id"))
    try:
        manage.create_subject(conn, models.Subject(**values), actor(request, who))
    except ValidationError as exc:
        return subject_form(request, who, conn, values, True, status=422, errors=explain(exc))
    except manage.Refused as exc:
        return subject_form(request, who, conn, values, True, status=409, errors=[sentence(exc)])
    return go(f"operators/{values['id']}/credentials")


@router.get("/operators/{subject_id}/edit")
def edit_operator_page(subject_id: str, request: Request, who: Admin, conn: Conn) -> Response:
    return subject_form(request, who, conn, existing_subject(conn, subject_id).model_dump(mode="json"), False)


@router.post("/operators/{subject_id}/edit")
def edit_operator(subject_id: str, request: Request, who: Admin, form: Form, conn: Conn) -> Response:
    values = subject_in(form, subject_id)
    try:
        killed = manage.update_subject(conn, request.app.state.push_kill, models.Subject(**values), actor(request, who))
    except ValidationError as exc:
        return subject_form(request, who, conn, values, False, status=422, errors=explain(exc))
    except manage.Refused as exc:
        return subject_form(request, who, conn, values, False, status=409, errors=[sentence(exc)])
    except manage.NotFound:
        raise PageError(404, "There is no such operator.") from None
    return go("operators", told("saved", killed))


def credentials_form(request: Request, who: Visitor, person: models.Subject, **extra: Any) -> Response:
    context = {"person": person, "secret": None, "min_length": auth.MIN_PASSWORD_LENGTH} | extra
    return render(request, "credentials.html", who, **context)


@router.get("/operators/{subject_id}/credentials")
def credentials_page(subject_id: str, request: Request, who: Admin, conn: Conn) -> Response:
    return credentials_form(request, who, existing_subject(conn, subject_id))


@router.post("/operators/{subject_id}/credentials")
def set_credentials(subject_id: str, request: Request, who: Admin, form: Form, conn: Conn) -> Response:
    person = existing_subject(conn, subject_id)
    password = str(form.get("password", ""))
    if password != str(form.get("repeat", "")):
        return credentials_form(request, who, person, status=422, error="The passwords do not match.")
    if len(password) > 256:
        return credentials_form(request, who, person, status=422, error="The password is too long.")
    try:
        secret = manage.set_credentials(conn, subject_id, password, actor(request, who))
    except manage.Refused as exc:
        return credentials_form(request, who, person, status=422, error=sentence(exc))
    return credentials_form(request, who, person, secret=secret)


# Certificates


@router.get("/certs")
def certs_page(request: Request, who: Admin, conn: Conn) -> Response:
    rows = conn.execute(
        "SELECT client_certs.*, display_name, pinned_cert_serial FROM client_certs"
        " JOIN subjects ON subjects.id = subject_id ORDER BY issued_at DESC, client_certs.rowid DESC LIMIT ?",
        (PAGE_SIZE,),
    ).fetchall()
    return render(request, "certs.html", who, certs=rows, now=int(time.time()))


def ask_revoke(request: Request, who: Visitor, conn: sqlite3.Connection, serial: str, **extra: Any) -> Response:
    row = conn.execute("SELECT * FROM client_certs WHERE serial = ? AND revoked_at IS NULL", (serial,)).fetchone()
    if row is None:
        raise PageError(404, "There is no such certificate, or it is already void.")
    count = len(policy.live_sessions(conn, "client_cert_serial", serial))
    facts = {"Operator": row["subject_id"], "Tablet": row["tablet_id"] or "–", "Open sessions": str(count)}
    warning = "Its sessions are cut at once. The operator can get a new certificate with a fresh login."
    title = "Revoke certificate"
    return confirm(request, who, title, facts, title, "/ui/certs", warning=warning, **extra)


@router.get("/certs/{serial}/revoke")
def revoke_page(serial: str, request: Request, who: Admin, conn: Conn) -> Response:
    return ask_revoke(request, who, conn, serial)


@router.post("/certs/{serial}/revoke")
def revoke(serial: str, request: Request, who: Admin, form: Form, conn: Conn) -> Response:
    try:
        reason = reason_in(form)
    except ValueError as exc:
        return ask_revoke(request, who, conn, serial, status=422, error=str(exc))
    try:
        killed = manage.revoke_cert(conn, request.app.state.push_kill, serial, actor(request, who), reason)
    except manage.NotFound:
        raise PageError(404, "There is no such certificate, or it is already void.") from None
    return go("certs", told("revoked", killed))


# Tablets


@router.get("/tablets")
def tablets_page(request: Request, who: Admin, conn: Conn) -> Response:
    rows = conn.execute("SELECT * FROM assets WHERE asset_class = 'field_tablet' ORDER BY id")
    stale_before = int(time.time()) - policy.HEALTH_MAX_AGE_S
    tablets = [models.Asset.from_row(row) for row in rows]
    return render(request, "tablets.html", who, tablets=tablets, stale_before=stale_before)


def tablet_form(request: Request, who: Visitor, conn: sqlite3.Connection, tablet_id: str, **extra: Any) -> Response:
    tablet = policy.fetch(conn, models.Asset, tablet_id)
    if tablet is None or tablet.asset_class != "field_tablet":
        raise PageError(404, "There is no such tablet.")
    return render(request, "tablet_form.html", who, tablet=tablet, **extra)


@router.get("/tablets/{tablet_id}/health")
def tablet_page(tablet_id: str, request: Request, who: Admin, conn: Conn) -> Response:
    return tablet_form(request, who, conn, tablet_id)


@router.post("/tablets/{tablet_id}/health")
def set_tablet_health(tablet_id: str, request: Request, who: Admin, form: Form, conn: Conn) -> Response:
    health = text(form, "health")
    if health not in CHOICES["healths"]:
        return tablet_form(request, who, conn, tablet_id, status=422, error="Choose a state.")
    try:
        reason = reason_in(form)
    except ValueError as exc:
        return tablet_form(request, who, conn, tablet_id, status=422, error=str(exc))
    push = request.app.state.push_kill
    try:
        killed = manage.set_tablet_health(conn, push, tablet_id, health, actor(request, who), reason)
    except manage.NotFound:
        raise PageError(404, "There is no such tablet.") from None
    return go("tablets", told("saved", killed))


# Setup


def send_to_login(request: Request, exc: NotLoggedIn) -> Response:
    # A form cannot be sent again after the login, so only pages are worth going back to.
    target = request.url.path if request.method == "GET" else ""
    return go("login") if next_page(target) == "/ui/" else go(f"login?{urlencode({'next': target})}")


def show_error(request: Request, exc: PageError) -> Response:
    return render(request, "error.html", None, exc.status, message=exc.message)


def install(app: FastAPI) -> None:
    app.state.templates = make_templates(app.state.settings.tz, app.state.settings.monitor_stations)
    app.add_exception_handler(NotLoggedIn, send_to_login)
    app.add_exception_handler(PageError, show_error)
    app.mount("/ui/static", StaticFiles(directory=UI_DIR / "static"), name="static")
    app.include_router(router)
