"""What administrators do. Every act is logged in the transaction that carries it out, so
nothing changes without a trace."""

import sqlite3
import time
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel

from pdp import audit, auth, certs, models, policy

# Tells a PEP to drop a session: PEP, session and reason. Returns whether it confirmed.
Push = Callable[[str, str, str], bool]


@dataclass(frozen=True)
class Actor:
    """Who does it, and from where."""

    id: str
    address: str


class Refused(Exception):
    """With a message for the administrator."""


class NotFound(Exception):
    pass


def log(
    conn: sqlite3.Connection, by: Actor, resource: str, action: str, reason: str, context: dict[str, Any]
) -> None:
    audit.event(
        conn,
        int(time.time()),
        "admin",
        by.id,
        resource,
        action,
        "allow",
        reason,
        {"source_ip": by.address} | context,
    )


# Killing sessions


class KillResponse(BaseModel):
    session_id: str
    state: str = "killed"
    # False means the PEP could not be told. It finds out when the session's TTL runs out.
    delivered: bool


def kill_and_push(
    conn: sqlite3.Connection, push: Push, session_id: str, admin_id: str, reason: str
) -> KillResponse:
    """Killed in the database first: if the push fails, the PEP's next decision call for
    this session is denied."""
    session = policy.kill(conn, session_id, admin_id, reason, int(time.time()))
    started = time.perf_counter()
    delivered = push(session.pep_id, session.id, reason)
    if not delivered:
        policy.record_kill(conn, session, admin_id, "kill_not_delivered", reason, int(time.time()), started)
    return KillResponse(session_id=session.id, delivered=delivered)


def kill_all(
    conn: sqlite3.Connection, push: Push, session_ids: list[str], admin_id: str, reason: str
) -> list[KillResponse]:
    killed = []
    for session_id in session_ids:
        with suppress(policy.SessionEnded):
            killed.append(kill_and_push(conn, push, session_id, admin_id, reason))
    return killed


# Policies


def create_policy(conn: sqlite3.Connection, new: models.Policy, by: Actor) -> None:
    with models.transaction(conn):
        if policy.fetch(conn, models.Policy, new.id) is not None:
            raise Refused(f"policy {new.id} already exists")
        models.insert(conn, new)
        log(conn, by, new.id, "create_policy", "policy_created", {"policy": new.model_dump(mode="json")})


def update_policy(conn: sqlite3.Connection, new: models.Policy, by: Actor) -> None:
    with models.transaction(conn):
        old = policy.fetch(conn, models.Policy, new.id)
        if old is None:
            raise NotFound(new.id)
        update(conn, new, "id")
        before, after = old.model_dump(mode="json"), new.model_dump(mode="json")
        log(conn, by, new.id, "update_policy", "policy_updated", {"before": before, "after": after})


def delete_policy(conn: sqlite3.Connection, policy_id: str, by: Actor) -> None:
    with models.transaction(conn):
        old = policy.fetch(conn, models.Policy, policy_id)
        if old is None:
            raise NotFound(policy_id)
        conn.execute("DELETE FROM policies WHERE id = ?", (policy_id,))
        log(conn, by, policy_id, "delete_policy", "policy_deleted", {"policy": old.model_dump(mode="json")})


def update(conn: sqlite3.Connection, row: models.Row, *keep: str) -> None:
    """Write a row back, except for the columns in keep."""
    values = row.to_row()
    columns = ", ".join(f'"{name}" = :{name}' for name in values if name not in keep)
    conn.execute(f"UPDATE {row.table} SET {columns} WHERE id = :id", values)


# People

# What logins and certificates change on their own. An administrator's form may be older.
LIVE_COLUMNS = ("last_mfa_at", "pinned_cert_serial")


def create_subject(conn: sqlite3.Connection, new: models.Subject, by: Actor) -> None:
    with models.transaction(conn):
        if policy.fetch(conn, models.Subject, new.id) is not None:
            raise Refused(f"operator {new.id} already exists")
        models.insert(conn, new)
        log(conn, by, new.id, "create_subject", "subject_created", {"subject": new.model_dump(mode="json")})


def update_subject(conn: sqlite3.Connection, push: Push, new: models.Subject, by: Actor) -> list[KillResponse]:
    """Someone who is no longer active loses every session at once. Other changes count
    from the next decision on."""
    with models.transaction(conn):
        old = policy.fetch(conn, models.Subject, new.id)
        if old is None:
            raise NotFound(new.id)
        if new.id == by.id and (new.role != old.role or not new.active):
            raise Refused("you cannot take away your own access")
        update(conn, new, "id", *LIVE_COLUMNS)
        before, after = (s.model_dump(mode="json", exclude=set(LIVE_COLUMNS)) for s in (old, new))
        log(conn, by, new.id, "update_subject", "subject_updated", {"before": before, "after": after})
    if new.active:
        return []
    return kill_all(conn, push, policy.live_sessions(conn, "subject_id", new.id), by.id, "account disabled")


def set_credentials(conn: sqlite3.Connection, subject_id: str, password: str, by: Actor) -> str:
    """Returns the new TOTP secret. Every earlier login of this person ends."""
    with models.transaction(conn):
        try:
            secret = auth.enroll(conn, subject_id, password)
        except ValueError as exc:
            raise Refused(str(exc)) from None
        log(conn, by, subject_id, "enroll", "credentials_set", {})
    return secret


# Certificates and tablets


def revoke_cert(
    conn: sqlite3.Connection, push: Push, serial: str, by: Actor, reason: str
) -> list[KillResponse]:
    if not certs.revoke(conn, serial, by.id, reason, int(time.time())):
        raise NotFound(serial)
    sessions = policy.live_sessions(conn, "client_cert_serial", serial)
    return kill_all(conn, push, sessions, by.id, f"certificate revoked: {reason}")


def set_tablet_health(
    conn: sqlite3.Connection, push: Push, tablet_id: str, health: models.Health, by: Actor, reason: str
) -> list[KillResponse]:
    tablet = policy.fetch(conn, models.Asset, tablet_id)
    if tablet is None or tablet.asset_class != "field_tablet":
        raise NotFound(tablet_id)
    policy.set_tablet_health(conn, tablet.id, health, by.id, reason, int(time.time()))
    if health != "unhealthy":
        return []
    sessions = policy.live_sessions(conn, "tablet_id", tablet.id)
    return kill_all(conn, push, sessions, by.id, f"tablet unhealthy: {reason}")
