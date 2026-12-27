"""SQLite schema, row models and seed loader for the policy decision point.

All timestamps are integer UTC epoch seconds. Rules that must hold no matter which
code path writes a row are CHECK constraints or triggers; the pydantic models repeat
them so that callers get a readable error before SQLite rejects the write.
"""

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from ipaddress import IPv4Address
from pathlib import Path
from typing import Annotated, Any, ClassVar, Literal, Self
from zoneinfo import ZoneInfo

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SCHEMA_VERSION = 2
SEED_DIR = Path(__file__).parent / "seed"

# Everything that switches or controls and sits behind a PEP. The code calls all of them PLCs.
PLC_CLASSES = ("iec104_rtu", "modbus_plc", "s7_plc")
WRITE_ACTIONS = ("write", "program")
MAX_SESSION_S = 8 * 3600
MAX_CERT_LIFETIME_S = 8 * 3600

Slug = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9.-]*$", max_length=64)]
Epoch = Annotated[int, Field(ge=0)]
AssetClass = Literal["iec104_rtu", "modbus_plc", "s7_plc", "field_tablet"]
Action = Literal["read", "write", "program"]
Health = Literal["unknown", "healthy", "degraded", "unhealthy"]
Role = Literal["user", "approver", "admin"]
Effect = Literal["allow", "deny"]
LogLevel = Literal["info", "warning", "critical"]
SessionState = Literal["pending_approval", "active", "closed", "killed", "expired"]
ApprovalState = Literal["pending", "approved", "denied", "expired"]
DecisionKind = Literal["decision", "reconnect", "approval", "kill", "login", "admin"]
Mode = Literal["enforce", "monitor"]
Day = Literal["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
ClockTime = Annotated[str, Field(pattern=r"^([01][0-9]|2[0-3]):[0-5][0-9]$")]

SCHEMA = (
    """
    CREATE TABLE assets (
        id                TEXT PRIMARY KEY,
        name              TEXT NOT NULL,
        asset_class       TEXT NOT NULL CHECK (asset_class IN ('iec104_rtu', 'modbus_plc', 's7_plc', 'field_tablet')),
        zone              TEXT NOT NULL,
        tag               TEXT NOT NULL,
        address           TEXT NOT NULL UNIQUE,
        port              INTEGER CHECK (port BETWEEN 1 AND 65535),
        front_address     TEXT UNIQUE,
        pep_id            TEXT,
        health            TEXT NOT NULL DEFAULT 'unknown'
                          CHECK (health IN ('unknown', 'healthy', 'degraded', 'unhealthy')),
        health_checked_at INTEGER,
        CHECK ((asset_class = 'field_tablet') = (port IS NULL)),
        CHECK ((asset_class = 'field_tablet') = (pep_id IS NULL)),
        CHECK ((asset_class = 'field_tablet') = (front_address IS NULL)),
        CHECK (front_address <> address),
        CHECK (health = 'unknown' OR health_checked_at IS NOT NULL)
    ) STRICT
    """,
    # An admin has no subject_group, so no policy can ever match one: whoever edits
    # policy cannot use it to reach a PLC.
    """
    CREATE TABLE subjects (
        id                 TEXT PRIMARY KEY,
        display_name       TEXT NOT NULL,
        subject_group      TEXT,
        role               TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'approver', 'admin')),
        assigned_station      TEXT,
        shift_window       TEXT CHECK (shift_window IS NULL OR json_valid(shift_window)),
        active             INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
        last_mfa_at        INTEGER,
        pinned_cert_serial TEXT,
        password_hash      TEXT,
        totp_secret        TEXT,
        last_totp_step     INTEGER,
        tokens_valid_from  INTEGER NOT NULL DEFAULT 0,
        CHECK ((role = 'admin') = (subject_group IS NULL)),
        CHECK ((assigned_station IS NULL) = (shift_window IS NULL)),
        FOREIGN KEY (pinned_cert_serial, id) REFERENCES client_certs (serial, subject_id)
    ) STRICT
    """,
    f"""
    CREATE TABLE policies (
        id               TEXT PRIMARY KEY,
        subject_group    TEXT NOT NULL,
        mfa_max_age_s    INTEGER NOT NULL CHECK (mfa_max_age_s > 0),
        zone             TEXT NOT NULL,
        asset_class      TEXT NOT NULL CHECK (asset_class IN ('iec104_rtu', 'modbus_plc', 's7_plc', 'field_tablet')),
        tag              TEXT NOT NULL,
        actions          TEXT NOT NULL
                         CHECK (CASE WHEN json_valid(actions) THEN json_array_length(actions) > 0 ELSE 0 END),
        source_zone      TEXT NOT NULL,
        "window"         TEXT CHECK ("window" IS NULL OR json_valid("window")),
        max_session_s    INTEGER NOT NULL CHECK (max_session_s BETWEEN 1 AND {MAX_SESSION_S}),
        require_pep      INTEGER NOT NULL DEFAULT 1 CHECK (require_pep IN (0, 1)),
        require_approval INTEGER NOT NULL DEFAULT 0 CHECK (require_approval IN (0, 1)),
        effect           TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
        log_level        TEXT NOT NULL DEFAULT 'info' CHECK (log_level IN ('info', 'warning', 'critical')),
        CHECK (require_pep = 1 OR asset_class = 'field_tablet'),
        CHECK (effect = 'deny' OR require_approval = 1
               OR (instr(actions, '"write"') = 0 AND instr(actions, '"program"') = 0))
    ) STRICT
    """,
    """
    CREATE INDEX policies_tuple ON policies (subject_group, zone, asset_class, tag, source_zone)
    """,
    f"""
    CREATE TABLE client_certs (
        serial             TEXT PRIMARY KEY,
        subject_id         TEXT NOT NULL REFERENCES subjects (id),
        tablet_id          TEXT REFERENCES assets (id),
        fingerprint_sha256 TEXT NOT NULL UNIQUE
                           CHECK (length(fingerprint_sha256) = 64
                                  AND fingerprint_sha256 NOT GLOB '*[^0-9a-f]*'),
        not_before         INTEGER NOT NULL,
        not_after          INTEGER NOT NULL,
        issued_at          INTEGER NOT NULL,
        issued_by          TEXT NOT NULL REFERENCES subjects (id),
        revoked_at         INTEGER,
        revoked_reason     TEXT,
        UNIQUE (serial, subject_id),
        CHECK (not_after > not_before AND not_after - not_before <= {MAX_CERT_LIFETIME_S}),
        CHECK ((revoked_at IS NULL) = (revoked_reason IS NULL))
    ) STRICT
    """,
    """
    CREATE INDEX client_certs_subject ON client_certs (subject_id)
    """,
    # policy_id is plain text here and in decisions: deleting a policy must neither
    # be blocked by history nor rewrite it.
    """
    CREATE TABLE sessions (
        id                 TEXT PRIMARY KEY,
        subject_id         TEXT NOT NULL REFERENCES subjects (id),
        asset_id           TEXT NOT NULL REFERENCES assets (id),
        action             TEXT NOT NULL CHECK (action IN ('read', 'write', 'program')),
        policy_id          TEXT,
        pep_id             TEXT NOT NULL,
        source_zone        TEXT NOT NULL,
        source_ip          TEXT NOT NULL,
        tablet_id          TEXT REFERENCES assets (id),
        client_cert_serial TEXT REFERENCES client_certs (serial),
        state              TEXT NOT NULL
                           CHECK (state IN ('pending_approval', 'active', 'closed', 'killed', 'expired')),
        created_at         INTEGER NOT NULL,
        started_at         INTEGER,
        last_seen_at       INTEGER,
        ttl_expires_at     INTEGER,
        expires_at         INTEGER,
        ended_at           INTEGER,
        ended_by           TEXT,
        end_reason         TEXT,
        UNIQUE (id, subject_id),
        CHECK (state <> 'active' OR (started_at IS NOT NULL AND ttl_expires_at IS NOT NULL
                                     AND expires_at IS NOT NULL)),
        CHECK (ttl_expires_at <= expires_at),
        CHECK ((state IN ('closed', 'killed', 'expired')) = (ended_at IS NOT NULL)),
        CHECK ((ended_at IS NULL) = (end_reason IS NULL))
    ) STRICT
    """,
    """
    CREATE INDEX sessions_state ON sessions (state)
    """,
    """
    CREATE TRIGGER sessions_stay_ended BEFORE UPDATE ON sessions
    WHEN OLD.state IN ('closed', 'killed', 'expired') AND NEW.state <> OLD.state
    BEGIN SELECT RAISE(ABORT, 'an ended session cannot change state'); END
    """,
    # The composite key ties requested_by to the session's own subject, so nobody can
    # approve their own session by filing the request under another name.
    """
    CREATE TABLE approvals (
        id           TEXT PRIMARY KEY,
        session_id   TEXT NOT NULL,
        requested_by TEXT NOT NULL,
        approver_id  TEXT REFERENCES subjects (id),
        state        TEXT NOT NULL DEFAULT 'pending'
                     CHECK (state IN ('pending', 'approved', 'denied', 'expired')),
        requested_at INTEGER NOT NULL,
        expires_at   INTEGER NOT NULL,
        decided_at   INTEGER,
        note         TEXT,
        CHECK (expires_at > requested_at),
        CHECK (approver_id IS NULL OR approver_id <> requested_by),
        CHECK ((state IN ('approved', 'denied')) = (approver_id IS NOT NULL)),
        CHECK ((state = 'pending') = (decided_at IS NULL)),
        CHECK (state <> 'approved' OR decided_at <= expires_at),
        FOREIGN KEY (session_id, requested_by) REFERENCES sessions (id, subject_id)
    ) STRICT
    """,
    """
    CREATE UNIQUE INDEX approvals_one_pending ON approvals (session_id) WHERE state = 'pending'
    """,
    """
    CREATE TRIGGER approvals_start_pending BEFORE INSERT ON approvals
    WHEN NEW.state <> 'pending'
    BEGIN SELECT RAISE(ABORT, 'an approval must be created pending'); END
    """,
    """
    CREATE TRIGGER approvals_decided_once BEFORE UPDATE ON approvals
    WHEN OLD.state <> 'pending'
         OR NEW.session_id <> OLD.session_id
         OR NEW.requested_by <> OLD.requested_by
         OR NEW.requested_at <> OLD.requested_at
         OR NEW.expires_at <> OLD.expires_at
    BEGIN SELECT RAISE(ABORT, 'an approval can only be decided once and not altered'); END
    """,
    """
    CREATE TRIGGER approvals_need_approver BEFORE UPDATE ON approvals
    WHEN NEW.state IN ('approved', 'denied') AND NOT EXISTS (
        SELECT 1 FROM subjects WHERE id = NEW.approver_id AND role = 'approver' AND active = 1)
    BEGIN SELECT RAISE(ABORT, 'approver must be an active subject with the approver role'); END
    """,
    """
    CREATE TRIGGER approvals_no_delete BEFORE DELETE ON approvals
    BEGIN SELECT RAISE(ABORT, 'approvals cannot be deleted'); END
    """,
    # subject_id and resource are plain text: requests naming unknown subjects or
    # assets are denied, and those denials have to be logged too.
    """
    CREATE TABLE decisions (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        decided_at INTEGER NOT NULL,
        kind       TEXT NOT NULL DEFAULT 'decision'
                   CHECK (kind IN ('decision', 'reconnect', 'approval', 'kill', 'login', 'admin')),
        subject_id TEXT NOT NULL,
        resource   TEXT NOT NULL,
        action     TEXT NOT NULL,
        context    TEXT NOT NULL CHECK (json_valid(context)),
        verdict    TEXT NOT NULL CHECK (verdict IN ('allow', 'deny')),
        reason     TEXT NOT NULL,
        policy_id  TEXT,
        session_id TEXT,
        ttl_s      INTEGER NOT NULL CHECK (ttl_s >= 0),
        latency_ms REAL NOT NULL CHECK (latency_ms >= 0),
        mode       TEXT NOT NULL DEFAULT 'enforce' CHECK (mode IN ('enforce', 'monitor')),
        log_level  TEXT NOT NULL DEFAULT 'info' CHECK (log_level IN ('info', 'warning', 'critical'))
    ) STRICT
    """,
    """
    CREATE INDEX decisions_time ON decisions (decided_at)
    """,
    """
    CREATE INDEX decisions_subject ON decisions (subject_id, decided_at)
    """,
    """
    CREATE TRIGGER decisions_no_update BEFORE UPDATE ON decisions
    BEGIN SELECT RAISE(ABORT, 'decisions are append-only'); END
    """,
    """
    CREATE TRIGGER decisions_no_delete BEFORE DELETE ON decisions
    BEGIN SELECT RAISE(ABORT, 'decisions are append-only'); END
    """,
)


class Window(BaseModel):
    """Weekly time window in local time. When end is before start the window runs past
    midnight and belongs to the day it starts on."""

    model_config = ConfigDict(extra="forbid")

    days: list[Day] = Field(min_length=1)
    start: ClockTime
    end: ClockTime
    tz: str

    @field_validator("days")
    @classmethod
    def _unique_days(cls, days: list[str]) -> list[str]:
        if len(set(days)) != len(days):
            raise ValueError("days must not repeat")
        return days

    @field_validator("tz")
    @classmethod
    def _known_tz(cls, tz: str) -> str:
        try:
            ZoneInfo(tz)
        except (KeyError, ValueError, OSError) as exc:
            raise ValueError(f"unknown time zone: {tz}") from exc
        return tz

    @model_validator(mode="after")
    def _not_empty(self) -> Self:
        if self.start == self.end:
            raise ValueError("start and end must differ")
        return self


class Row(BaseModel):
    """A table row. Lists and objects are stored as JSON text."""

    model_config = ConfigDict(extra="forbid")

    table: ClassVar[str]
    json_columns: ClassVar[frozenset[str]] = frozenset()
    hidden_columns: ClassVar[frozenset[str]] = frozenset()

    def to_row(self) -> dict[str, Any]:
        data = self.model_dump(mode="json")
        for column in self.json_columns:
            if data[column] is not None:
                data[column] = json.dumps(data[column])
        return data

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> Self:
        data = {key: row[key] for key in row.keys() if key not in cls.hidden_columns}
        for column in cls.json_columns:
            if data[column] is not None:
                data[column] = json.loads(data[column])
        return cls.model_validate(data)


class Asset(Row):
    """Clients never learn a PLC's own address: they connect to front_address, which its
    PEP holds, on the PLC's port."""

    table: ClassVar[str] = "assets"

    id: Slug
    name: str = Field(min_length=1)
    asset_class: AssetClass
    zone: Slug
    tag: Slug
    address: IPv4Address
    port: int | None = Field(default=None, ge=1, le=65535)
    front_address: IPv4Address | None = None
    pep_id: Slug | None = None
    health: Health = "unknown"
    health_checked_at: Epoch | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.asset_class in PLC_CLASSES:
            if self.port is None or self.pep_id is None or self.front_address is None:
                raise ValueError("a PLC needs a port, a PEP and the front address that PEP holds for it")
            if self.front_address == self.address:
                raise ValueError("front_address must differ from the PLC's own address")
        elif self.port is not None or self.pep_id is not None or self.front_address is not None:
            raise ValueError("a field tablet has no port, PEP or front address")
        if self.health != "unknown" and self.health_checked_at is None:
            raise ValueError("a known health state needs health_checked_at")
        return self


class Subject(Row):
    """Credentials are hidden columns: they never enter this model, so they cannot leak
    through an API response or a template."""

    table: ClassVar[str] = "subjects"
    json_columns: ClassVar[frozenset[str]] = frozenset({"shift_window"})
    hidden_columns: ClassVar[frozenset[str]] = frozenset(
        {"password_hash", "totp_secret", "last_totp_step", "tokens_valid_from"}
    )

    id: Slug
    display_name: str = Field(min_length=1)
    subject_group: Slug | None = None
    role: Role = "user"
    assigned_station: Slug | None = None
    shift_window: Window | None = None
    active: bool = True
    last_mfa_at: Epoch | None = None
    pinned_cert_serial: str | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if (self.role == "admin") != (self.subject_group is None):
            raise ValueError("admins have no subject_group and everyone else needs one")
        if (self.assigned_station is None) != (self.shift_window is None):
            raise ValueError("assigned_station and shift_window must be set together")
        return self


class Policy(Row):
    table: ClassVar[str] = "policies"
    json_columns: ClassVar[frozenset[str]] = frozenset({"actions", "window"})

    id: Slug
    subject_group: Slug
    mfa_max_age_s: int = Field(gt=0)
    zone: Slug
    asset_class: AssetClass
    tag: Slug
    actions: list[Action] = Field(min_length=1)
    source_zone: Slug
    window: Window | None = None
    max_session_s: int = Field(gt=0, le=MAX_SESSION_S)
    require_pep: bool = True
    require_approval: bool = False
    effect: Effect
    log_level: LogLevel = "info"

    @field_validator("actions")
    @classmethod
    def _unique_actions(cls, actions: list[str]) -> list[str]:
        if len(set(actions)) != len(actions):
            raise ValueError("actions must not repeat")
        return actions

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.asset_class in PLC_CLASSES and not self.require_pep:
            raise ValueError("a PLC policy must require a PEP")
        writes = any(action in WRITE_ACTIONS for action in self.actions)
        if self.effect == "allow" and writes and not self.require_approval:
            raise ValueError("a policy that allows write actions must require approval")
        return self


class ClientCert(Row):
    table: ClassVar[str] = "client_certs"

    serial: str = Field(min_length=1)
    subject_id: str
    tablet_id: str | None = None
    fingerprint_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    not_before: Epoch
    not_after: Epoch
    issued_at: Epoch
    issued_by: str
    revoked_at: Epoch | None = None
    revoked_reason: str | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if not 0 < self.not_after - self.not_before <= MAX_CERT_LIFETIME_S:
            raise ValueError("a client cert is valid for at most 8 hours")
        if (self.revoked_at is None) != (self.revoked_reason is None):
            raise ValueError("revoked_at and revoked_reason must be set together")
        return self


class Session(Row):
    table: ClassVar[str] = "sessions"

    id: str
    subject_id: str
    asset_id: str
    action: Action
    policy_id: str | None = None
    pep_id: str
    source_zone: str
    source_ip: IPv4Address
    tablet_id: str | None = None
    client_cert_serial: str | None = None
    state: SessionState
    created_at: Epoch
    started_at: Epoch | None = None
    last_seen_at: Epoch | None = None
    ttl_expires_at: Epoch | None = None
    expires_at: Epoch | None = None
    ended_at: Epoch | None = None
    ended_by: str | None = None
    end_reason: str | None = None


class Approval(Row):
    table: ClassVar[str] = "approvals"

    id: str
    session_id: str
    requested_by: str
    approver_id: str | None = None
    state: ApprovalState = "pending"
    requested_at: Epoch
    expires_at: Epoch
    decided_at: Epoch | None = None
    note: str | None = None


class Decision(Row):
    table: ClassVar[str] = "decisions"
    json_columns: ClassVar[frozenset[str]] = frozenset({"context"})

    id: int | None = None
    decided_at: Epoch
    kind: DecisionKind = "decision"
    subject_id: str
    resource: str
    action: str
    context: dict[str, Any]
    verdict: Effect
    reason: str
    policy_id: str | None = None
    session_id: str | None = None
    ttl_s: int = Field(ge=0)
    latency_ms: float = Field(ge=0)
    mode: Mode = "enforce"
    log_level: LogLevel = "info"


ROW_MODELS: tuple[type[Row], ...] = (Asset, Subject, Policy, ClientCert, Session, Approval, Decision)
SEEDED_MODELS: tuple[type[Row], ...] = (Asset, Subject, Policy)


def connect(path: str | Path) -> sqlite3.Connection:
    # FastAPI may open, use and close one request's connection on different threads.
    conn = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 5000")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


@contextmanager
def transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    conn.execute("COMMIT")


def insert(conn: sqlite3.Connection, row: Row) -> int:
    data = row.to_row()
    columns = ", ".join(f'"{column}"' for column in data)
    values = ", ".join(f":{column}" for column in data)
    return conn.execute(f"INSERT INTO {row.table} ({columns}) VALUES ({values})", data).lastrowid


def load_seed(model: type[Row], seed_dir: Path = SEED_DIR) -> list[Row]:
    raw = json.loads((seed_dir / f"{model.table}.json").read_text(encoding="utf-8"))
    return [model.model_validate(item) for item in raw]


def init_db(conn: sqlite3.Connection, seed_dir: Path = SEED_DIR) -> bool:
    """Create and seed a new database. Returns False if it already exists.

    Seeding happens only together with creation, so a seed policy that an admin has
    deleted does not come back on the next restart.
    """
    with transaction(conn):
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version == SCHEMA_VERSION:
            return False
        if version != 0:
            raise RuntimeError(f"database schema is version {version}, expected {SCHEMA_VERSION}")
        for statement in SCHEMA:
            conn.execute(statement)
        for model in SEEDED_MODELS:
            for row in load_seed(model, seed_dir):
                insert(conn, row)
        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
    return True
