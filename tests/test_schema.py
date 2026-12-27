"""The rules in the schema hold even for code that bypasses the pydantic models."""

import re
import sqlite3
from typing import Literal, get_args, get_origin

import pytest
from conftest import NOW

from pdp import models


def raw_insert(conn, table, **values):
    columns = ", ".join(f'"{column}"' for column in values)
    marks = ", ".join(f":{column}" for column in values)
    conn.execute(f"INSERT INTO {table} ({columns}) VALUES ({marks})", values)


def raw_update(conn, table, row_id, **values):
    assignments = ", ".join(f'"{column}" = :{column}' for column in values)
    conn.execute(f"UPDATE {table} SET {assignments} WHERE id = :row_id", values | {"row_id": row_id})


def rejected(match=None):
    return pytest.raises(sqlite3.IntegrityError, match=match)


def test_tables(conn):
    rows = conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
    assert {row["name"] for row in rows} == {
        "assets",
        "subjects",
        "policies",
        "sessions",
        "decisions",
        "client_certs",
        "approvals",
    }


ENUM_COLUMNS = [
    (model.table, name, get_args(field.annotation))
    for model in models.ROW_MODELS
    for name, field in model.model_fields.items()
    if get_origin(field.annotation) is Literal
]


@pytest.mark.parametrize(("table", "column", "values"), ENUM_COLUMNS, ids=lambda value: str(value))
def test_schema_and_models_allow_the_same_values(conn, table, column, values):
    sql = conn.execute("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)).fetchone()[0]
    allowed = re.search(rf"\b{column} IN \(([^)]*)\)", sql)
    assert allowed, f"{table}.{column} has no CHECK"
    assert set(re.findall(r"'(\w+)'", allowed[1])) == set(values)


def test_connection_pragmas(conn):
    assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"


def test_transaction_rolls_back(conn):
    with pytest.raises(RuntimeError):
        with models.transaction(conn):
            conn.execute("DELETE FROM policies")
            raise RuntimeError
    assert conn.execute("SELECT count(*) FROM policies").fetchone()[0] == 8


# policies


@pytest.mark.parametrize(
    "overrides",
    [
        {"actions": "[]"},
        {"actions": "read"},
        {"actions": '"read"'},
        {"actions": '["write"]'},
        {"actions": '["read", "program"]'},
        {"require_pep": 0},
        {"require_pep": 2, "asset_class": "field_tablet"},
        {"require_approval": 2},
        {"mfa_max_age_s": 0},
        {"max_session_s": 0},
        {"max_session_s": models.MAX_SESSION_S + 1},
        {"max_session_s": "soon"},
        {"effect": "permit"},
        {"window": "{"},
    ],
)
def test_policy_constraints(conn, make_policy, overrides):
    row = make_policy().to_row()
    with rejected():
        raw_insert(conn, "policies", **(row | overrides))
    raw_insert(conn, "policies", **row)


# assets and subjects


@pytest.mark.parametrize(
    ("asset_id", "values"),
    [
        ("rtu-s1-feeder", {"pep_id": None}),
        ("rtu-s1-feeder", {"port": None}),
        ("rtu-s1-feeder", {"front_address": None}),
        ("rtu-s1-feeder", {"front_address": "10.10.1.10"}),
        ("rtu-s1-feeder", {"front_address": "10.30.1.11"}),
        ("rtu-s1-feeder", {"port": 0}),
        ("rtu-s1-feeder", {"port": 65536}),
        ("rtu-s1-feeder", {"address": "10.10.1.11"}),
        ("rtu-s1-feeder", {"health": "healthy"}),
        ("tab-s1-01", {"pep_id": "pep-station-1"}),
        ("tab-s1-01", {"front_address": "10.30.1.99"}),
        ("tab-s1-01", {"health": "fine"}),
    ],
)
def test_asset_constraints(conn, asset_id, values):
    with rejected():
        raw_update(conn, "assets", asset_id, **values)


def test_tablet_health_can_be_recorded(conn):
    raw_update(conn, "assets", "tab-s1-01", health="degraded", health_checked_at=NOW)


@pytest.mark.parametrize(
    ("subject_id", "values"),
    [
        ("adm.ot", {"subject_group": "engineering"}),
        ("eng.karl", {"role": "admin"}),
        ("eng.karl", {"subject_group": None}),
        ("op.lena", {"assigned_station": None}),
        ("op.lena", {"shift_window": None}),
        ("op.lena", {"shift_window": "{"}),
        ("op.lena", {"active": 2}),
        ("op.lena", {"role": "root"}),
    ],
)
def test_subject_constraints(conn, subject_id, values):
    with rejected():
        raw_update(conn, "subjects", subject_id, **values)


# client certs


def test_cert_can_be_pinned_to_its_own_subject_only(conn, make_cert):
    make_cert()
    with rejected("FOREIGN KEY"):
        raw_update(conn, "subjects", "op.marek", pinned_cert_serial="0a01")
    with rejected("FOREIGN KEY"):
        raw_update(conn, "subjects", "op.lena", pinned_cert_serial="ffff")
    raw_update(conn, "subjects", "op.lena", pinned_cert_serial="0a01")


@pytest.mark.parametrize(
    "overrides",
    [
        {"not_after": NOW + models.MAX_CERT_LIFETIME_S + 1},
        {"not_after": NOW},
        {"fingerprint_sha256": "AB" * 32},
        {"fingerprint_sha256": "ab" * 31},
        {"subject_id": "nobody"},
        {"issued_by": "nobody"},
        {"revoked_at": NOW},
    ],
)
def test_cert_constraints(conn, make_cert, overrides):
    row = make_cert().to_row() | {"serial": "0a02", "fingerprint_sha256": "cd" * 32}
    with rejected():
        raw_insert(conn, "client_certs", **(row | overrides))
    raw_insert(conn, "client_certs", **row)


def test_fingerprint_is_unique(make_cert):
    make_cert()
    with rejected("UNIQUE"):
        make_cert(serial="0a02")


# sessions


def test_active_session_needs_start_ttl_and_cap(conn, make_session):
    make_session()
    timing = {"started_at": NOW, "ttl_expires_at": NOW + 60, "expires_at": NOW + 1800}
    for missing in timing:
        with rejected():
            raw_update(conn, "sessions", "s-1", state="active", **(timing | {missing: None}))
    raw_update(conn, "sessions", "s-1", state="active", **timing)


def test_session_ttl_cannot_outlive_the_cap(conn, make_session):
    make_session()
    with rejected():
        raw_update(
            conn, "sessions", "s-1", state="active", started_at=NOW, ttl_expires_at=NOW + 61, expires_at=NOW + 60
        )


@pytest.mark.parametrize("column", ["subject_id", "asset_id", "tablet_id", "client_cert_serial"])
def test_session_references_must_exist(make_session, column):
    with rejected("FOREIGN KEY"):
        make_session(**{column: "nobody"})


@pytest.mark.parametrize("state", ["closed", "killed", "expired"])
def test_ended_session_cannot_be_revived(conn, make_session, state):
    make_session()
    with rejected():
        raw_update(conn, "sessions", "s-1", state=state)
    raw_update(conn, "sessions", "s-1", state=state, ended_at=NOW, end_reason="test")
    with rejected("ended session"):
        raw_update(
            conn,
            "sessions",
            "s-1",
            state="active",
            started_at=NOW,
            ttl_expires_at=NOW + 60,
            expires_at=NOW + 60,
            ended_at=None,
            end_reason=None,
        )


def test_ended_session_needs_a_reason(conn, make_session):
    make_session()
    with rejected():
        raw_update(conn, "sessions", "s-1", state="closed", ended_at=NOW)


# approvals


def test_approver_can_approve(conn, make_session, make_approval):
    make_session()
    make_approval()
    raw_update(conn, "approvals", "a-1", state="approved", approver_id="lead.tomas", decided_at=NOW + 10)


def test_approver_cannot_approve_own_session(conn, make_session, make_approval):
    make_session(subject_id="lead.tomas")
    make_approval(requested_by="lead.tomas")
    with rejected("CHECK"):
        raw_update(conn, "approvals", "a-1", state="approved", approver_id="lead.tomas", decided_at=NOW + 10)


def test_approval_cannot_be_filed_under_another_name(make_session, make_approval):
    make_session(subject_id="lead.tomas")
    with rejected("FOREIGN KEY"):
        make_approval(requested_by="op.lena")


@pytest.mark.parametrize("approver", ["op.marek", "adm.ot", "nobody", None])
@pytest.mark.parametrize("state", ["approved", "denied"])
def test_decision_needs_the_approver_role(conn, make_session, make_approval, approver, state):
    make_session()
    make_approval()
    with rejected("approver role"):
        raw_update(conn, "approvals", "a-1", state=state, approver_id=approver, decided_at=NOW + 10)


def test_disabled_approver_cannot_approve(conn, make_session, make_approval):
    make_session()
    make_approval()
    raw_update(conn, "subjects", "lead.tomas", active=0)
    with rejected("approver role"):
        raw_update(conn, "approvals", "a-1", state="approved", approver_id="lead.tomas", decided_at=NOW + 10)


def test_approval_after_expiry_is_rejected(conn, make_session, make_approval):
    make_session()
    make_approval()
    with rejected("CHECK"):
        raw_update(conn, "approvals", "a-1", state="approved", approver_id="lead.tomas", decided_at=NOW + 301)
    raw_update(conn, "approvals", "a-1", state="expired", decided_at=NOW + 301)


def test_approval_must_expire_after_it_is_requested(make_session, make_approval):
    make_session()
    with rejected("CHECK"):
        make_approval(expires_at=NOW)


def test_pending_approval_names_no_approver(make_session, make_approval):
    make_session()
    with rejected("CHECK"):
        make_approval(approver_id="lead.tomas")


def test_approval_records_when_it_was_decided(conn, make_session, make_approval):
    make_session()
    make_approval()
    with rejected("CHECK"):
        raw_update(conn, "approvals", "a-1", state="approved", approver_id="lead.tomas")


def test_approval_must_start_pending(make_session, make_approval):
    make_session()
    with rejected("created pending"):
        make_approval(state="approved", approver_id="lead.tomas", decided_at=NOW + 10)


def test_approval_is_decided_once(conn, make_session, make_approval):
    make_session()
    make_approval()
    raw_update(conn, "approvals", "a-1", state="denied", approver_id="lead.tomas", decided_at=NOW + 10)
    with rejected("decided once"):
        raw_update(conn, "approvals", "a-1", state="approved", approver_id="eng.priya", decided_at=NOW + 20)


def test_approval_deadline_cannot_be_extended(conn, make_session, make_approval):
    make_session()
    make_approval()
    with rejected("not altered"):
        raw_update(conn, "approvals", "a-1", expires_at=NOW + 9000)


def test_only_one_pending_approval_per_session(conn, make_session, make_approval):
    make_session()
    make_approval()
    with rejected("UNIQUE"):
        make_approval(id="a-2")
    raw_update(conn, "approvals", "a-1", state="expired", decided_at=NOW + 301)
    make_approval(id="a-2")


def test_approvals_cannot_be_deleted(conn, make_session, make_approval):
    make_session()
    make_approval()
    with rejected("cannot be deleted"):
        conn.execute("DELETE FROM approvals")


# decisions


def test_decisions_are_append_only(conn, make_decision):
    decision_id = make_decision()
    with rejected("append-only"):
        raw_update(conn, "decisions", decision_id, verdict="deny")
    with rejected("append-only"):
        conn.execute("DELETE FROM decisions")


@pytest.mark.parametrize("overrides", [{"context": "{"}, {"ttl_s": -1}, {"latency_ms": -0.1}, {"verdict": None}])
def test_decision_constraints(conn, make_decision, overrides):
    row = dict(conn.execute("SELECT * FROM decisions WHERE id = ?", (make_decision(),)).fetchone())
    del row["id"]
    with rejected():
        raw_insert(conn, "decisions", **(row | overrides))
    raw_insert(conn, "decisions", **row)


def test_denials_for_unknown_subjects_are_logged(conn, make_decision):
    decision_id = make_decision(
        subject_id="nobody", resource="plc-unknown", verdict="deny", reason="no_policy", policy_id=None, ttl_s=0
    )
    row = conn.execute("SELECT * FROM decisions WHERE id = ?", (decision_id,)).fetchone()
    decision = models.Decision.from_row(row)
    assert (decision.subject_id, decision.verdict) == ("nobody", "deny")
    assert decision.context == {"source_zone": "field", "source_ip": "10.20.0.11"}


def test_history_survives_policy_deletion(conn, make_session, make_decision):
    make_session()
    make_decision()
    conn.execute("DELETE FROM policies")
    assert conn.execute("SELECT policy_id FROM sessions").fetchone()[0] == "ops-s1-rtu-write"
    assert conn.execute("SELECT policy_id FROM decisions").fetchone()[0] == "ops-s1-rtu-read"
