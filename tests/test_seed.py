import json
import shutil
import sqlite3
from collections import Counter

import pytest

from pdp import models


def rows(conn, model):
    return [model.from_row(row) for row in conn.execute(f"SELECT * FROM {model.table}")]


def test_assets(conn):
    assets = rows(conn, models.Asset)
    assert len(assets) == 12
    assert Counter(asset.zone for asset in assets) == {"station-1": 4, "station-2": 4, "station-3": 4}
    assert Counter(asset.asset_class for asset in assets) == {
        "iec104_rtu": 3,
        "modbus_plc": 4,
        "s7_plc": 2,
        "field_tablet": 3,
    }


def test_plcs_use_protocol_ports_and_their_own_station_pep(conn):
    ports = {"iec104_rtu": 2404, "modbus_plc": 502, "s7_plc": 102}
    for asset in rows(conn, models.Asset):
        if asset.asset_class in models.PLC_CLASSES:
            assert asset.port == ports[asset.asset_class]
            assert asset.pep_id == f"pep-{asset.zone}"


def test_nothing_is_seeded_as_already_trusted(conn):
    assert {asset.health for asset in rows(conn, models.Asset)} == {"unknown"}
    for row in conn.execute("SELECT * FROM subjects"):
        assert row["last_mfa_at"] is None
        assert row["pinned_cert_serial"] is None
        assert row["password_hash"] is None
        assert row["totp_secret"] is None
    for table in ("sessions", "decisions", "client_certs", "approvals"):
        assert conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 0


def test_subjects(conn):
    subjects = rows(conn, models.Subject)
    groups = {subject.subject_group for subject in subjects if subject.role != "admin"}
    assert groups == {"operators", "maintenance", "engineering", "vendors"}
    assert sum(subject.role == "admin" for subject in subjects) == 1


def test_every_approver_has_another_approver(conn):
    assert sum(subject.role == "approver" for subject in rows(conn, models.Subject)) >= 2


def test_policies(conn):
    policies = rows(conn, models.Policy)
    assert len(policies) == 8
    assert {policy.id for policy in policies if policy.effect == "deny"} == {
        "deny-ops-s1-protection-write",
        "deny-vendors-s2-s7",
    }


def test_every_policy_matches_a_seeded_asset_and_subject(conn):
    assets = {(asset.zone, asset.asset_class, asset.tag) for asset in rows(conn, models.Asset)}
    subjects = rows(conn, models.Subject)
    for policy in rows(conn, models.Policy):
        assert (policy.zone, policy.asset_class, policy.tag) in assets, policy.id
        members = [subject for subject in subjects if subject.subject_group == policy.subject_group]
        assert members, policy.id
        if policy.source_zone == "field":
            assert any(subject.assigned_station == policy.zone for subject in members), policy.id


def test_no_seed_policy_allows_access_to_a_protection_relay(conn):
    for policy in rows(conn, models.Policy):
        assert policy.effect == "deny" or policy.tag != "protection", policy.id


def test_deleted_seed_policy_stays_deleted(conn):
    conn.execute("DELETE FROM policies WHERE id = 'ops-s1-rtu-write'")
    assert models.init_db(conn) is False
    assert conn.execute("SELECT count(*) FROM policies").fetchone()[0] == 7


def test_bad_seed_leaves_no_half_built_database(tmp_path):
    seed_dir = tmp_path / "seed"
    shutil.copytree(models.SEED_DIR, seed_dir)
    policies = json.loads((seed_dir / "policies.json").read_text(encoding="utf-8"))
    policies.append(policies[0])
    (seed_dir / "policies.json").write_text(json.dumps(policies), encoding="utf-8")

    conn = models.connect(tmp_path / "bad.db")
    try:
        with pytest.raises(sqlite3.IntegrityError):
            models.init_db(conn, seed_dir)
        assert conn.execute("SELECT count(*) FROM sqlite_master").fetchone()[0] == 0
        assert models.init_db(conn) is True
    finally:
        conn.close()


def test_unknown_schema_version_is_refused(tmp_path):
    conn = models.connect(tmp_path / "future.db")
    try:
        conn.execute("PRAGMA user_version = 99")
        with pytest.raises(RuntimeError, match="version 99"):
            models.init_db(conn)
    finally:
        conn.close()
