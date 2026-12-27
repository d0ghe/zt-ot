import pytest
from conftest import NOW
from pydantic import ValidationError

from pdp import models

SHIFT = {"days": ["mon"], "start": "06:00", "end": "14:00", "tz": "Europe/Berlin"}


@pytest.mark.parametrize(
    "overrides",
    [
        {"days": []},
        {"days": ["mon", "mon"]},
        {"days": ["monday"]},
        {"start": "24:00"},
        {"start": "6:00"},
        {"end": "06:00"},
        {"tz": "Mars/Olympus"},
        {"tz": "../etc/passwd"},
        {"tz": ""},
        {"note": "extra"},
    ],
)
def test_window_rejects_bad_input(overrides):
    with pytest.raises(ValidationError):
        models.Window(**(SHIFT | overrides))


def test_window_may_run_past_midnight():
    window = models.Window(**(SHIFT | {"start": "22:00", "end": "06:00"}))
    assert (window.start, window.end) == ("22:00", "06:00")


@pytest.mark.parametrize(
    "overrides",
    [
        {"actions": []},
        {"actions": ["read", "read"]},
        {"actions": ["reboot"]},
        {"mfa_max_age_s": 0},
        {"max_session_s": 0},
        {"max_session_s": models.MAX_SESSION_S + 1},
        {"require_pep": False},
        {"actions": ["write"]},
        {"actions": ["read", "program"]},
        {"effect": "maybe"},
        {"zone": "*"},
        {"zone": "Station 1"},
        {"unknown": 1},
    ],
)
def test_policy_rejects_bad_input(make_policy, overrides):
    with pytest.raises(ValidationError):
        make_policy(**overrides)


@pytest.mark.parametrize("field", ["subject_group", "zone", "tag", "source_zone", "mfa_max_age_s", "effect"])
def test_policy_fields_have_no_permissive_default(make_policy, field):
    fields = make_policy().model_dump()
    del fields[field]
    with pytest.raises(ValidationError):
        models.Policy(**fields)


def test_policy_write_is_accepted_with_approval_or_as_a_deny(make_policy):
    assert make_policy(actions=["write"], require_approval=True).require_approval
    assert make_policy(actions=["write"], effect="deny").effect == "deny"


@pytest.mark.parametrize(
    "overrides",
    [
        {"port": None},
        {"pep_id": None},
        {"front_address": None},
        {"front_address": "10.10.1.99"},
        {"asset_class": "field_tablet"},
        {"address": "10.10.1.999"},
        {"health": "healthy"},
    ],
)
def test_asset_rejects_bad_input(overrides):
    fields = {
        "id": "plc-x",
        "name": "X",
        "asset_class": "s7_plc",
        "zone": "station-1",
        "tag": "primary",
        "address": "10.10.1.99",
        "port": 102,
        "front_address": "10.30.1.99",
        "pep_id": "pep-station-1",
    }
    models.Asset(**fields)
    with pytest.raises(ValidationError):
        models.Asset(**(fields | overrides))


@pytest.mark.parametrize(
    "overrides",
    [
        {"role": "admin"},
        {"subject_group": None},
        {"assigned_station": "station-1"},
        {"shift_window": SHIFT},
        {"password_hash": "x"},
    ],
)
def test_subject_rejects_bad_input(overrides):
    fields = {"id": "op.x", "display_name": "X", "subject_group": "operators"}
    models.Subject(**fields)
    with pytest.raises(ValidationError):
        models.Subject(**(fields | overrides))


def test_cert_lifetime_is_capped(make_cert):
    with pytest.raises(ValidationError):
        make_cert(not_after=NOW + models.MAX_CERT_LIFETIME_S + 1)
    with pytest.raises(ValidationError):
        make_cert(not_after=NOW)


def test_policy_round_trips_through_the_database(conn, make_policy):
    policy = make_policy(actions=["read", "write"], require_approval=True, window=SHIFT)
    models.insert(conn, policy)
    row = conn.execute("SELECT * FROM policies WHERE id = ?", (policy.id,)).fetchone()
    assert models.Policy.from_row(row) == policy


def test_subject_never_carries_credentials(conn):
    conn.execute("UPDATE subjects SET password_hash = 'h', totp_secret = 't' WHERE id = 'op.lena'")
    row = conn.execute("SELECT * FROM subjects WHERE id = 'op.lena'").fetchone()
    dumped = models.Subject.from_row(row).model_dump()
    assert not models.Subject.hidden_columns & dumped.keys()


@pytest.mark.parametrize("model", models.ROW_MODELS, ids=lambda model: model.table)
def test_model_fields_match_table_columns(conn, model):
    columns = {row["name"] for row in conn.execute(f"PRAGMA table_info({model.table})")}
    assert model.model_fields.keys() | model.hidden_columns == columns
