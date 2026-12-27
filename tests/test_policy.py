from datetime import datetime
from zoneinfo import ZoneInfo

import pytest
from conftest import ALL_DAYS, equip, fingerprint

from pdp import audit, models, policy

BERLIN = ZoneInfo("Europe/Berlin")


def berlin(text):
    return int(datetime.fromisoformat(text).replace(tzinfo=BERLIN).timestamp())


NOW = berlin("2026-05-27T10:00")  # a Wednesday
DAY = {"days": ["mon", "wed"], "start": "06:00", "end": "14:00", "tz": "Europe/Berlin"}
NIGHT = {"days": ["sat"], "start": "22:00", "end": "06:00", "tz": "Europe/Berlin"}


LONG_SHIFT = models.Window(days=ALL_DAYS, start="00:00", end="23:59", tz="Europe/Berlin")


@pytest.fixture(autouse=True)
def field_kit(conn):
    """Everyone is ready for the field, so that these tests are about everything else."""
    everyone = [row["id"] for row in conn.execute("SELECT id FROM subjects")]
    equip(conn, NOW, *everyone, shift=LONG_SHIFT)


@pytest.fixture
def mfa(conn):
    def set_mfa(subject_id="op.lena", at=NOW):
        conn.execute("UPDATE subjects SET last_mfa_at = ? WHERE id = ?", (at, subject_id))

    return set_mfa


@pytest.fixture
def decide(conn):
    def run(subject="op.lena", pep="pep-station-1", now=NOW, ttl=60, **overrides):
        fields = {
            "asset_id": "rtu-s1-feeder",
            "action": "read",
            "source_zone": "field",
            "source_ip": "10.20.0.11",
            "client_cert_sha256": fingerprint(subject),
        }
        return policy.decide(conn, subject, pep, policy.DecideRequest(**(fields | overrides)), now, ttl)

    return run


@pytest.fixture
def approved_write(conn, make_session, make_approval):
    """An op.lena write session that lead.tomas approved and that has just started."""
    make_session(id="w-1", created_at=NOW)
    make_approval(id="a-w", session_id="w-1", requested_at=NOW, expires_at=NOW + 300)
    conn.execute("UPDATE approvals SET state = 'approved', approver_id = 'lead.tomas', decided_at = ?", (NOW,))
    conn.execute(
        "UPDATE sessions SET state = 'active', started_at = ?, ttl_expires_at = ?, expires_at = ? WHERE id = 'w-1'",
        (NOW, NOW + 60, NOW + 1800),
    )
    return "w-1"


def session_row(conn, session_id):
    return conn.execute("SELECT * FROM sessions WHERE id = ?", (session_id,)).fetchone()


def set_policy(conn, policy_id, **values):
    for column, value in values.items():
        conn.execute(f'UPDATE policies SET "{column}" = ? WHERE id = ?', (value, policy_id))


def set_subject(conn, subject_id="op.lena", **values):
    for column, value in values.items():
        conn.execute(f"UPDATE subjects SET {column} = ? WHERE id = ?", (value, subject_id))


# Windows


@pytest.mark.parametrize(
    ("window", "at", "remaining"),
    [
        (DAY, "2026-05-27T05:59:59", 0),
        (DAY, "2026-05-27T06:00", 8 * 3600),
        (DAY, "2026-05-27T13:59:59", 1),
        (DAY, "2026-05-27T14:00", 0),
        (DAY, "2026-05-26T10:00", 0),
        (NIGHT, "2026-05-30T21:59", 0),
        (NIGHT, "2026-05-30T22:00", 8 * 3600),
        (NIGHT, "2026-05-31T05:00", 3600),
        (NIGHT, "2026-05-31T06:00", 0),
        (NIGHT, "2026-05-30T05:00", 0),
        # The clocks go forward at 02:00 and back at 03:00, so these nights have 7 and 9 hours.
        (NIGHT, "2026-03-28T22:00", 7 * 3600),
        (NIGHT, "2026-10-24T22:00", 9 * 3600),
    ],
)
def test_window_remaining(window, at, remaining):
    assert policy.window_remaining(models.Window(**window), berlin(at)) == remaining


# Choosing between policies


def test_open_deny_beats_allow(make_policy):
    allow, deny = make_policy(id="a"), make_policy(id="z", effect="deny")
    assert policy.select([allow, deny], NOW) is deny


def test_deny_outside_its_window_has_no_effect(make_policy):
    allow = make_policy(id="a")
    deny = make_policy(id="z", effect="deny", window=NIGHT)
    assert policy.select([allow, deny], NOW) is allow
    assert policy.select([deny], NOW) is None


def test_strictest_allow_wins(make_policy):
    loose = make_policy(id="a", mfa_max_age_s=9000)
    strict = make_policy(id="b", mfa_max_age_s=60)
    approval = make_policy(id="c", mfa_max_age_s=9000, require_approval=True)
    assert policy.select([loose, strict], NOW) is strict
    assert policy.select([loose, strict, approval], NOW) is approval


def test_open_allow_is_preferred_to_a_closed_one(make_policy):
    closed = make_policy(id="a", mfa_max_age_s=60, window=NIGHT)
    open_ = make_policy(id="b", window=DAY)
    assert policy.select([closed, open_], NOW) is open_
    assert policy.select([closed], NOW) is closed


# Default deny


def test_seed_policy_allows_the_exact_tuple(mfa, decide):
    mfa()
    response = decide()
    assert (response.verdict, response.reason, response.policy_id) == ("allow", "policy_allow", "ops-s1-rtu-read")


@pytest.mark.parametrize(
    "change",
    [
        {"subject": "eng.karl"},
        {"asset_id": "plc-s2-turbine", "pep": "pep-station-2", "subject": "mnt.jonas"},
        {"asset_id": "plc-s1-tapchanger"},
        {"asset_id": "relay-s1-trafo"},
        {"action": "program"},
        {"action": "reboot"},
        {"source_zone": "engineering"},
        {"source_zone": "Field"},
        {"subject": "adm.ot"},
    ],
    ids=["group", "zone", "class", "tag", "action", "unknown-action", "source-zone", "case", "admin"],
)
def test_any_other_tuple_is_denied(mfa, decide, change):
    mfa(change.get("subject", "op.lena"))
    response = decide(**change)
    assert (response.verdict, response.reason, response.session_id) == ("deny", "no_policy", None)


def test_everything_is_denied_without_policies(conn, mfa, decide):
    mfa()
    conn.execute("DELETE FROM policies")
    assert decide().reason == "no_policy"


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"subject": "nobody"}, "unknown_subject"),
        ({"asset_id": "plc-x"}, "unknown_asset"),
        ({"pep": "pep-station-2"}, "wrong_pep"),
        ({"asset_id": "tab-s1-01"}, "wrong_pep"),
        ({"session_id": "s-x"}, "unknown_session"),
    ],
)
def test_unknown_parties_are_denied_and_logged(conn, mfa, decide, change, reason):
    mfa()
    response = decide(**change)
    assert (response.verdict, response.reason) == ("deny", reason)
    assert audit.search(conn)[0].reason == reason


def test_disabled_subject_is_denied(conn, mfa, decide):
    mfa()
    conn.execute("UPDATE subjects SET active = 0 WHERE id = 'op.lena'")
    assert decide().reason == "subject_disabled"


@pytest.mark.parametrize(
    ("change", "policy_id"),
    [
        ({"asset_id": "relay-s1-trafo", "action": "write"}, "deny-ops-s1-protection-write"),
        (
            {
                "subject": "vnd.hydroserv",
                "asset_id": "plc-s2-gate",
                "pep": "pep-station-2",
                "source_zone": "vendor-dmz",
                "source_ip": "10.50.0.9",
            },
            "deny-vendors-s2-s7",
        ),
    ],
)
def test_seeded_denies(mfa, decide, change, policy_id):
    mfa(change.get("subject", "op.lena"))
    response = decide(**change)
    assert (response.verdict, response.reason, response.policy_id) == ("deny", "policy_deny", policy_id)


# Gate order


def test_gates_run_in_order(conn, mfa, decide, approved_write):
    """Start with every gate failing and repair them one by one."""
    late = NOW + 1800
    conn.execute("DELETE FROM policies")
    mfa(at=NOW - 100_000)
    conn.execute("UPDATE subjects SET active = 0 WHERE id = 'op.lena'")

    request = policy.DecideRequest(
        asset_id="rtu-s1-feeder",
        action="write",
        source_zone="field",
        source_ip="10.20.0.11",
        session_id=approved_write,
    )

    def reason():
        return policy.evaluate(conn, "op.lena", "pep-station-1", request, late, 60).reason

    conn.execute("UPDATE assets SET health = 'unhealthy' WHERE id = 'tab-s1-01'")
    set_subject(conn, assigned_station="station-3", shift_window=models.Window(**NIGHT).model_dump_json())

    assert reason() == "subject_disabled"
    conn.execute("UPDATE subjects SET active = 1 WHERE id = 'op.lena'")
    assert reason() == "tablet_unhealthy"
    conn.execute("UPDATE assets SET health = 'healthy' WHERE id = 'tab-s1-01'")
    assert reason() == "cert_required"
    request = request.model_copy(update={"client_cert_sha256": fingerprint("op.lena")})
    assert reason() == "mfa_stale"
    mfa(at=late)
    assert reason() == "no_policy"
    row = next(p for p in models.load_seed(models.Policy) if p.id == "ops-s1-rtu-write")
    models.insert(conn, row.model_copy(update={"window": models.Window(**NIGHT), "effect": "deny"}))
    models.insert(conn, row.model_copy(update={"id": "w-allow", "window": models.Window(**NIGHT)}))
    assert reason() == "wrong_station"
    set_subject(conn, assigned_station="station-1")
    assert reason() == "outside_window"
    set_policy(conn, "ops-s1-rtu-write", window=None)
    assert reason() == "off_shift"
    set_subject(conn, shift_window=LONG_SHIFT.model_dump_json())
    assert reason() == "session_cap"
    conn.execute("DROP TRIGGER sessions_stay_ended")
    conn.execute("UPDATE sessions SET started_at = ?, expires_at = ? WHERE id = 'w-1'", (late, late + 1800))
    assert reason() == "policy_deny"
    set_policy(conn, "ops-s1-rtu-write", effect="allow")
    assert reason() == "policy_allow"


# MFA


def test_mfa_must_exist_and_be_fresh(mfa, decide):
    assert decide().reason == "mfa_stale"
    mfa(at=NOW - 28800)
    assert decide().reason == "mfa_stale"
    mfa(at=NOW - 28799)
    assert decide().verdict == "allow"


def test_mfa_is_checked_again_on_reevaluation(conn, mfa, decide):
    mfa(at=NOW - 28700)
    session_id = decide().session_id
    assert decide(now=NOW + 100, session_id=session_id).reason == "mfa_stale"
    assert session_row(conn, session_id)["state"] == "closed"


# TTL and sessions


def test_ttl_is_the_shortest_limit(conn, mfa, decide):
    mfa()
    assert decide(ttl=60).ttl_s == 60
    assert decide(ttl=99_999).ttl_s == 28800
    mfa(at=NOW - 28790)
    assert decide().ttl_s == 10
    mfa()
    set_policy(conn, "ops-s1-rtu-read", max_session_s=20)
    assert decide().ttl_s == 20
    set_policy(conn, "ops-s1-rtu-read", window=models.Window(**(DAY | {"end": "10:01"})).model_dump_json())
    assert decide(now=NOW + 55).ttl_s == 5


def test_denials_carry_a_ttl(decide):
    assert decide().ttl_s == policy.DENY_TTL_S


def test_allow_opens_a_session(conn, mfa, decide):
    mfa()
    response = decide()
    row = session_row(conn, response.session_id)
    assert (row["state"], row["subject_id"], row["asset_id"]) == ("active", "op.lena", "rtu-s1-feeder")
    assert (row["pep_id"], row["tablet_id"], row["client_cert_serial"]) == ("pep-station-1", "tab-s1-01", "c-op.lena")
    assert (row["started_at"], row["ttl_expires_at"], row["expires_at"]) == (NOW, NOW + 60, NOW + 28800)
    assert (response.expires_at, response.expires_in_s) == (NOW + 28800, 28800)


def test_reevaluation_renews_the_ttl_but_not_the_cap(conn, mfa, decide):
    mfa()
    session_id = decide().session_id
    response = decide(now=NOW + 60, session_id=session_id)
    assert (response.verdict, response.session_id, response.expires_at) == ("allow", session_id, NOW + 28800)
    assert response.expires_in_s == 28740
    row = session_row(conn, session_id)
    assert (row["last_seen_at"], row["ttl_expires_at"]) == (NOW + 60, NOW + 120)
    assert row["started_at"] == NOW
    assert conn.execute("SELECT count(*) FROM sessions").fetchone()[0] == 1


def test_session_ends_at_the_cap(conn, mfa, decide):
    mfa()
    set_policy(conn, "ops-s1-rtu-read", max_session_s=600)
    session_id = decide().session_id
    assert decide(now=NOW + 599, session_id=session_id).ttl_s == 1
    assert decide(now=NOW + 600, session_id=session_id).reason == "session_cap"
    assert session_row(conn, session_id)["state"] == "expired"
    assert decide(now=NOW + 601, session_id=session_id).reason == "session_expired"


def test_tightened_policy_shortens_a_session_and_a_loosened_one_does_not_extend_it(conn, mfa, decide):
    mfa()
    session_id = decide().session_id
    set_policy(conn, "ops-s1-rtu-read", max_session_s=600)
    assert decide(now=NOW + 60, session_id=session_id).expires_at == NOW + 600
    set_policy(conn, "ops-s1-rtu-read", max_session_s=28800)
    assert decide(now=NOW + 120, session_id=session_id).expires_at == NOW + 600


def test_deleting_the_policy_ends_the_session_at_the_next_evaluation(conn, mfa, decide):
    mfa()
    session_id = decide().session_id
    conn.execute("DELETE FROM policies WHERE id = 'ops-s1-rtu-read'")
    assert decide(now=NOW + 60, session_id=session_id).reason == "no_policy"
    row = session_row(conn, session_id)
    assert (row["state"], row["ended_by"], row["end_reason"]) == ("closed", "pdp", "no_policy")


@pytest.mark.parametrize(
    "change",
    [
        {"subject": "lead.tomas"},
        {"asset_id": "relay-s1-trafo"},
        {"action": "write"},
        {"source_zone": "engineering"},
        {"source_ip": "10.20.0.21"},
        {"asset_id": "plc-s2-turbine", "pep": "pep-station-2"},
    ],
)
def test_a_session_cannot_be_reused_for_something_else(conn, mfa, decide, change):
    mfa()
    session_id = decide().session_id
    mfa(change.get("subject", "op.lena"))
    assert decide(session_id=session_id, **change).reason == "session_mismatch"
    assert session_row(conn, session_id)["state"] == "active"


def test_killed_session_is_denied(conn, mfa, decide):
    mfa()
    session_id = decide().session_id
    policy.kill(conn, session_id, "adm.ot", "test", NOW + 5)
    assert decide(now=NOW + 6, session_id=session_id).reason == "session_killed"
    with pytest.raises(policy.SessionEnded):
        policy.kill(conn, session_id, "adm.ot", "again", NOW + 7)


# Approval


def test_approved_write_session_is_allowed(mfa, decide, approved_write):
    mfa()
    assert decide(action="write", session_id=approved_write).verdict == "allow"


def test_approval_of_one_session_does_not_cover_another(conn, mfa, decide, approved_write, make_session):
    mfa()
    make_session(
        id="w-2", state="active", started_at=NOW, ttl_expires_at=NOW + 60, expires_at=NOW + 1800
    )
    assert decide(action="write").reason == "approval_required"
    assert decide(action="write", session_id="w-2").reason == "approval_required"
    assert session_row(conn, "w-2")["state"] == "closed"
    assert decide(action="write", session_id=approved_write).verdict == "allow"


# Reports from the PEP


def event(session_id, kind, detail="test"):
    return policy.PepEvent(session_id=session_id, event=kind, detail=detail, occurred_at=NOW - 100)


def test_pep_reports_a_closed_session(conn, mfa, decide):
    mfa()
    first, second = decide().session_id, decide().session_id
    assert policy.record_event(conn, "pep-station-1", event(first, "closed", "client_gone"), NOW + 9)
    assert policy.record_event(conn, "pep-station-1", event(second, "closed", "session_cap"), NOW + 9)
    row = session_row(conn, first)
    assert (row["state"], row["ended_at"], row["ended_by"]) == ("closed", NOW + 9, "pep-station-1")
    assert session_row(conn, second)["state"] == "expired"


def test_late_close_does_not_overwrite_a_kill(conn, mfa, decide):
    mfa()
    session_id = decide().session_id
    policy.kill(conn, session_id, "adm.ot", "test", NOW + 5)
    assert policy.record_event(conn, "pep-station-1", event(session_id, "closed"), NOW + 9)
    row = session_row(conn, session_id)
    assert (row["state"], row["ended_by"]) == ("killed", "adm.ot")


def test_blocked_requests_and_reconnects_are_logged(conn, mfa, decide):
    mfa()
    session_id = decide().session_id
    assert policy.record_event(conn, "pep-station-1", event(session_id, "reconnect"), NOW + 9)
    assert policy.record_event(conn, "pep-station-1", event(session_id, "blocked", "s7 function 0x05"), NOW + 9)
    blocked, reconnect = audit.search(conn, limit=2)
    assert (reconnect.kind, reconnect.verdict, reconnect.reason) == ("reconnect", "allow", "reconnected")
    assert (blocked.kind, blocked.verdict, blocked.reason) == ("decision", "deny", "action_blocked")
    assert (blocked.subject_id, blocked.resource, blocked.log_level) == ("op.lena", "rtu-s1-feeder", "critical")
    assert blocked.context["detail"] == "s7 function 0x05"
    assert (blocked.decided_at, blocked.context["occurred_at"]) == (NOW + 9, NOW - 100)


def test_a_pep_can_only_report_its_own_sessions(conn, mfa, decide):
    mfa()
    session_id = decide().session_id
    assert not policy.record_event(conn, "pep-station-2", event(session_id, "closed"), NOW)
    assert not policy.record_event(conn, "pep-station-1", event("nope", "closed"), NOW)
    assert session_row(conn, session_id)["state"] == "active"


def test_registering_ends_the_sessions_of_that_pep_only(conn, mfa, decide, make_session):
    mfa()
    session_id = decide().session_id
    make_session(id="other", asset_id="plc-s2-turbine", pep_id="pep-station-2")
    assets = policy.register_pep(conn, "pep-station-1", NOW + 5)
    assert [asset.id for asset in assets] == ["plc-s1-tapchanger", "relay-s1-trafo", "rtu-s1-feeder"]
    assert session_row(conn, session_id)["end_reason"] == "pep_restarted"
    assert session_row(conn, "other")["state"] == "pending_approval"


# Logging


def test_every_decision_is_logged(conn, mfa, decide):
    mfa()
    allowed = decide()
    decide(action="program")
    denied, first = audit.search(conn)
    assert (first.subject_id, first.resource, first.action) == ("op.lena", "rtu-s1-feeder", "read")
    assert (first.verdict, first.reason, first.ttl_s) == ("allow", "policy_allow", 60)
    assert (first.session_id, first.policy_id) == (allowed.session_id, "ops-s1-rtu-read")
    assert first.context == {
        "pep_id": "pep-station-1",
        "source_zone": "field",
        "source_ip": "10.20.0.11",
        "tablet_id": "tab-s1-01",
        "client_cert_sha256": fingerprint("op.lena"),
    }
    assert first.latency_ms > 0
    assert (first.log_level, denied.log_level) == ("info", "critical")
    decide(asset_id="plc-s1-tapchanger")
    assert audit.search(conn)[0].log_level == "warning"


def test_a_decision_that_cannot_be_logged_does_not_take_effect(conn, mfa, decide):
    mfa()
    conn.execute("CREATE TRIGGER disk_full BEFORE INSERT ON decisions BEGIN SELECT RAISE(ABORT, 'full'); END")
    with pytest.raises(Exception, match="full"):
        decide()
    assert conn.execute("SELECT count(*) FROM sessions").fetchone()[0] == 0


def test_decision_search(conn, mfa, decide):
    mfa()
    for offset in range(5):
        decide(now=NOW + offset)
    decide(action="program", now=NOW + 5)
    assert [d.verdict for d in audit.search(conn, limit=2)] == ["deny", "allow"]
    assert len(audit.search(conn, verdict="allow")) == 5
    assert len(audit.search(conn, since=NOW + 1, until=NOW + 3)) == 2
    page = audit.search(conn, limit=4)
    assert len(audit.search(conn, before_id=page[-1].id)) == 2
    with pytest.raises(ValueError):
        audit.search(conn, **{"1=1; --": "x"})
