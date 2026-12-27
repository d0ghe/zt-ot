"""Monitor mode: what the policies would deny is logged as denied and let through."""

import re
import time

import pytest
from conftest import ALL_DAYS, JWT_SECRET, equip, fingerprint
from fastapi.testclient import TestClient

from pdp import audit, auth, deps, main, models, policy, ui

NOW = 1_780_000_000
STATION_1 = frozenset({"station-1"})
SHIFT = models.Window(days=ALL_DAYS, start="00:00", end="23:59", tz="UTC")


@pytest.fixture(autouse=True)
def field_kit(conn):
    everyone = [row["id"] for row in conn.execute("SELECT id FROM subjects")]
    equip(conn, NOW, *everyone, shift=SHIFT)
    conn.execute("UPDATE subjects SET last_mfa_at = ?", (NOW,))
    conn.execute('UPDATE policies SET "window" = NULL')


@pytest.fixture
def decide(conn):
    def run(subject="op.lena", pep="pep-station-1", now=NOW, monitored=STATION_1, **overrides):
        fields = {
            "asset_id": "rtu-s1-feeder",
            "action": "read",
            "source_zone": "field",
            "source_ip": "10.20.0.11",
            "client_cert_sha256": fingerprint(subject),
        }
        request = policy.DecideRequest(**(fields | overrides))
        return policy.decide(conn, subject, pep, request, now, 60, monitored)

    return run


def last(conn):
    return audit.search(conn, kind="decision", limit=1)[0]


def session_row(conn, session_id):
    return conn.execute("SELECT * FROM sessions WHERE id = ?", (session_id,)).fetchone()


def blank_mfa(conn):
    conn.execute("UPDATE subjects SET last_mfa_at = NULL")


def degrade(conn):
    conn.execute("UPDATE assets SET health = 'degraded' WHERE id = 'tab-s1-01'")


def forget_health(conn):
    conn.execute("UPDATE assets SET health = 'unknown' WHERE id = 'tab-s1-01'")


def unpin(conn):
    conn.execute("UPDATE subjects SET pinned_cert_serial = NULL")


def move_cert(conn):
    conn.execute("UPDATE client_certs SET tablet_id = 'tab-s2-01'")


def expire_cert(conn):
    conn.execute("UPDATE client_certs SET not_before = not_before - 100, not_after = ?", (NOW,))


def reassign(conn):
    conn.execute("UPDATE subjects SET assigned_station = 'station-2' WHERE id = 'op.lena'")


def unassign(conn):
    conn.execute("UPDATE subjects SET assigned_station = NULL, shift_window = NULL WHERE id = 'op.lena'")


def set_window(table, column):
    opens = models.Window(days=ALL_DAYS, start="01:00", end="01:01", tz="UTC").model_dump_json()

    def change(conn):
        conn.execute(f'UPDATE {table} SET "{column}" = ? WHERE "{column}" IS NOT NULL OR ? = \'window\'', (opens, column))

    return change


def nothing(conn):
    pass


@pytest.mark.parametrize(
    ("reason", "change", "request_"),
    [
        ("unknown_tablet", nothing, {"source_ip": "10.20.0.99"}),
        ("tablet_health_unknown", forget_health, {}),
        ("tablet_degraded", degrade, {"action": "write"}),
        ("cert_required", nothing, {"client_cert_sha256": None}),
        ("cert_not_pinned", unpin, {}),
        ("cert_expired", expire_cert, {}),
        ("cert_other_tablet", move_cert, {}),
        ("mfa_stale", blank_mfa, {}),
        ("no_policy", nothing, {"action": "program"}),
        ("no_assignment", unassign, {}),
        ("wrong_station", reassign, {}),
        ("outside_window", set_window("policies", "window"), {}),
        ("off_shift", set_window("subjects", "shift_window"), {}),
        ("approval_required", nothing, {"action": "write"}),
    ],
)
def test_denials_are_logged_and_let_through(conn, decide, reason, change, request_):
    change(conn)
    assert decide(monitored=(), **request_).verdict == "deny"
    assert (last(conn).reason, last(conn).mode) == (reason, "enforce")

    answer = decide(**request_)
    assert (answer.verdict, answer.reason, answer.mode) == ("allow", reason, "monitor")
    assert (answer.ttl_s, answer.expires_in_s, answer.approval_expires_in_s) == (60, models.MAX_SESSION_S, None)
    entry = last(conn)
    assert (entry.verdict, entry.reason, entry.mode, entry.log_level) == ("deny", reason, "monitor", "warning")
    assert entry.context["let_through"][0] == reason
    assert entry.session_id == answer.session_id
    assert session_row(conn, answer.session_id)["state"] == "active"
    assert not conn.execute("SELECT 1 FROM approvals WHERE session_id = ?", (answer.session_id,)).fetchone()


def test_every_reason_that_monitor_mode_covers_is_tested_here():
    tested = {
        case[0]
        for mark in test_denials_are_logged_and_let_through.pytestmark
        if mark.name == "parametrize"
        for case in mark.args[1]
    }
    assert policy.MONITORED_REASONS - tested == {"session_cap", "approval_pending"}, "these have tests of their own"


def test_other_stations_stay_enforced(decide):
    assert decide(monitored={"station-2", "station-3"}, action="program").verdict == "deny"


def test_allowed_requests_are_marked_too(conn, decide):
    answer = decide()
    assert (answer.verdict, answer.reason, answer.mode) == ("allow", "policy_allow", "monitor")
    assert (last(conn).verdict, last(conn).mode) == ("allow", "monitor")
    assert "let_through" not in last(conn).context


def test_everything_that_is_missing_is_named_at_once(conn, decide):
    forget_health(conn)
    unassign(conn)
    decide(action="program", client_cert_sha256=None)
    assert last(conn).context["let_through"] == ["tablet_health_unknown", "cert_required", "no_policy", "no_assignment"]


# What monitor mode does not touch


def test_a_missing_certificate_does_not_hide_a_deliberate_deny(conn, decide):
    """The first thing wrong is one that monitor mode lets through. The deny still counts."""
    blank_mfa(conn)
    answer = decide(asset_id="relay-s1-trafo", action="write", client_cert_sha256=None)
    assert (answer.verdict, answer.reason, answer.mode) == ("deny", "policy_deny", "enforce")
    assert (last(conn).verdict, last(conn).mode, last(conn).log_level) == ("deny", "enforce", "critical")


@pytest.mark.parametrize(
    ("reason", "sql", "request_"),
    [
        ("subject_disabled", "UPDATE subjects SET active = 0", {}),
        ("tablet_unhealthy", "UPDATE assets SET health = 'unhealthy' WHERE id = 'tab-s1-01'", {}),
        ("unknown_subject", None, {"subject": "op.ghost"}),
        ("unknown_asset", None, {"asset_id": "plc-ghost"}),
        ("wrong_pep", None, {"pep": "pep-station-2"}),
        ("unknown_session", None, {"session_id": "nope"}),
    ],
)
def test_other_denials_stay_enforced(conn, decide, reason, sql, request_):
    if sql:
        conn.execute(sql)
    answer = decide(**request_)
    assert (answer.verdict, answer.reason, answer.mode) == ("deny", reason, "enforce")


def test_a_killed_session_stays_dead(conn, decide):
    session_id = decide(action="program").session_id
    policy.kill(conn, session_id, "adm.ot", "drill", NOW)
    assert decide(action="program", session_id=session_id).reason == "session_killed"


# The session over time


def test_the_cap_of_the_policy_is_noted_and_the_longest_one_enforced(conn, decide):
    conn.execute("UPDATE policies SET max_session_s = 600 WHERE id = 'ops-s1-rtu-read'")
    session_id = decide().session_id
    assert decide(session_id=session_id, now=NOW + 599).reason == "policy_allow"
    answer = decide(session_id=session_id, now=NOW + 600)
    assert (answer.verdict, answer.reason) == ("allow", "session_cap")
    assert answer.expires_in_s == models.MAX_SESSION_S - 600
    end = decide(session_id=session_id, now=NOW + models.MAX_SESSION_S)
    assert (end.verdict, end.reason, end.mode) == ("deny", "session_cap", "enforce")
    assert session_row(conn, session_id)["state"] == "expired"


def test_leaving_monitor_mode_ends_what_the_policies_do_not_allow(conn, decide):
    allowed, tolerated = decide().session_id, decide(action="program").session_id
    assert decide(session_id=allowed, monitored=(), now=NOW + 60).verdict == "allow"
    answer = decide(session_id=tolerated, action="program", monitored=(), now=NOW + 60)
    assert (answer.verdict, answer.reason) == ("deny", "no_policy")
    assert session_row(conn, tolerated)["state"] == "closed"


def test_leaving_monitor_mode_shortens_a_session_to_the_cap_of_its_policy(conn, decide):
    conn.execute("UPDATE policies SET max_session_s = 600 WHERE id = 'ops-s1-rtu-read'")
    session_id = decide().session_id
    assert decide(session_id=session_id, monitored=(), now=NOW + 60).expires_in_s == 540


def test_entering_monitor_mode_releases_a_session_that_waits_for_approval(conn, decide):
    waiting = decide(action="write", monitored=())
    assert waiting.approval_expires_in_s == policy.APPROVAL_TTL_S
    answer = decide(action="write", session_id=waiting.session_id, now=NOW + 5)
    assert (answer.verdict, answer.reason) == ("allow", "approval_pending")
    assert session_row(conn, waiting.session_id)["state"] == "active"
    assert conn.execute("SELECT state FROM approvals").fetchone()[0] == "expired"


# The report


def test_report_sums_up_what_would_be_denied(conn, decide, monkeypatch, capsys, tmp_path):
    session_id = decide(action="program", client_cert_sha256=None).session_id
    decide(action="program", client_cert_sha256=None, session_id=session_id, now=NOW + 60)
    decide(action="program", client_cert_sha256=None, now=NOW + 120)
    decide()
    decide(monitored=(), action="program")
    decide(asset_id="relay-s1-trafo", action="write")
    rows = [tuple(row) for row in audit.would_deny(conn, since=NOW)]
    who = ("op.lena", "operators", "rtu-s1-feeder", "program", "field")
    assert rows == [("cert_required", *who, 2, NOW + 120), ("no_policy", *who, 2, NOW + 120)]
    assert [tuple(row)[-2] for row in audit.would_deny(conn, since=NOW + 61)] == [1, 1]
    assert len(audit.would_deny(conn, since=NOW + 120)) == 2
    assert audit.would_deny(conn, since=NOW + 121) == []

    monkeypatch.setenv("ZT_DB", str(tmp_path / "ztot.db"))
    monkeypatch.setattr(audit.time, "time", lambda: NOW + 200)
    assert audit.main(["would-deny"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].split() == ["REASON", "WHO", "GROUP", "PLC", "ACTION", "FROM", "SESSIONS", "LAST"]
    assert lines[2].split()[:7] == ["no_policy", *who, "2"]
    monkeypatch.setattr(audit.time, "time", lambda: NOW + 30 * 86400)
    assert audit.main(["would-deny", "--days", "7"]) == 0
    assert "Nothing" in capsys.readouterr().out
    assert audit.main(["would-deny", "--days", "31"]) == 0
    assert "no_policy" in capsys.readouterr().out
    monkeypatch.setenv("ZT_DB", str(tmp_path / "missing.db"))
    assert audit.main(["would-deny"]) == 1
    assert not (tmp_path / "missing.db").exists()


# Turning it on and off


@pytest.fixture
def start(app):
    def run(*stations):
        settings = main.Settings(**(vars(app.state.settings) | {"monitor_stations": frozenset(stations)}))
        return TestClient(main.create_app(settings), base_url="https://pdp.test", follow_redirects=False)

    return run


def test_every_change_of_the_monitored_stations_is_logged(conn, start):
    for stations in ((), ("station-2", "station-1"), ("station-1", "station-2"), ("station-2",), (), ()):
        start(*stations)
    entries = audit.search(conn, reason="monitored_stations")
    assert [(e.context["before"], e.context["after"]) for e in reversed(entries)] == [
        ([], ["station-1", "station-2"]),
        (["station-1", "station-2"], ["station-2"]),
        (["station-2"], []),
    ]


def test_a_station_that_does_not_exist_is_refused(start):
    with pytest.raises(ValueError, match="station-9"):
        start("station-1", "station-9")


def test_settings_from_the_environment(monkeypatch, tmp_path):
    (tmp_path / "jwt").write_text(JWT_SECRET + "\n")
    monkeypatch.setenv("ZT_JWT_SECRET_FILE", str(tmp_path / "jwt"))
    monkeypatch.delenv("ZT_MONITOR_STATIONS", raising=False)
    assert deps.Settings.from_env().monitor_stations == frozenset()
    monkeypatch.setenv("ZT_MONITOR_STATIONS", "station-1, station-2")
    settings = deps.Settings.from_env()
    assert (settings.monitor_stations, settings.jwt_secret) == ({"station-1", "station-2"}, JWT_SECRET)


def test_pages_say_which_stations_are_monitored(conn, start, decide):
    decide(action="program")
    decide(monitored=(), action="program")
    http = start("station-1", "station-3")
    http.cookies.set(ui.COOKIE, auth.issue_token(JWT_SECRET, "adm.ot", int(time.time())))
    page = http.get("/ui/policies").text
    assert "Monitor mode in station-1, station-3" in page
    link = re.search(r'href="(/ui/decisions\?mode=monitor[^"]*)"', page)[1].replace("&amp;", "&")
    log = http.get(link).text
    assert log.count("let through</small>") == 1 and log.count("<tr>") == 2
    headers = {"Authorization": f"Bearer {auth.issue_token(JWT_SECRET, 'adm.ot', int(time.time()))}"}
    assert [entry["mode"] for entry in http.get("/decisions?mode=monitor", headers=headers).json()] == ["monitor"]

    http.cookies.set(ui.COOKIE, auth.issue_token(JWT_SECRET, "lead.tomas", int(time.time())))
    page = http.get("/ui/approvals").text
    assert "Monitor mode in station-1" in page and "/ui/decisions" not in page

    http = start()
    http.cookies.set(ui.COOKIE, auth.issue_token(JWT_SECRET, "adm.ot", int(time.time())))
    assert "Monitor mode" not in http.get("/ui/policies").text
