"""What the field demands on top of a matching policy, and the health of tablets."""

import pytest
from conftest import equip, fingerprint, signing_request
from test_policy import NOW, berlin, decide, mfa, session_row, set_subject  # noqa: F401

from pdp import audit, certs, models, policy

SHIFT = models.Window(days=["wed"], start="06:00", end="14:00", tz="Europe/Berlin")


@pytest.fixture(autouse=True)
def lena(conn, mfa):  # noqa: F811
    equip(conn, NOW, "op.lena", shift=SHIFT)
    mfa()


def set_tablet(conn, **values):
    for column, value in values.items():
        conn.execute(f"UPDATE assets SET {column} = ? WHERE id = 'tab-s1-01'", (value,))


def test_an_equipped_operator_is_let_in(decide):  # noqa: F811
    assert decide().verdict == "allow"


# Certificate


def test_certificate_is_required_and_must_be_the_pinned_one(conn, decide):  # noqa: F811
    assert decide(client_cert_sha256=None).reason == "cert_required"
    assert decide(client_cert_sha256="0" * 64).reason == "cert_not_pinned"
    set_subject(conn, pinned_cert_serial=None)
    assert decide().reason == "cert_not_pinned"


def test_someone_elses_certificate_does_not_count(conn, decide):  # noqa: F811
    equip(conn, NOW, "lead.tomas", shift=SHIFT)
    assert decide(client_cert_sha256=fingerprint("lead.tomas")).reason == "cert_not_pinned"


def test_certificate_is_good_only_while_valid(conn, decide):  # noqa: F811
    assert decide(now=NOW - 1).reason == "cert_expired"
    conn.execute("UPDATE client_certs SET not_after = ?", (NOW + 30,))
    response = decide()
    assert (response.verdict, response.ttl_s) == ("allow", 30)
    assert decide(now=NOW + 30, session_id=response.session_id).reason == "cert_expired"
    assert session_row(conn, response.session_id)["state"] == "closed"


def test_certificate_is_tied_to_its_tablet(conn, decide):  # noqa: F811
    equip(conn, NOW, tablet_id="tab-s2-01")
    assert decide(source_ip="10.20.0.21").reason == "cert_other_tablet"


def test_revoking_ends_the_session_at_the_next_evaluation(conn, decide):  # noqa: F811
    session_id = decide().session_id
    assert policy.live_sessions(conn, "client_cert_serial", "c-op.lena") == [session_id]
    certs.revoke(conn, "c-op.lena", "adm.ot", "lost", NOW + 5)
    assert decide(now=NOW + 6, session_id=session_id).reason == "cert_not_pinned"
    assert policy.live_sessions(conn, "client_cert_serial", "c-op.lena") == []


# Tablet


def test_the_field_is_for_known_tablets(conn, decide):  # noqa: F811
    assert decide(source_ip="10.20.0.99").reason == "unknown_tablet"
    assert audit.search(conn)[0].context["tablet_id"] is None


def test_a_tablet_cannot_pose_as_another_zone(conn, decide, mfa):  # noqa: F811
    """Its address gives it away, even if a PEP is told that its network is not the field."""
    mfa("eng.karl")
    request = {"subject": "eng.karl", "action": "program", "source_zone": "engineering"}
    assert decide(**request, client_cert_sha256=None).reason == "cert_required"
    assert decide(**request, client_cert_sha256=None, source_ip="10.40.0.7").reason == "approval_required"


@pytest.mark.parametrize(
    ("health", "age", "read", "write"),
    [
        ("healthy", 0, "policy_allow", "approval_required"),
        ("healthy", policy.HEALTH_MAX_AGE_S - 1, "policy_allow", "approval_required"),
        ("healthy", policy.HEALTH_MAX_AGE_S, "tablet_health_unknown", "tablet_health_unknown"),
        ("degraded", 0, "policy_allow", "tablet_degraded"),
        ("unhealthy", 0, "tablet_unhealthy", "tablet_unhealthy"),
        ("unknown", 0, "tablet_health_unknown", "tablet_health_unknown"),
    ],
)
def test_health_decides_what_a_tablet_may_do(conn, decide, health, age, read, write):  # noqa: F811
    set_tablet(conn, health=health, health_checked_at=NOW - age)
    assert (decide().reason, decide(action="write").reason) == (read, write)


def test_health_reports(conn):
    def report(health, by="tab-s1-01"):
        accepted = policy.set_tablet_health(conn, "tab-s1-01", health, by, "test", NOW + 5)
        return accepted, policy.fetch(conn, models.Asset, "tab-s1-01").health

    assert report("healthy") == (True, "healthy")
    assert conn.execute("SELECT health_checked_at FROM assets WHERE id = 'tab-s1-01'").fetchone()[0] == NOW + 5
    assert audit.search(conn) == [], "an unchanged state is not news"
    assert report("unhealthy") == (True, "unhealthy")
    assert report("healthy") == (False, "unhealthy")
    assert report("unhealthy") == (True, "unhealthy")
    assert report("healthy", "adm.ot") == (True, "healthy")
    log = [(d.subject_id, d.verdict, d.reason) for d in audit.search(conn)]
    assert log == [
        ("adm.ot", "allow", "health_healthy"),
        ("tab-s1-01", "deny", "tablet_quarantined"),
        ("tab-s1-01", "allow", "health_unhealthy"),
    ]


# Shift and station


def test_session_is_bound_to_the_shift(conn, decide, mfa):  # noqa: F811
    end = berlin("2026-05-27T14:00")
    conn.execute("UPDATE client_certs SET not_before = ?, not_after = ?", (end - 3600, end + 3600))
    mfa(at=end - 60)
    response = decide(now=end - 20)
    assert (response.verdict, response.ttl_s) == ("allow", 20)
    assert decide(now=end, session_id=response.session_id).reason == "off_shift"
    assert session_row(conn, response.session_id)["state"] == "closed"
    assert decide(now=end).reason == "off_shift"


def test_operator_works_in_the_assigned_station_only(conn, decide):  # noqa: F811
    set_subject(conn, assigned_station="station-2")
    response = decide()
    assert (response.reason, response.policy_id) == ("wrong_station", "ops-s1-rtu-read")


def test_nobody_without_an_assignment_works_in_the_field(conn, decide, make_policy, mfa):  # noqa: F811
    models.insert(conn, make_policy(id="eng-read", subject_group="engineering", mfa_max_age_s=28800))
    equip(conn, NOW, "eng.karl")
    mfa("eng.karl")
    assert decide(subject="eng.karl").reason == "no_assignment"


def test_new_certificate_ends_sessions_of_the_old_one(conn, decide, operator_ca):  # noqa: F811
    session_id = decide().session_id
    subject, tablet = policy.fetch(conn, models.Subject, "op.lena"), policy.fetch(conn, models.Asset, "tab-s1-01")
    certs.issue(conn, certs.Issuer(*operator_ca), subject, tablet, signing_request()[1], NOW)
    assert decide(now=NOW + 1, session_id=session_id).reason == "cert_not_pinned"
