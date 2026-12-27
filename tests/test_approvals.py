"""The second person: requests, decisions and what they do to the waiting session."""

import pytest
from conftest import equip
from test_policy import LONG_SHIFT, NOW, decide, mfa, session_row, set_policy  # noqa: F401

from pdp import audit, models, policy


@pytest.fixture(autouse=True)
def people(conn, mfa):  # noqa: F811
    equip(conn, NOW, "op.lena", "lead.tomas", shift=LONG_SHIFT)
    for name in ("op.lena", "lead.tomas", "eng.priya"):
        mfa(name)


@pytest.fixture
def ask(decide):  # noqa: F811
    def run(now=NOW, **overrides):
        return decide(action="write", now=now, **overrides)

    return run


@pytest.fixture
def answer(conn):
    def run(approve=True, by="lead.tomas", now=NOW + 10, approval_id=None):
        approver = policy.fetch(conn, models.Subject, by)
        approval_id = approval_id or approval_row(conn)["id"]
        return policy.decide_approval(conn, approval_id, approver, approve, "checked", now)

    return run


def approval_row(conn):
    return conn.execute("SELECT * FROM approvals ORDER BY rowid DESC LIMIT 1").fetchone()


def approval_log(conn):
    return [(d.subject_id, d.verdict, d.reason) for d in reversed(audit.search(conn, kind="approval"))]


def test_write_waits_for_approval(conn, ask):
    response = ask()
    assert (response.verdict, response.reason, response.ttl_s) == ("deny", "approval_required", policy.DENY_TTL_S)
    assert response.approval_expires_in_s == policy.APPROVAL_TTL_S
    assert response.expires_in_s is None
    row = session_row(conn, response.session_id)
    assert (row["state"], row["started_at"], row["client_cert_serial"]) == ("pending_approval", None, "c-op.lena")
    again = ask(now=NOW + 5, session_id=response.session_id)
    assert (again.verdict, again.reason, again.approval_expires_in_s) == ("deny", "approval_pending", 595)
    assert session_row(conn, response.session_id)["last_seen_at"] == NOW + 5
    assert conn.execute("SELECT count(*) FROM approvals").fetchone()[0] == 1


def test_approval_starts_the_session(conn, ask, answer):
    session_id = ask().session_id
    assert answer() == "approved"
    assert session_row(conn, session_id)["state"] == "pending_approval"
    response = ask(now=NOW + 12, session_id=session_id)
    assert (response.verdict, response.session_id, response.expires_in_s) == ("allow", session_id, 1800)
    row = session_row(conn, session_id)
    assert (row["state"], row["started_at"], row["expires_at"]) == ("active", NOW + 12, NOW + 1812)
    # The time limit is for starting the session, not for using it.
    later = ask(now=NOW + 700, session_id=session_id)
    assert (later.verdict, later.expires_at) == ("allow", NOW + 1812)
    assert approval_log(conn) == [("op.lena", "deny", "approval_requested"), ("lead.tomas", "allow", "approved")]


def test_refusal_ends_the_session(conn, ask, answer):
    session_id = ask().session_id
    assert answer(approve=False) == "denied"
    response = ask(now=NOW + 12, session_id=session_id)
    assert (response.reason, response.approval_expires_in_s) == ("approval_denied", None)
    assert session_row(conn, session_id)["state"] == "closed"
    assert approval_log(conn)[-1] == ("lead.tomas", "deny", "denied")


def test_unanswered_request_expires(conn, ask, answer):
    session_id = ask().session_id
    assert answer(now=NOW + 600) == "approval_closed"
    assert ask(now=NOW + 600, session_id=session_id).reason == "approval_expired"
    assert session_row(conn, session_id)["state"] == "expired"
    assert approval_row(conn)["state"] == "expired"
    assert approval_log(conn)[-1] == ("pdp", "deny", "approval_withdrawn")


def test_unused_approval_does_not_start_a_session_later(conn, ask, answer):
    session_id = ask().session_id
    assert answer() == "approved"
    assert ask(now=NOW + 600, session_id=session_id).reason == "approval_expired"


def test_who_may_approve(conn, ask, answer, mfa):  # noqa: F811
    ask()
    assert answer(by="eng.karl") == "not_approver"
    assert answer(by="adm.ot") == "not_approver"
    mfa("lead.tomas", NOW - 890)
    assert answer() == "mfa_stale"
    assert approval_row(conn)["state"] == "pending"
    assert [entry[2] for entry in approval_log(conn)[1:]] == ["not_approver", "not_approver", "mfa_stale"]
    assert answer(by="eng.priya") == "approved"
    assert answer(by="eng.priya") == "approval_closed"


def test_nobody_approves_their_own_request(conn, ask, answer):
    ask(subject="lead.tomas")
    assert answer() == "own_request"
    assert answer(by="eng.priya") == "approved"


def test_unknown_approval(answer):
    with pytest.raises(policy.ApprovalNotFound):
        answer(approval_id="nope")


def test_other_gates_still_apply_while_waiting(conn, ask, answer, mfa):  # noqa: F811
    session_id = ask().session_id
    mfa("op.lena", NOW - 890)
    assert ask(now=NOW + 10, session_id=session_id).reason == "mfa_stale"
    assert session_row(conn, session_id)["state"] == "closed"
    assert answer() == "approval_closed"


def test_killing_a_waiting_session_closes_its_request(conn, ask, answer):
    session_id = ask().session_id
    policy.kill(conn, session_id, "adm.ot", "no", NOW + 5)
    assert answer() == "approval_closed"
    assert ask(now=NOW + 6, session_id=session_id).reason == "session_killed"


def test_a_policy_that_stops_requiring_approval_releases_the_session(conn, decide):  # noqa: F811
    set_policy(conn, "ops-s1-rtu-read", require_approval=1)
    response = decide()
    assert response.reason == "approval_required"
    set_policy(conn, "ops-s1-rtu-read", require_approval=0)
    assert decide(now=NOW + 5, session_id=response.session_id).verdict == "allow"
    assert approval_row(conn)["state"] == "expired"


def test_a_policy_that_starts_requiring_approval_ends_the_session(conn, decide):  # noqa: F811
    session_id = decide().session_id
    set_policy(conn, "ops-s1-rtu-read", require_approval=1)
    response = decide(now=NOW + 5, session_id=session_id)
    assert (response.reason, response.approval_expires_in_s) == ("approval_required", None)
    assert session_row(conn, session_id)["state"] == "closed"


def test_pending_list_shows_what_is_asked_for_and_drops_what_is_over(conn, ask, decide):  # noqa: F811
    first = ask().session_id
    second = ask(now=NOW + 30).session_id
    read = decide().session_id
    pending = policy.pending_approvals(conn, NOW + 60)
    assert [entry.session_id for entry in pending] == [first, second]
    assert (pending[0].display_name, pending[0].asset_name) == ("Lena Vogt", "Station 1 20 kV feeder RTU")
    assert (pending[0].action, pending[0].tablet_id, pending[0].expires_at) == ("write", "tab-s1-01", NOW + 600)
    assert [entry.session_id for entry in policy.pending_approvals(conn, NOW + 600)] == [second]
    assert session_row(conn, first)["end_reason"] == "approval_expired"
    assert policy.pending_approvals(conn, NOW + 28800) == []
    assert session_row(conn, read)["end_reason"] == "session_cap"


def test_pep_restart_withdraws_requests(conn, ask):
    ask()
    policy.register_pep(conn, "pep-station-1", NOW + 5)
    assert approval_row(conn)["state"] == "expired"


def test_denied_writes_stand_out_in_the_log(conn, ask, answer):
    session_id = ask().session_id
    answer(approve=False)
    ask(now=NOW + 12, session_id=session_id)
    refused, waiting = audit.search(conn, kind="decision")
    assert (waiting.reason, waiting.log_level) == ("approval_required", "info")
    assert (refused.reason, refused.log_level) == ("approval_denied", "critical")
