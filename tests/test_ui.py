"""The admin pages, through the forms and links that they show."""

import html
import re
import time

import pytest
from conftest import JWT_SECRET, PASSWORD, equip, fingerprint
from fastapi.testclient import TestClient

from pdp import audit, auth, main, models, policy, ui

READ = {
    "asset_id": "rtu-s1-feeder",
    "action": "read",
    "source_zone": "field",
    "source_ip": "10.20.0.11",
    "client_cert_sha256": fingerprint("op.lena"),
}


@pytest.fixture(autouse=True)
def field_kit(conn):
    now = int(time.time())
    equip(conn, now, "op.lena")
    conn.execute("UPDATE subjects SET last_mfa_at = ? WHERE id IN ('op.lena', 'lead.tomas', 'eng.priya')", (now,))
    conn.execute("UPDATE policies SET \"window\" = NULL WHERE id = 'ops-s1-rtu-write'")


class Browser:
    def __init__(self, app, subject_id=None):
        self.http = TestClient(app, base_url="https://pdp.test", follow_redirects=False)
        if subject_id:
            self.http.cookies.set(ui.COOKIE, auth.issue_token(JWT_SECRET, subject_id, int(time.time())))

    def get(self, path, status=200):
        response = self.http.get(path)
        assert response.status_code == status, response.text
        return html.unescape(response.text)

    def csrf(self):
        return re.search(r'name="csrf" value="(\w+)"', self.http.get("/ui/approvals").text)[1]

    def post(self, path, status=303, **fields):
        response = self.http.post(path, data={"csrf": self.csrf()} | fields)
        assert response.status_code == status, response.text
        return response.headers["location"] if status == 303 else html.unescape(response.text)


@pytest.fixture
def anyone(app):
    return Browser(app)


@pytest.fixture
def boss(app):
    return Browser(app, "adm.ot")


@pytest.fixture
def approver(app):
    return Browser(app, "lead.tomas")


@pytest.fixture
def session_id(conn):
    return open_session(conn)


def open_session(conn, **changes):
    request = policy.DecideRequest(**(READ | changes))
    return policy.decide(conn, "op.lena", "pep-station-1", request, int(time.time())).session_id


def session_row(conn, session_id):
    return conn.execute("SELECT * FROM sessions WHERE id = ?", (session_id,)).fetchone()


# Every page


def routes(method):
    return sorted(
        re.sub(r"\{\w+\}", "x", route.path)
        for route in ui.router.routes
        if method in route.methods and route.path != "/ui/login"
    )


OPEN_TO_APPROVERS = ("/ui/", "/ui/logout", "/ui/approvals", "/ui/approvals/x")


def test_the_route_lists_below_are_not_empty():
    assert len(routes("GET")) >= 15 and len(routes("POST")) >= 10
    assert set(OPEN_TO_APPROVERS) <= set(routes("GET") + routes("POST"))


@pytest.mark.parametrize("path", routes("GET"))
def test_pages_need_a_login(anyone, path):
    response = anyone.http.get(path)
    assert (response.status_code, response.headers["location"].split("?")[0]) == (303, "/ui/login")


@pytest.mark.parametrize("path", routes("POST"))
def test_forms_need_a_login(anyone, path):
    response = anyone.http.post(path, data={"csrf": "x"})
    assert (response.status_code, response.headers["location"]) == (303, "/ui/login")


@pytest.mark.parametrize("path", [path for path in routes("GET") if path not in OPEN_TO_APPROVERS])
def test_approvers_see_only_approvals(conn, approver, path):
    approver.get(path, 403)
    assert audit.search(conn, reason="not_admin")[0].subject_id == "lead.tomas"


@pytest.mark.parametrize("path", [path for path in routes("POST") if path not in OPEN_TO_APPROVERS])
def test_approvers_cannot_send_admin_forms(approver, path):
    assert "Only administrators" in approver.post(path, 403)


@pytest.mark.parametrize("path", routes("POST"))
def test_forms_need_the_token_of_this_login(conn, app, boss, path):
    other = Browser(app, "lead.tomas").csrf()
    before = conn.execute("SELECT count(*) FROM decisions").fetchone()[0]
    for data in ({}, {"csrf": ""}, {"csrf": "é"}, {"csrf": other}):
        assert boss.http.post(path, data=data).status_code == 403
    assert conn.execute("SELECT count(*) FROM decisions").fetchone()[0] == before


@pytest.mark.parametrize("path", ["/ui/login", "/ui/sessions", "/ui/policies/new", "/ui/policies/nope/edit"])
def test_pages_carry_protective_headers_and_no_script(boss, path):
    response = boss.http.get(path)
    policy_header = response.headers["content-security-policy"]
    assert "default-src 'none'" in policy_header and "frame-ancestors 'none'" in policy_header
    assert response.headers["cache-control"] == "no-store"
    assert "<script" not in response.text and "style=" not in response.text


def test_plain_users_and_forged_cookies_are_sent_to_the_login(app):
    for subject_id in ("op.lena", "vnd.hydroserv"):
        assert Browser(app, subject_id).http.get("/ui/approvals").status_code == 303
    forged = Browser(app)
    forged.http.cookies.set(ui.COOKIE, auth.issue_token("x" * 32, "adm.ot", int(time.time())))
    assert forged.http.get("/ui/sessions").status_code == 303


def test_stylesheet_is_served_and_nothing_outside_its_folder(anyone):
    assert anyone.http.get("/ui/static/style.css").headers["content-type"].startswith("text/css")
    assert anyone.http.get("/ui/static/..%2Ftemplates%2Fbase.html").status_code == 404


def test_text_from_outside_is_escaped(conn, boss, client):
    attack = "<img src=x onerror=alert(1)>"
    client.post("/auth/login", json={"username": attack, "password": "x", "totp": "000000"})
    conn.execute("UPDATE subjects SET display_name = ? WHERE id = 'op.lena'", (attack,))
    open_session(conn)
    for path in ("/ui/decisions", "/ui/operators", "/ui/sessions", "/ui/operators/op.lena/edit"):
        text = boss.http.get(path).text
        assert attack not in text
        assert "&lt;img src=x" in text


# Login


def log_in(browser, conn, subject_id, secret, **changes):
    code = auth.totp(secret, int(time.time()) // auth.TOTP_STEP_S)
    return browser.http.post("/ui/login", data={"username": subject_id, "password": PASSWORD, "totp": code} | changes)


def test_login_and_logout(conn, anyone):
    secret = auth.enroll(conn, "adm.ot", PASSWORD)
    assert "Wrong username" in log_in(anyone, conn, "adm.ot", secret, password="wrong password").text
    assert "autofocus" in anyone.get("/ui/login")
    assert "autofocus" not in log_in(anyone, conn, "adm.ot", secret, totp="000000").text
    assert "Wrong username" in log_in(anyone, conn, "adm.ot", secret, totp="12").text
    response = log_in(anyone, conn, "adm.ot", secret, next="/ui/policies")
    assert (response.status_code, response.headers["location"]) == (303, "/ui/policies")
    cookie = response.headers["set-cookie"]
    assert cookie.startswith("__Host-zt-ot=")
    for flag in ("HttpOnly", "Secure", "SameSite=strict", "Path=/", f"Max-Age={auth.TOKEN_TTL_S}"):
        assert flag in cookie
    token = anyone.http.cookies[ui.COOKIE]
    anyone.get("/ui/policies")
    assert anyone.post("/ui/logout") == "/ui/login"
    assert ui.COOKIE not in anyone.http.cookies
    anyone.http.cookies.set(ui.COOKIE, token)
    assert anyone.http.get("/ui/policies").status_code == 303, "a copied cookie is void as well"


def test_login_is_for_admins_and_approvers(conn, anyone):
    response = log_in(anyone, conn, "op.lena", auth.enroll(conn, "op.lena", PASSWORD))
    assert response.status_code == 403
    assert "set-cookie" not in response.headers


def test_logins_are_throttled(anyone):
    data = {"username": "adm.ot", "password": "wrong password", "totp": "000000"}
    assert [anyone.http.post("/ui/login", data=data).status_code for _ in range(6)] == [401] * 5 + [429]


@pytest.mark.parametrize(
    ("asked", "given"),
    [
        ("/ui/approvals/ab12", "/ui/approvals/ab12"),
        ("https://evil.example/", "/ui/"),
        ("//evil.example/", "/ui/"),
        ("/ui/@evil", "/ui/"),
        ("/ui/x\n", "/ui/"),
        ("/policies", "/ui/"),
    ],
)
def test_login_leads_only_to_pages_of_this_site(asked, given):
    assert ui.next_page(asked) == given


def test_a_tampered_login_form_does_not_lead_elsewhere(conn, anyone):
    secret = auth.enroll(conn, "adm.ot", PASSWORD)
    response = log_in(anyone, conn, "adm.ot", secret, next="https://evil.example/")
    assert (response.status_code, response.headers["location"]) == (303, "/ui/")


def test_login_returns_to_the_page_that_was_asked_for(anyone):
    location = anyone.http.get("/ui/approvals/ab12").headers["location"]
    assert location == "/ui/login?next=%2Fui%2Fapprovals%2Fab12"
    assert 'name="next" value="/ui/approvals/ab12"' in anyone.get(location)


def test_front_page_depends_on_the_role(boss, approver):
    assert boss.http.get("/ui/").headers["location"] == "/ui/sessions"
    assert approver.http.get("/ui/").headers["location"] == "/ui/approvals"
    assert "/ui/policies" not in approver.get("/ui/approvals")


# Sessions


def test_kill_from_the_session_table(conn, boss, session_id, pushed):
    page = boss.get("/ui/sessions")
    assert "Lena Vogt" in page and "Station 1 20 kV feeder RTU" in page and "active" in page
    link = re.search(r'href="(/ui/sessions/\w+/kill)"', page)[1]
    assert "op.lena" in boss.get(link)
    assert "Give a reason" in boss.post(link, 422, reason=" ")
    assert session_row(conn, session_id)["state"] == "active"
    assert boss.post(link, reason="drill") == "/ui/sessions?note=killed"
    assert pushed == [("pep-station-1", session_id, "drill")]
    row = session_row(conn, session_id)
    assert (row["state"], row["ended_by"], row["end_reason"]) == ("killed", "adm.ot", "drill")
    page = boss.get("/ui/sessions?note=killed")
    assert "Session killed" in page and "Nobody is connected" in page
    boss.get(link, 409)
    boss.get("/ui/sessions/nope/kill", 404)


def test_every_cut_that_did_not_arrive_is_shown_as_a_warning(app, conn, boss):
    app.state.push_kill = lambda *_: False
    acts = [
        (f"/ui/sessions/{open_session(conn)}/kill", {"reason": "drill"}),
        ("/ui/tablets/tab-s1-01/health", {"health": "unhealthy", "reason": "drill"}),
        ("/ui/operators/op.lena/edit", without(form_fields(boss.get("/ui/operators/op.lena/edit")), "active")),
        ("/ui/certs/c-op.lena/revoke", {"reason": "drill"}),
    ]
    for path, fields in acts:
        now = int(time.time())
        conn.execute("UPDATE assets SET health = 'healthy', health_checked_at = ? WHERE id = 'tab-s1-01'", (now,))
        conn.execute("UPDATE subjects SET active = 1 WHERE id = 'op.lena'")
        assert open_session(conn)
        page = boss.get(boss.post(path, **fields))
        assert 'class="message wait"' in page and "did not answer" in page, path


def test_session_table_shows_silent_peps_and_drops_finished_sessions(conn, boss, make_session):
    now = int(time.time())
    times = {"created_at": now - 900, "started_at": now - 900, "last_seen_at": now - 400}
    make_session(id="silent", state="active", ttl_expires_at=now - 340, expires_at=now + 600, **times)
    assert "PEP silent" in boss.get("/ui/sessions")
    make_session(id="over", state="active", ttl_expires_at=now - 340, expires_at=now - 1, **times)
    assert boss.get("/ui/sessions").count("/kill") == 1
    assert session_row(conn, "over")["end_reason"] == "session_cap"


# Approvals


def test_approver_decides_from_the_queue(conn, approver):
    for decision, outcome in (("approve", "approved"), ("deny", "denied")):
        session_id = open_session(conn, action="write")
        link = re.search(r'href="(/ui/approvals/\w+)"', approver.get("/ui/approvals"))[1]
        page = approver.get(link)
        assert "Lena Vogt wants to write" in page
        buttons = re.findall(r"<button[^>]*>", page[page.index('<form class="card"') :])
        assert buttons[0] == "<button disabled hidden>", "Enter in the note must not approve"
        approver.post(link, 422, decision="maybe")
        assert approver.post(link, decision=decision, note="seen") == f"/ui/approvals?note={outcome}"
        row = conn.execute("SELECT * FROM approvals WHERE session_id = ?", (session_id,)).fetchone()
        assert (row["state"], row["approver_id"], row["note"]) == (outcome, "lead.tomas", "seen")
        assert "No requests are waiting" in approver.get("/ui/approvals")
        assert "no longer open" in approver.get(link, 404)


def test_admin_sees_requests_but_does_not_decide(conn, boss):
    open_session(conn, action="write")
    link = re.search(r'href="(/ui/approvals/\w+)"', boss.get("/ui/approvals"))[1]
    page = boss.get(link)
    assert "Only approvers" in page and 'value="approve"' not in page
    assert "Only approvers" in boss.post(link, 403, decision="approve")
    assert conn.execute("SELECT state FROM approvals").fetchone()[0] == "pending"


def test_old_login_has_to_be_renewed_to_approve(conn, approver):
    open_session(conn, action="write")
    link = re.search(r'href="(/ui/approvals/\w+)"', approver.get("/ui/approvals"))[1]
    conn.execute("UPDATE subjects SET last_mfa_at = last_mfa_at - 900 WHERE id = 'lead.tomas'")
    page = approver.post(link, 403, decision="approve")
    assert "too old" in page and f"/ui/login?next={link}" in page


# Policies


POLICY = {
    "id": "ops-s1-modbus-read",
    "effect": "allow",
    "subject_group": "operators",
    "source_zone": "field",
    "zone": "station-1",
    "asset_class": "modbus_plc",
    "tag": "auxiliary",
    "actions": ["read"],
    "mfa_max_age_s": "900",
    "max_session_s": "600",
    "require_pep": "1",
    "days": ["mon", "fri"],
    "start": "06:00",
    "end": "14:00",
    "tz": "Europe/Berlin",
    "log_level": "info",
}


def without(fields, *names):
    return {name: value for name, value in fields.items() if name not in names}


def test_policy_from_creation_to_deletion(conn, boss):
    assert boss.post("/ui/policies/new", **POLICY) == "/ui/policies?note=saved"
    row = policy.fetch(conn, models.Policy, POLICY["id"])
    assert (row.actions, row.window.days, row.require_pep, row.require_approval) == (["read"], ["mon", "fri"], True, False)
    page = boss.get("/ui/policies")
    assert "Mon, Fri 06:00–14:00" in page

    edit = f"/ui/policies/{POLICY['id']}/edit"
    assert 'value="06:00"' in boss.get(edit)
    changed = without(POLICY, "id", "days", "start", "end") | {"max_session_s": "60"}
    assert boss.post(edit, **changed) == "/ui/policies?note=saved"
    row = policy.fetch(conn, models.Policy, POLICY["id"])
    assert (row.window, row.max_session_s) == (None, 60)

    delete = f"/ui/policies/{POLICY['id']}/delete"
    boss.get(delete)
    assert boss.post(delete) == "/ui/policies?note=deleted"
    assert policy.fetch(conn, models.Policy, POLICY["id"]) is None
    boss.get(edit, 404)
    boss.post(edit, 404, **changed)
    boss.post(delete, 404)

    deleted, updated, created = audit.search(conn, resource=POLICY["id"])
    assert [entry.reason for entry in (created, updated, deleted)] == [
        "policy_created",
        "policy_updated",
        "policy_deleted",
    ]
    assert {entry.subject_id for entry in (created, updated, deleted)} == {"adm.ot"}
    assert (updated.context["before"]["max_session_s"], updated.context["after"]["max_session_s"]) == (600, 60)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"id": "Bad ID"}, "ID: use lower-case letters"),
        ({"id": "ops-s1-rtu-read"}, "already exists"),
        ({"actions": ["read", "write"]}, "must require approval"),
        ({"actions": []}, "Actions: must not be empty"),
        ({"require_pep": None}, "must require a PEP"),
        ({"max_session_s": "99999"}, "Longest session: Input should be less than"),
        ({"max_session_s": "soon"}, "Longest session: is not valid"),
        ({"days": []}, "Time window days: must not be empty"),
        ({"start": ""}, "Time window start: use the form 06:00"),
        ({"tz": "Mars"}, "unknown time zone"),
        ({"effect": "maybe"}, "Effect: is not valid"),
    ],
)
def test_wrong_policies_are_explained_and_the_input_is_kept(conn, boss, change, message):
    fields = {name: value for name, value in (POLICY | change).items() if value is not None}
    page = boss.post("/ui/policies/new", 409 if "exists" in message else 422, **fields)
    assert message in page
    assert 'value="auxiliary"' in page
    assert conn.execute("SELECT count(*) FROM policies").fetchone()[0] == 8


def test_every_seeded_policy_survives_its_own_form(conn, boss):
    """Opening a policy and saving it unchanged must not change it."""
    for seeded in models.load_seed(models.Policy):
        before = policy.fetch(conn, models.Policy, seeded.id)
        path = f"/ui/policies/{seeded.id}/edit"
        assert boss.post(path, **form_fields(boss.get(path))) == "/ui/policies?note=saved"
        assert policy.fetch(conn, models.Policy, seeded.id) == before


def form_fields(page):
    """What a browser would send for the page's main form."""
    form = page[page.index('<form class="card"') :]
    fields = {}
    for tag in re.findall(r"<input[^>]*>", form):
        attrs = dict(re.findall(r'([\w-]+)="([^"]*)"', tag))
        if attrs["name"] == "csrf" or (attrs.get("type") == "checkbox" and not re.search(r"\schecked", tag)):
            continue
        fields.setdefault(attrs["name"], []).append(attrs["value"])
    for name, options in re.findall(r'<select id="\w+" name="(\w+)".*?>(.*?)</select>', form, re.DOTALL):
        fields[name] = re.findall(r'value="([^"]*)" selected', options)
    return fields


# Decision log


def test_log_filters_and_pages(conn, boss, make_decision, monkeypatch):
    monkeypatch.setattr(ui, "PAGE_SIZE", 2)
    for number in range(5):
        make_decision(subject_id="op.sofia", reason=f"reason_{number}", decided_at=1_798_000_000 + number)
    page = boss.get("/ui/decisions?subject_id=op.sofia&verdict=&kind=")
    assert "reason 4" in page and "reason 3" in page and "reason 2" not in page
    older = re.search(r'href="(\?[^"]*before_id[^"]*)"', page)[1]
    page = boss.get("/ui/decisions" + older)
    assert "reason 2" in page and "reason 1" in page and "op.sofia" in older
    last = boss.get("/ui/decisions" + re.search(r'href="(\?[^"]*before_id[^"]*)"', page)[1])
    assert "reason 0" in last and "before_id" not in last
    assert "No entries match" in boss.get("/ui/decisions?reason=nothing")


def test_log_times_are_in_the_configured_zone(tmp_path, conn, app, make_decision):
    settings = main.Settings(**(vars(app.state.settings) | {"tz": "Europe/Berlin"}))
    boss = Browser(main.create_app(settings), "adm.ot")
    make_decision(reason="at_noon", decided_at=1_779_876_000)  # 2026-05-27 12:00 in Berlin
    assert "2026-05-27 12:00:00" in boss.get("/ui/decisions")
    assert "at noon" in boss.get("/ui/decisions?since=2026-05-27T12:00&until=2026-05-27T12:01")
    assert "at noon" not in boss.get("/ui/decisions?since=2026-05-27T12:01&reason=at_noon")
    with pytest.raises(ValueError, match="ZT_TZ"):
        main.Settings(**(vars(settings) | {"tz": "Mars"}))


@pytest.mark.parametrize("query", ["since=yesterday", "before_id=x", f"before_id={10**30}"])
def test_unreadable_filters_are_explained(boss, query):
    assert "cannot be read" in boss.get(f"/ui/decisions?{query}", 422)


# Operators


OPERATOR = {
    "id": "op.nils",
    "display_name": "Nils Berg",
    "role": "user",
    "subject_group": "operators",
    "assigned_station": "station-1",
    "days": ["mon"],
    "start": "06:00",
    "end": "14:00",
    "tz": "Europe/Berlin",
    "active": "1",
}


def test_new_operator_gets_credentials_and_can_log_in(conn, boss, app):
    link = boss.post("/ui/operators/new", **OPERATOR)
    assert link == "/ui/operators/op.nils/credentials"
    assert "no password yet" in boss.get("/ui/operators")
    assert "do not match" in boss.post(link, 422, password=PASSWORD, repeat="other")
    assert "at least 12" in boss.post(link, 422, password="short", repeat="short")
    page = boss.post(link, 200, password=PASSWORD, repeat=PASSWORD)
    secret = re.search(r'class="secret">(\w+)<', page)[1]
    assert auth.login(conn, "op.nils", PASSWORD, auth.totp(secret, int(time.time()) // 30), int(time.time()))
    log = " ".join(str(entry.context) for entry in audit.search(conn))
    assert secret not in log and PASSWORD not in log
    assert secret not in boss.get("/ui/operators") + boss.get(link)
    boss.get("/ui/operators/nobody/credentials", 404)
    boss.post("/ui/operators/nobody/credentials", 404, password=PASSWORD, repeat=PASSWORD)


@pytest.mark.parametrize(
    ("change", "message", "status"),
    [
        ({"id": "op.lena"}, "Operator op.lena already exists", 409),
        ({"display_name": ""}, "Name: must not be empty", 422),
        ({"role": "admin"}, "admins have no Group", 422),
        ({"assigned_station": ""}, "Station and Shift must be set together", 422),
    ],
)
def test_wrong_operators_are_explained(conn, boss, change, message, status):
    page = boss.post("/ui/operators/new", status, **(OPERATOR | change))
    assert message.lower() in page.lower()
    assert conn.execute("SELECT count(*) FROM subjects").fetchone()[0] == 9


def test_disabling_an_operator_cuts_every_session(conn, boss, session_id, pushed):
    path = "/ui/operators/op.lena/edit"
    fields = form_fields(boss.get(path))
    assert boss.post(path, **fields) == "/ui/operators?note=saved"
    assert session_row(conn, session_id)["state"] == "active"
    login = conn.execute("SELECT last_mfa_at, pinned_cert_serial FROM subjects WHERE id = 'op.lena'").fetchone()
    assert None not in tuple(login), "saving the form leaves login and certificate alone"

    boss.post(path, **without(fields, "active"))
    assert session_row(conn, session_id)["state"] == "killed"
    assert pushed == [("pep-station-1", session_id, "account disabled")]
    assert "disabled" in boss.get("/ui/operators")
    boss.get("/ui/operators/nobody/edit", 404)


def test_admin_cannot_lock_themselves_out(conn, boss):
    path = "/ui/operators/adm.ot/edit"
    fields = form_fields(boss.get(path))
    group = {"role": "user", "subject_group": "operators"}
    for change in (without(fields, "active"), fields | group):
        assert "You cannot take away your own access" in boss.post(path, 409, **change)
    assert boss.post(path, **(fields | {"display_name": "OT admin"})) == "/ui/operators?note=saved"


def test_new_credentials_end_earlier_logins(conn, app, boss):
    second = Browser(app, "adm.ot")
    second.http.cookies.set(ui.COOKIE, auth.issue_token(JWT_SECRET, "adm.ot", int(time.time()) - 5))
    second.get("/ui/policies")
    boss.post("/ui/operators/adm.ot/credentials", 200, password=PASSWORD, repeat=PASSWORD)
    assert second.http.get("/ui/policies").status_code == 303


def test_no_page_shows_password_hashes_or_secrets(conn, boss):
    secret = auth.enroll(conn, "op.lena", PASSWORD)
    stored = conn.execute("SELECT password_hash FROM subjects WHERE id = 'op.lena'").fetchone()[0]
    for path in ("/ui/operators", "/ui/operators/op.lena/edit", "/ui/operators/op.lena/credentials", "/ui/decisions"):
        page = boss.get(path)
        assert secret not in page and stored not in page


# Certificates and tablets


def test_revoking_a_certificate(conn, boss, session_id, pushed):
    page = boss.get("/ui/certs")
    link = re.search(r'href="(/ui/certs/[^"]+/revoke)"', page)[1]
    assert "Open sessions" in boss.get(link)
    boss.post(link, 422, reason="")
    assert boss.post(link, reason="tablet lost") == "/ui/certs?note=revoked"
    assert pushed == [("pep-station-1", session_id, "certificate revoked: tablet lost")]
    page = boss.get("/ui/certs")
    assert "tablet lost" in page and "/revoke" not in page
    boss.get(link, 404)
    boss.post(link, 404, reason="again")


def test_blocking_and_releasing_a_tablet(conn, boss, session_id, pushed):
    page = boss.get("/ui/tablets")
    assert "healthy" in page and page.count("no recent report") == 2
    path = "/ui/tablets/tab-s1-01/health"
    boss.post(path, 422, health="fine", reason="x")
    boss.post(path, 422, health="unhealthy", reason="")
    assert boss.post(path, health="unhealthy", reason="malware") == "/ui/tablets?note=saved"
    assert pushed == [("pep-station-1", session_id, "tablet unhealthy: malware")]
    assert "unhealthy" in boss.get("/ui/tablets")
    boss.post(path, health="healthy", reason="cleaned")
    assert policy.fetch(conn, models.Asset, "tab-s1-01").health == "healthy"
    boss.get("/ui/tablets/rtu-s1-feeder/health", 404)
    boss.post("/ui/tablets/rtu-s1-feeder/health", 404, health="healthy", reason="x")


# Formatting


def test_durations_and_windows():
    assert [ui.show_duration(s) for s in (-5, 0, 5, 65, 3600, 28799)] == [
        "now",
        "now",
        "5 s",
        "1 min 5 s",
        "1 h",
        "7 h 59 min",
    ]
    week = models.Window(days=["wed", "mon", "tue"], start="06:00", end="14:00", tz="UTC")
    assert ui.show_window(week) == "Mon–Wed 06:00–14:00"
    assert ui.show_window(None) == "always"
