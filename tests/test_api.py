import time

import pytest
from conftest import JWT_SECRET, PASSWORD, WithPeer, equip, fingerprint, signing_request
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from fastapi.testclient import TestClient

from pdp import audit, auth, main, models

READ = {
    "asset_id": "rtu-s1-feeder",
    "action": "read",
    "source_zone": "field",
    "source_ip": "10.20.0.11",
    "client_cert_sha256": fingerprint("op.lena"),
}
LENA = {"X-Auth-User": "op.lena"}


@pytest.fixture(autouse=True)
def field_kit(conn):
    equip(conn, int(time.time()), "op.lena")


@pytest.fixture
def lena_has_mfa(conn):
    conn.execute("UPDATE subjects SET last_mfa_at = ? WHERE id = 'op.lena'", (int(time.time()),))


@pytest.fixture
def new_policy(make_policy):
    return make_policy(id="ops-s1-modbus-read", asset_class="modbus_plc").model_dump(mode="json")


# Settings


def test_settings_from_env(monkeypatch):
    monkeypatch.setenv("ZT_JWT_SECRET", JWT_SECRET)
    monkeypatch.setenv("ZT_TTL_S", "15")
    monkeypatch.setenv("ZT_DB", "/data/x.db")
    settings = main.Settings.from_env()
    assert (settings.ttl_s, settings.db_path) == (15, "/data/x.db")
    assert JWT_SECRET not in repr(settings)


def test_weak_or_missing_secret_stops_the_server(monkeypatch):
    monkeypatch.delenv("ZT_JWT_SECRET", raising=False)
    with pytest.raises(ValueError, match="ZT_JWT_SECRET"):
        main.Settings.from_env()


# Login


def test_login_then_decide_then_kill(conn, client, pep, pushed):
    secrets = {name: auth.enroll(conn, name, PASSWORD) for name in ("op.lena", "adm.ot")}

    def log_in(name):
        code = auth.totp(secrets[name], int(time.time()) // auth.TOTP_STEP_S)
        return client.post("/auth/login", json={"username": name, "password": PASSWORD, "totp": code})

    assert pep.post("/decide", json=READ, headers=LENA).json()["reason"] == "mfa_stale"
    assert log_in("op.lena").status_code == 200
    decision = pep.post("/decide", json=READ, headers=LENA).json()
    assert (decision["verdict"], decision["ttl_s"]) == ("allow", 60)

    admin = {"Authorization": f"Bearer {log_in('adm.ot').json()['token']}"}
    url = f"/sessions/{decision['session_id']}/kill"
    response = client.post(url, json={"reason": "drill"}, headers=admin)
    assert response.json() == {"session_id": decision["session_id"], "state": "killed", "delivered": True}
    assert pushed == [("pep-station-1", decision["session_id"], "drill")]
    again = pep.post("/decide", json=READ | {"session_id": decision["session_id"]}, headers=LENA).json()
    assert (again["verdict"], again["reason"]) == ("deny", "session_killed")


def test_failed_logins_are_throttled_and_logged(conn, client):
    body = {"username": "op.lena", "password": "wrong password", "totp": "000000"}
    statuses = [client.post("/auth/login", json=body).status_code for _ in range(6)]
    assert statuses == [401] * 5 + [429]
    assert [d.reason for d in audit.search(conn, kind="login")] == ["throttled"] + ["bad_credentials"] * 5


def test_client_address_is_believed_only_from_a_pep(conn, client, pep):
    body = {"username": "op.lena", "password": "wrong password", "totp": "000000"}
    for caller in (client, pep):
        caller.post("/auth/login", json=body, headers={"X-Client-IP": "10.20.0.11"})
    from_pep, direct = audit.search(conn, kind="login")
    assert (from_pep.context["source_ip"], direct.context["source_ip"]) == ("10.20.0.11", "testclient")


# PEP endpoints


PEP_CALLS = [
    ("GET", "/auth/whoami"),
    ("POST", "/pep/register"),
    ("POST", "/pep/events"),
    ("POST", "/pep/refusals"),
    ("POST", "/pep/tablet-health"),
    ("POST", "/certs"),
    ("POST", "/decide"),
]


@pytest.mark.parametrize(("method", "url"), PEP_CALLS)
def test_pep_endpoints_need_a_pep_certificate(client, admin, method, url):
    assert client.request(method, url, headers=admin | LENA).status_code == 403


def test_whoami(pep, token):
    assert pep.get("/auth/whoami", headers=token("op.lena")).json() == {"subject_id": "op.lena"}
    assert pep.get("/auth/whoami", headers=LENA).status_code == 401
    assert pep.get("/auth/whoami", headers={"Authorization": "Bearer x"}).status_code == 401


def test_register_lists_the_assets_of_the_calling_pep(pep):
    assets = pep.post("/pep/register").json()
    assert {asset["pep_id"] for asset in assets} == {"pep-station-1"}
    assert assets[0]["front_address"] == "10.30.1.11"


def test_pep_events(conn, pep, make_session):
    make_session()
    event = {"session_id": "s-1", "event": "closed", "detail": "client_gone", "occurred_at": 1}
    assert pep.post("/pep/events", json=event).status_code == 204
    assert conn.execute("SELECT end_reason FROM sessions").fetchone()[0] == "client_gone"
    assert pep.post("/pep/events", json=event | {"session_id": "x"}).status_code == 404
    assert pep.post("/pep/events", json=event | {"event": "opened"}).status_code == 422


# Decide


@pytest.mark.usefixtures("lena_has_mfa")
def test_decide_needs_a_pep_certificate(conn, app, client, admin):
    assert client.post("/decide", json=READ, headers=LENA).status_code == 403
    assert client.post("/decide", json=READ, headers=LENA | admin).status_code == 403
    for name in ("pdp", "op.lena", "pep-station-9"):
        assert TestClient(WithPeer(app, name)).post("/decide", json=READ, headers=LENA).status_code == 403
    assert conn.execute("SELECT count(*) FROM sessions").fetchone()[0] == 0


@pytest.mark.usefixtures("lena_has_mfa")
def test_decide_binds_the_asset_to_the_calling_pep(app):
    other = TestClient(WithPeer(app, "pep-station-2"))
    assert other.post("/decide", json=READ, headers=LENA).json()["reason"] == "wrong_pep"


@pytest.mark.parametrize(
    ("body", "headers"),
    [
        (READ, {}),
        (READ | {"subject_id": "op.lena"}, LENA),
        (READ | {"pep_id": "pep-station-1"}, LENA),
        (READ | {"source_ip": "tablet"}, LENA),
        (READ | {"tablet_id": "tab-s1-01"}, LENA),
        ({}, LENA),
    ],
)
def test_malformed_requests_are_refused(pep, body, headers):
    assert pep.post("/decide", json=body, headers=headers).status_code == 422


# Admin endpoints


ADMIN_CALLS = [
    ("GET", "/policies"),
    ("POST", "/policies"),
    ("GET", "/decisions"),
    ("POST", "/sessions/s-1/kill"),
    ("POST", "/certs/0a/revoke"),
    ("POST", "/assets/tab-s1-01/health"),
]


@pytest.mark.parametrize(("method", "url"), ADMIN_CALLS)
def test_admin_endpoints_need_an_admin_token(conn, client, pep, token, method, url):
    body = {"json": {}} if method == "POST" else {}
    assert client.request(method, url, **body).status_code == 401
    assert client.request(method, url, headers={"Authorization": "Bearer x"}, **body).status_code == 401
    assert pep.request(method, url, headers={"X-Auth-User": "adm.ot"}, **body).status_code == 401
    assert client.request(method, url, headers=token("lead.tomas"), **body).status_code == 403
    refused = audit.search(conn)[0]
    assert (refused.subject_id, refused.resource, refused.reason) == ("lead.tomas", url, "not_admin")


def test_list_policies(client, admin):
    policies = client.get("/policies", headers=admin).json()
    assert len(policies) == 8
    assert policies == sorted(policies, key=lambda policy: policy["id"])


@pytest.mark.usefixtures("lena_has_mfa")
def test_created_policy_takes_effect_and_is_logged(conn, client, pep, admin, new_policy):
    request = READ | {"asset_id": "plc-s1-tapchanger"}
    assert pep.post("/decide", json=request, headers=LENA).json()["reason"] == "no_policy"
    response = client.post("/policies", json=new_policy, headers=admin)
    assert (response.status_code, response.json()) == (201, new_policy)
    assert pep.post("/decide", json=request, headers=LENA).json()["verdict"] == "allow"
    logged = audit.search(conn, kind="admin")[0]
    assert (logged.subject_id, logged.resource, logged.action) == ("adm.ot", new_policy["id"], "create_policy")
    assert logged.context["policy"] == new_policy


def test_existing_policy_is_not_overwritten(conn, client, admin, new_policy):
    response = client.post("/policies", json=new_policy | {"id": "ops-s1-rtu-read"}, headers=admin)
    assert response.status_code == 409
    row = conn.execute("SELECT * FROM policies WHERE id = 'ops-s1-rtu-read'").fetchone()
    assert models.Policy.from_row(row).asset_class == "iec104_rtu"


@pytest.mark.parametrize("change", [{"actions": ["write"]}, {"require_pep": False}, {"zone": "*"}, {"extra": 1}])
def test_unsafe_policies_are_refused(client, admin, new_policy, change):
    assert client.post("/policies", json=new_policy | change, headers=admin).status_code == 422


@pytest.mark.usefixtures("lena_has_mfa")
def test_decision_log_filters(client, pep, admin):
    pep.post("/decide", json=READ, headers=LENA)
    pep.post("/decide", json=READ | {"action": "program"}, headers=LENA)

    def search(**params):
        return client.get("/decisions", params=params, headers=admin)

    assert [d["action"] for d in search().json()] == ["program", "read"]
    assert [d["reason"] for d in search(verdict="deny").json()] == ["no_policy"]
    assert search(subject_id="op.marek").json() == []
    assert len(search(limit=1).json()) == 1
    assert search(limit=0).status_code == search(verdict="maybe").status_code == 422


# Kill


def test_kill_unknown_or_ended_session(conn, client, admin, make_session, pushed):
    assert client.post("/sessions/none/kill", json={"reason": "x"}, headers=admin).status_code == 404
    make_session()
    url = "/sessions/s-1/kill"
    assert client.post(url, json={}, headers=admin).status_code == 422
    assert client.post(url, json={"reason": "x"}, headers=admin).status_code == 200
    assert client.post(url, json={"reason": "x"}, headers=admin).status_code == 409
    assert len(pushed) == 1
    row = conn.execute("SELECT * FROM sessions WHERE id = 's-1'").fetchone()
    assert (row["state"], row["ended_by"], row["end_reason"]) == ("killed", "adm.ot", "x")


def test_undelivered_kill_is_reported_and_logged(conn, client, admin, make_session):
    make_session(subject_id="op.sofia", asset_id="inv-s3-01", pep_id="pep-station-3")
    response = client.post("/sessions/s-1/kill", json={"reason": "x"}, headers=admin)
    assert (response.status_code, response.json()["delivered"]) == (200, False)
    assert [d.reason for d in audit.search(conn, kind="kill")] == ["kill_not_delivered", "session_killed"]
    assert conn.execute("SELECT state FROM sessions").fetchone()[0] == "killed"


# Field access


TABLET = {"X-Client-IP": "10.20.0.11"}


@pytest.mark.usefixtures("lena_has_mfa")
def test_certificate_is_issued_through_the_pep_and_works(conn, pep, token):
    key, csr = signing_request()
    response = pep.post("/certs", json={"csr_pem": csr}, headers=token("op.lena") | TABLET)
    assert response.status_code == 201
    cert = x509.load_pem_x509_certificate(response.json()["certificate_pem"].encode())
    assert cert.public_key() == key.public_key()
    read = READ | {"client_cert_sha256": cert.fingerprint(hashes.SHA256()).hex()}
    assert pep.post("/decide", json=read, headers=LENA).json()["verdict"] == "allow"
    assert pep.post("/decide", json=READ, headers=LENA).json()["reason"] == "cert_not_pinned"


def test_refused_certificates_are_logged(conn, pep, token):
    body = {"csr_pem": signing_request()[1]}
    assert pep.post("/certs", json=body, headers=TABLET).status_code == 401
    assert pep.post("/certs", json=body, headers=token("op.lena")).status_code == 422
    assert pep.post("/certs", json=body, headers=token("op.lena") | {"X-Client-IP": "x"}).status_code == 422
    response = pep.post("/certs", json=body, headers=token("op.lena") | TABLET)
    assert (response.status_code, response.json()["detail"]) == (403, "mfa_stale")
    entry = audit.search(conn)[0]
    assert (entry.subject_id, entry.action, entry.reason) == ("op.lena", "issue_cert", "mfa_stale")
    assert entry.context["source_ip"] == "10.20.0.11"


@pytest.mark.usefixtures("lena_has_mfa")
def test_revoking_a_certificate_kills_its_sessions(client, pep, admin, pushed):
    session_id = pep.post("/decide", json=READ, headers=LENA).json()["session_id"]
    response = client.post("/certs/c-op.lena/revoke", json={"reason": "lost"}, headers=admin)
    killed = {"session_id": session_id, "state": "killed", "delivered": True}
    assert response.json() == {"serial": "c-op.lena", "killed_sessions": [killed]}
    assert pushed == [("pep-station-1", session_id, "certificate revoked: lost")]
    assert client.post("/certs/c-op.lena/revoke", json={"reason": "lost"}, headers=admin).status_code == 404


@pytest.mark.usefixtures("lena_has_mfa")
def test_approval_over_http(conn, client, pep, token, admin):
    conn.execute("UPDATE policies SET \"window\" = NULL WHERE id = 'ops-s1-rtu-write'")
    write = READ | {"action": "write"}
    asked = pep.post("/decide", json=write, headers=LENA).json()
    assert (asked["reason"], asked["approval_expires_in_s"]) == ("approval_required", 600)

    assert client.get("/approvals").status_code == 401
    assert client.get("/approvals", headers=token("op.lena")).status_code == 403
    assert len(client.get("/approvals", headers=admin).json()) == 1
    (pending,) = client.get("/approvals", headers=token("lead.tomas")).json()
    assert (pending["session_id"], pending["requested_by"]) == (asked["session_id"], "op.lena")

    url = f"/approvals/{pending['id']}"
    refused = client.post(url, json={"approve": True}, headers=token("op.lena"))
    assert (refused.status_code, refused.json()["detail"]) == (403, "not_approver")
    assert client.post(url, json={"approve": True}, headers=token("lead.tomas")).json()["detail"] == "mfa_stale"
    conn.execute("UPDATE subjects SET last_mfa_at = ? WHERE id = 'lead.tomas'", (int(time.time()),))
    assert client.post(url, json={"approve": True}, headers=token("lead.tomas")).json() == {"state": "approved"}
    assert client.post(url, json={"approve": True}, headers=token("lead.tomas")).status_code == 409
    assert client.post("/approvals/nope", json={"approve": True}, headers=token("lead.tomas")).status_code == 404

    released = pep.post("/decide", json=write | {"session_id": asked["session_id"]}, headers=LENA).json()
    assert (released["verdict"], released["session_id"]) == ("allow", asked["session_id"])


@pytest.mark.usefixtures("lena_has_mfa")
def test_tablet_health_over_http(conn, client, pep, admin, pushed):
    session_id = pep.post("/decide", json=READ, headers=LENA).json()["session_id"]

    def report(health, headers=TABLET):
        return pep.post("/pep/tablet-health", json={"health": health}, headers=headers).status_code

    assert report("healthy") == 204
    assert report("healthy", {"X-Client-IP": "10.40.0.7"}) == 404
    assert report("unknown") == 422
    body = {"health": "unhealthy", "reason": "malware"}
    response = client.post("/assets/tab-s1-01/health", json=body, headers=admin).json()
    assert [entry["session_id"] for entry in response["killed_sessions"]] == [session_id]
    assert pushed == [("pep-station-1", session_id, "tablet unhealthy: malware")]
    assert report("healthy") == 409
    assert pep.post("/decide", json=READ, headers=LENA).json()["reason"] == "tablet_unhealthy"
    assert client.post("/assets/rtu-s1-feeder/health", json=body, headers=admin).status_code == 404
    client.post("/assets/tab-s1-01/health", json={"health": "healthy", "reason": "cleaned"}, headers=admin)
    assert pep.post("/decide", json=READ, headers=LENA).json()["verdict"] == "allow"


def test_refusals_reported_by_a_pep_are_logged(conn, pep):
    refusal = READ | {"action": "write", "subject_id": "op.lena", "reason": "pdp_unreachable", "occurred_at": 1}
    assert pep.post("/pep/refusals", json=refusal).status_code == 204
    entry = audit.search(conn)[0]
    assert (entry.kind, entry.subject_id, entry.action, entry.verdict) == ("decision", "op.lena", "write", "deny")
    assert (entry.reason, entry.log_level, entry.context["occurred_at"]) == ("pdp_unreachable", "critical", 1)
    assert (entry.context["decided_by"], entry.context["tablet_id"]) == ("pep-station-1", "tab-s1-01")
    assert conn.execute("SELECT count(*) FROM sessions").fetchone()[0] == 0


def test_api_schema_is_not_published(client):
    for url in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(url).status_code == 404
