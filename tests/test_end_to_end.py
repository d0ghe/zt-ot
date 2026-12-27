"""Real PDP, real PEP and a fake RTU, talking TLS and TCP over loopback. op.lena works on
the tablet at 127.0.0.11 with a certificate that she got from the PDP."""

import asyncio
import json
import logging
import socket
import ssl
import threading
import time

import httpx2
import pytest
import uvicorn
from conftest import JWT_SECRET, PASSWORD, free_port, running, shift_around, signing_request, wait_until
from cryptography.hazmat.primitives import serialization
from pki import CA

from pdp import audit, auth, main, policy
from pep import agent as pep

# Start of the data transfer, interrogation of the station, and "open the breaker".
START = bytes.fromhex("680407000000")
READ = bytes.fromhex("680e0000000064010600010000000014")
COMMAND = bytes.fromhex("680e000000002e010600010065000001")
FRONT, TABLET, OFFICE = "127.0.0.2", "127.0.0.11", "127.0.0.40"
PRESS_READ = {"asset_id": "rtu-s1-feeder", "action": "read"}


class EchoPlc:
    def __init__(self):
        self.server = socket.create_server(("127.0.0.1", 0))
        self.port = self.server.getsockname()[1]
        self.received = b""
        self.connections = 0
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                connection, _ = self.server.accept()
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self.echo, args=(connection,), daemon=True).start()

    def echo(self, connection):
        with connection:
            try:
                while data := connection.recv(4096):
                    self.received += data
                    connection.sendall(data)
            except OSError:
                pass


class Plant:
    """Everything a test needs, with a PDP that can be switched off and on."""

    def __init__(self, conn, ca, plc, pdp_settings, pep_settings):
        self.conn, self.ca, self.plc = conn, ca, plc
        self.pdp_settings, self.pep_settings = pdp_settings, pep_settings
        self.pdp = None
        self.tablet_tls = ssl.create_default_context(cafile=ca.path)

    def start_pdp(self):
        app = main.create_app(self.pdp_settings)
        self.pdp = running(uvicorn.Server(main.server_config(self.pdp_settings, app)))
        self.pdp.__enter__()

    def stop_pdp(self):
        if self.pdp:
            self.pdp.__exit__(None, None, None)
        self.pdp = None

    def http(self, port, name=None, issuer=None, source=None):
        context = ssl.create_default_context(cafile=self.ca.path)
        if name:
            context.load_cert_chain(*(issuer or self.ca).issue(name))
        transport = httpx2.HTTPTransport(verify=context, local_address=source, trust_env=False)
        return httpx2.Client(base_url=f"https://127.0.0.1:{port}", transport=transport, trust_env=False)

    def tablet(self):
        """The tablet's connection to the PEP, with its certificate once it has one."""
        return self.pep_api(self.tablet_tls, TABLET)

    def office(self):
        """Someone else's, without a certificate."""
        return self.pep_api(ssl.create_default_context(cafile=self.ca.path), OFFICE)

    def pep_api(self, context, source):
        transport = httpx2.HTTPTransport(verify=context, local_address=source, trust_env=False)
        url = f"https://127.0.0.1:{self.pep_settings.api_port}"
        return httpx2.Client(base_url=url, transport=transport, trust_env=False)

    def equip_tablet(self, directory):
        key, csr = signing_request()
        with self.tablet() as tablet:
            assert tablet.post("/tablet/health", json={"health": "healthy"}).status_code == 204
            response = tablet.post("/certs", json={"csr_pem": csr}, headers=self.bearer("op.lena"))
        assert response.status_code == 201
        cert_path, key_path = directory / "lena.crt", directory / "lena.key"
        cert_path.write_text(response.json()["certificate_pem"])
        plain = serialization.NoEncryption()
        key_path.write_bytes(
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, plain)
        )
        self.tablet_tls.load_cert_chain(cert_path, key_path)
        return response.json()["serial"]

    def bearer(self, subject_id):
        return {"Authorization": f"Bearer {auth.issue_token(JWT_SECRET, subject_id, int(time.time()))}"}

    def open(self, headers=None, **changes):
        with self.tablet() as tablet:
            return tablet.post("/sessions", json=PRESS_READ | changes, headers=headers or self.bearer("op.lena"))

    def show(self, session):
        with self.tablet() as tablet:
            return tablet.get(f"/sessions/{session['session_id']}").json()

    def dial(self):
        return socket.create_connection((FRONT, self.plc.port), timeout=3, source_address=(TABLET, 0))

    def connect(self, session):
        assert (session["host"], session["port"]) == (FRONT, self.plc.port)
        connection = self.dial()
        assert ask(connection, START) == START
        return connection

    def answer(self, approve):
        """lead.tomas decides about the only open request, through the PEP."""
        headers = self.bearer("lead.tomas")
        with self.office() as office:
            (pending,) = office.get("/approvals", headers=headers).json()
            return office.post(f"/approvals/{pending['id']}", json={"approve": approve}, headers=headers).json()


def ask(connection, frame):
    connection.sendall(frame)
    answer = b""
    while len(answer) < len(frame):
        data = connection.recv(4096)
        assert data, "connection was dropped"
        answer += data
    return answer


def is_dropped(connection):
    try:
        return connection.recv(4096) == b""
    except ConnectionError:
        return True


@pytest.fixture
def plant(tmp_path, conn, ca, operator_ca, monkeypatch):
    # The PEP asks again this often while it waits for an approval.
    monkeypatch.setattr(policy, "DENY_TTL_S", 1)
    now = int(time.time())
    plc = EchoPlc()
    conn.execute(
        "UPDATE assets SET address = '127.0.0.1', port = ?, front_address = ? WHERE id = 'rtu-s1-feeder'",
        (plc.port, FRONT),
    )
    conn.execute("DELETE FROM assets WHERE pep_id = 'pep-station-1' AND id <> 'rtu-s1-feeder'")
    conn.execute("UPDATE assets SET address = ? WHERE id = 'tab-s1-01'", (TABLET,))
    conn.execute("UPDATE subjects SET last_mfa_at = ? WHERE id IN ('op.lena', 'lead.tomas')", (now,))
    conn.execute("UPDATE subjects SET shift_window = ? WHERE id = 'op.lena'", (shift_around(now).model_dump_json(),))
    conn.execute("UPDATE policies SET \"window\" = NULL WHERE id = 'ops-s1-rtu-write'")
    pdp_port, api_port, kill_port = free_port(), free_port(), free_port()
    cert, key = ca.issue("pdp")
    pdp_settings = main.Settings(
        jwt_secret=JWT_SECRET,
        db_path=str(tmp_path / "ztot.db"),
        ttl_s=1,
        pep_url=f"https://127.0.0.1:{kill_port}",
        tls_cert=str(cert),
        tls_key=str(key),
        tls_ca=str(ca.path),
        operator_ca_cert=str(operator_ca[0]),
        operator_ca_key=str(operator_ca[1]),
        host="127.0.0.1",
        port=pdp_port,
    )
    cert, key = ca.issue("pep-station-1")
    pep_settings = pep.Settings(
        pep_id="pep-station-1",
        pdp_url=f"https://127.0.0.1:{pdp_port}",
        tls_cert=str(cert),
        tls_key=str(key),
        tls_ca=str(ca.path),
        operator_ca=str(operator_ca[0]),
        source_zones=pep.parse_zones("127.0.0.0/8=field"),
        api_host="127.0.0.1",
        api_port=api_port,
        kill_host="127.0.0.1",
        kill_port=kill_port,
        retry_s=0.2,
        tick_s=0.05,
    )
    plant = Plant(conn, ca, plc, pdp_settings, pep_settings)
    plant.start_pdp()

    started = threading.Event()
    control = {}

    def run_pep():
        async def body():
            control["loop"], control["task"] = asyncio.get_running_loop(), asyncio.current_task()
            started.set()
            await pep.run(pep_settings)

        with pytest.raises(asyncio.CancelledError):
            asyncio.run(body())

    thread = threading.Thread(target=run_pep)
    thread.start()
    started.wait(5)
    wait_until(lambda: reachable(api_port))
    plant.serial = plant.equip_tablet(tmp_path)
    yield plant
    control["loop"].call_soon_threadsafe(control["task"].cancel)
    thread.join(10)
    plant.stop_pdp()
    plc.server.close()


def ended(plant, session):
    """How a session ended, according to the PDP."""
    row = plant.conn.execute("SELECT end_reason FROM sessions WHERE id = ?", (session["session_id"],)).fetchone()
    return row["end_reason"]


def reachable(port):
    try:
        socket.create_connection(("127.0.0.1", port), 0.1).close()
        return True
    except OSError:
        return False


def test_login_session_and_traffic(plant):
    secret = auth.enroll(plant.conn, "op.lena", PASSWORD)
    code = auth.totp(secret, int(time.time()) // auth.TOTP_STEP_S)
    with plant.tablet() as tablet:
        login = {"username": "op.lena", "password": PASSWORD, "totp": code}
        assert tablet.post("/auth/login", json=login | {"totp": "x"}).status_code == 422
        response = tablet.post("/auth/login", json=login, headers={"X-Client-IP": "6.6.6.6"})
    assert audit.search(plant.conn, kind="login")[0].context["source_ip"] == TABLET
    headers = {"Authorization": f"Bearer {response.json()['token']}"}
    response = plant.open(headers)
    assert response.status_code == 201
    session = response.json()
    assert session["state"] == plant.show(session)["state"] == "active"
    with plant.connect(session) as connection:
        assert ask(connection, READ) == READ
    url = f"/sessions/{session['session_id']}"
    with plant.office() as office:
        assert office.get(url).status_code == office.delete(url).status_code == 404
    with plant.tablet() as tablet:
        assert tablet.delete(url).status_code == 204
        assert tablet.delete(url).status_code == 404
    assert plant.show(session) == {
        "session_id": session["session_id"],
        "state": "ended",
        "reason": "closed_by_client",
    }
    wait_until(lambda: ended(plant, session) == "closed_by_client")


def test_client_supplied_auth_headers_are_stripped(plant):
    spoofed = {"X-Auth-User": "op.lena", "X-Client-Cert-CN": "pep-station-1"}
    assert plant.open(spoofed).json()["reason"] == "login_required"
    response = plant.open(plant.bearer("eng.karl") | spoofed)
    assert (response.status_code, response.json()["reason"]) == (403, "cert_not_pinned")
    assert audit.search(plant.conn, reason="cert_not_pinned")[0].subject_id == "eng.karl"


def test_denials_reach_the_client(plant):
    response = plant.open(action="program")
    assert (response.status_code, response.json()["reason"]) == (403, "no_policy")
    assert response.headers["Retry-After"] == "1"
    assert plant.open(asset_id="plc-s2-turbine").json()["reason"] == "wrong_pep"


# Field access


def test_no_session_from_the_field_without_the_operators_certificate(plant, ca):
    without = ssl.create_default_context(cafile=ca.path)
    with plant.pep_api(without, TABLET) as tablet:
        response = tablet.post("/sessions", json=PRESS_READ, headers=plant.bearer("op.lena"))
    assert response.json()["reason"] == "cert_required"
    foreign = ssl.create_default_context(cafile=ca.path)
    foreign.load_cert_chain(*ca.issue("op.lena"))
    with plant.pep_api(foreign, TABLET) as tablet, pytest.raises(httpx2.TransportError):
        tablet.post("/sessions", json=PRESS_READ, headers=plant.bearer("op.lena"))


def test_revoked_certificate_ends_the_session_at_once(plant):
    session = plant.open().json()
    with plant.connect(session) as connection, plant.http(plant.pdp_settings.port) as admin:
        url = f"/certs/{plant.serial}/revoke"
        response = admin.post(url, json={"reason": "tablet lost"}, headers=plant.bearer("adm.ot"))
        assert [killed["delivered"] for killed in response.json()["killed_sessions"]] == [True]
        assert is_dropped(connection)
    assert plant.open().json()["reason"] == "cert_not_pinned"


def test_tablet_that_reports_itself_unhealthy_loses_its_session(plant):
    session = plant.open().json()
    with plant.connect(session) as connection:
        with plant.tablet() as tablet:
            assert tablet.post("/tablet/health", json={"health": "unhealthy"}).status_code == 204
        assert is_dropped(connection)
    assert plant.show(session)["reason"] == "tablet_unhealthy"
    with plant.tablet() as tablet:
        assert tablet.post("/tablet/health", json={"health": "healthy"}).status_code == 409


def test_write_is_released_by_a_second_person(plant):
    response = plant.open(action="write")
    session = response.json()
    assert (response.status_code, session["state"]) == (202, "pending_approval")
    assert 590 <= session["approval_expires_in_s"] <= 600
    assert "host" not in session
    url = f"/sessions/{session['session_id']}"
    with plant.office() as office:
        assert office.get(url).status_code == office.delete(url).status_code == 404
    with plant.dial() as connection:
        assert is_dropped(connection)
    assert plant.plc.connections == 0

    assert plant.answer(approve=True) == {"state": "approved"}
    wait_until(lambda: plant.show(session)["state"] == "active")
    with plant.connect(plant.show(session)) as connection:
        assert ask(connection, COMMAND) == COMMAND
    log = [(d.subject_id, d.reason) for d in audit.search(plant.conn, kind="approval")]
    assert log == [("lead.tomas", "approved"), ("op.lena", "approval_requested")]


def test_refused_write_never_starts(plant):
    session = plant.open(action="write").json()
    assert plant.answer(approve=False) == {"state": "denied"}
    wait_until(lambda: plant.show(session)["state"] == "ended")
    assert plant.show(session)["reason"] == "approval_denied"
    assert ended(plant, session) == "approval_denied"
    assert plant.open().status_code == 201


def test_operator_can_withdraw_and_admin_can_kill_a_waiting_session(plant):
    session = plant.open(action="write").json()
    with plant.tablet() as tablet:
        assert tablet.delete(f"/sessions/{session['session_id']}").status_code == 204
    wait_until(lambda: ended(plant, session) == "closed_by_client")
    with plant.office() as office:
        assert office.get("/approvals", headers=plant.bearer("lead.tomas")).json() == []

    session = plant.open(action="write").json()
    with plant.http(plant.pdp_settings.port) as admin:
        url = f"/sessions/{session['session_id']}/kill"
        assert admin.post(url, json={"reason": "no"}, headers=plant.bearer("adm.ot")).json()["delivered"] is True
    wait_until(lambda: plant.show(session)["state"] == "ended")
    assert plant.show(session)["reason"] == "killed: no"


def test_approved_write_does_not_start_while_the_pdp_is_away(plant):
    session = plant.open(action="write").json()
    plant.answer(approve=True)
    plant.stop_pdp()
    time.sleep(1.5)
    assert plant.show(session)["state"] == "pending_approval"
    plant.start_pdp()
    wait_until(lambda: plant.show(session)["state"] == "active")


def test_writes_refused_during_an_outage_are_logged_afterwards(plant):
    plant.stop_pdp()
    assert plant.open(action="write").status_code == 503
    plant.start_pdp()
    wait_until(lambda: audit.search(plant.conn, reason="pdp_unreachable"))
    entry = audit.search(plant.conn, reason="pdp_unreachable")[0]
    # Nobody could check the token, but the certificate says who it was.
    assert (entry.subject_id, entry.resource, entry.action) == ("op.lena", "rtu-s1-feeder", "write")
    assert (entry.verdict, entry.log_level, entry.context["tablet_id"]) == ("deny", "critical", "tab-s1-01")


def test_a_client_cannot_steer_the_pep_to_other_pdp_endpoints(plant):
    """/pep/register would end every session."""
    session = plant.open().json()
    with plant.tablet() as tablet:
        for path in ("/approvals/..%2Fpep%2Fregister", "/approvals/%2e%2e%2fpep%2fregister", "/approvals/register"):
            response = tablet.post(path, json={"approve": True}, headers=plant.bearer("lead.tomas"))
            assert response.status_code in (404, 422)
        # What gets as far as the PEP's own code is not passed on either.
        response = tablet.post("/approvals/x%3Fy", json={"approve": True}, headers=plant.bearer("lead.tomas"))
        assert response.json()["detail"][0]["loc"] == ["path", "approval_id"]
    assert plant.show(session)["state"] == "active"
    assert ended(plant, session) is None


def test_reconnects_are_logged(plant):
    session = plant.open().json()
    plant.connect(session).close()
    plant.connect(session).close()
    wait_until(lambda: audit.search(plant.conn, kind="reconnect"))
    entry = audit.search(plant.conn, kind="reconnect")[0]
    assert (entry.subject_id, entry.session_id) == ("op.lena", session["session_id"])
    assert entry.context["detail"] == "connection 2"


# Enforcement


def test_write_in_a_read_session_is_logged_by_the_pdp(plant):
    with plant.connect(plant.open().json()) as connection:
        connection.sendall(COMMAND)
        assert is_dropped(connection)
    wait_until(lambda: audit.search(plant.conn, reason="action_blocked"))
    assert plant.plc.received == START


def test_kill_from_the_pdp_drops_the_connection(plant):
    session = plant.open().json()
    with plant.connect(session) as connection, plant.http(plant.pdp_settings.port) as admin:
        started = time.monotonic()
        url = f"/sessions/{session['session_id']}/kill"
        response = admin.post(url, json={"reason": "drill"}, headers=plant.bearer("adm.ot"))
        assert response.json()["delivered"] is True
        assert is_dropped(connection)
        assert time.monotonic() - started < 1
    with plant.dial() as connection:
        assert is_dropped(connection)


def test_kill_listener_accepts_only_the_pdp(plant, tmp_path):
    session = plant.open().json()
    body = {"session_id": session["session_id"], "reason": "x"}
    port = plant.pep_settings.kill_port
    with plant.connect(session) as connection:
        with plant.http(port, "pep-station-2") as other:
            assert other.post("/kill", json=body).status_code == 403
        for refused in (plant.http(port), plant.http(port, "pdp", CA(tmp_path, "rogue-ca"))):
            with refused, pytest.raises(httpx2.TransportError):
                refused.post("/kill", json=body)
        assert ask(connection, READ) == READ


def test_pdp_outage(plant, caplog):
    """New sessions fail closed. The open one stays up, over the same PLC connection, and
    obeys the PDP again as soon as it is back."""
    caplog.set_level(logging.INFO, "pep")
    session = plant.open().json()
    with plant.connect(session) as connection:
        plant.stop_pdp()
        wait_until(lambda: "pdp_unreachable_session_kept" in caplog.text)
        with plant.tablet() as tablet:
            response = tablet.post("/sessions", json=PRESS_READ, headers=plant.bearer("op.lena"))
        assert (response.status_code, response.json()["reason"]) == (503, "pdp_unreachable")
        for _ in range(5):
            assert ask(connection, READ) == READ
            time.sleep(0.1)

        plant.start_pdp()
        wait_until(lambda: "pdp_reachable_again" in caplog.text)
        assert ask(connection, READ) == READ
        assert plant.plc.connections == 1

        plant.conn.execute("DELETE FROM policies WHERE id = 'ops-s1-rtu-read'")
        assert is_dropped(connection)
    ends = [json.loads(r.getMessage()) for r in caplog.records if "session_ended" in r.getMessage()]
    assert ends[0]["reason"] == "no_policy"


def test_session_killed_during_an_outage_ends_when_the_pdp_returns(plant):
    session = plant.open().json()
    with plant.connect(session) as connection:
        plant.stop_pdp()
        policy.kill(plant.conn, session["session_id"], "adm.ot", "test", int(time.time()))
        assert ask(connection, READ) == READ
        plant.start_pdp()
        assert is_dropped(connection)
