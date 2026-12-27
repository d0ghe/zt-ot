"""The PDP as it runs in production: a real TLS server and real client certificates."""

import http.server
import json
import ssl
import threading
import time

import httpx2
import pytest
import uvicorn
from conftest import JWT_SECRET, PASSWORD, equip, fingerprint, running, signing_request
from cryptography.hazmat.primitives import serialization
from pki import CA

from pdp import auth, certs, main

READ = {
    "asset_id": "rtu-s1-feeder",
    "action": "read",
    "source_zone": "field",
    "source_ip": "10.20.0.11",
    "client_cert_sha256": fingerprint("op.lena"),
}
LENA = {"X-Auth-User": "op.lena"}


@pytest.fixture
def settings(tmp_path, ca, operator_ca):
    cert, key = ca.issue("pdp")
    return main.Settings(
        jwt_secret=JWT_SECRET,
        db_path=str(tmp_path / "ztot.db"),
        tls_cert=str(cert),
        tls_key=str(key),
        tls_ca=str(ca.path),
        operator_ca_cert=str(operator_ca[0]),
        operator_ca_key=str(operator_ca[1]),
        host="127.0.0.1",
        port=0,
    )


@pytest.fixture
def url(conn, settings):
    conn.execute("UPDATE subjects SET last_mfa_at = ? WHERE id = 'op.lena'", (int(time.time()),))
    equip(conn, int(time.time()), "op.lena")
    with running(uvicorn.Server(main.server_config(settings, main.create_app(settings)))) as port:
        yield f"https://127.0.0.1:{port}"


def client(ca, issuer=None, name=None):
    context = ssl.create_default_context(cafile=ca.path)
    if name:
        context.load_cert_chain(*(issuer or ca).issue(name))
    return httpx2.Client(verify=context, trust_env=False)


def test_pep_certificate_is_accepted(url, ca):
    with client(ca, name="pep-station-1") as pep:
        response = pep.post(f"{url}/decide", json=READ, headers=LENA)
        assert (response.status_code, response.json()["verdict"]) == (200, "allow")
        assert pep.post(f"{url}/decide", json=READ, headers=LENA).status_code == 200


def test_caller_without_a_certificate_cannot_use_x_auth_user(url, ca):
    with client(ca) as anonymous:
        spoofed = LENA | {auth.PEER_CERT_KEY: "pep-station-1", "X-Client-Cert-CN": "pep-station-1"}
        assert anonymous.post(f"{url}/decide", json=READ, headers=spoofed).status_code == 403


def test_other_certificates_from_the_same_ca_are_not_peps(url, ca):
    with client(ca, name="pdp") as other:
        assert other.post(f"{url}/decide", json=READ, headers=LENA).status_code == 403


def test_pep_name_from_another_ca_is_rejected(url, ca, tmp_path):
    with client(ca, issuer=CA(tmp_path, "rogue-ca"), name="pep-station-1") as rogue:
        with pytest.raises(httpx2.TransportError):
            rogue.post(f"{url}/decide", json=READ, headers=LENA)


def test_admin_api_works_without_a_client_certificate(url, ca):
    headers = {"Authorization": f"Bearer {auth.issue_token(JWT_SECRET, 'adm.ot', int(time.time()))}"}
    with client(ca) as browser:
        assert len(browser.get(f"{url}/policies", headers=headers).json()) == 8


def test_admin_pages_work_in_a_browser_without_a_certificate(url, conn, ca):
    code = auth.totp(auth.enroll(conn, "adm.ot", PASSWORD), int(time.time()) // auth.TOTP_STEP_S)
    with client(ca) as browser:
        assert browser.get(f"{url}/ui/sessions").status_code == 303
        form = {"username": "adm.ot", "password": PASSWORD, "totp": code}
        assert browser.post(f"{url}/ui/login", data=form).headers["location"] == "/ui/"
        page = browser.get(f"{url}/ui/sessions")
        assert (page.status_code, "Live sessions" in page.text) == (200, True)


def test_operator_certificate_does_not_open_the_pdp(url, ca, operator_ca, tmp_path):
    """Not even one that carries a PEP's name."""
    key, csr = signing_request()
    now = int(time.time())
    cert = certs.Issuer(*operator_ca).sign(key.public_key(), "pep-station-1", now - 60, now + 600)
    files = tmp_path / "op.crt", tmp_path / "op.key"
    files[0].write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    files[1].write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    context = ssl.create_default_context(cafile=ca.path)
    context.load_cert_chain(*files)
    with httpx2.Client(verify=context, trust_env=False) as operator, pytest.raises(httpx2.TransportError):
        operator.post(f"{url}/decide", json=READ, headers=LENA)


def test_server_refuses_to_start_without_certificates(settings):
    with pytest.raises(ValueError, match="ZT_OPERATOR_CA_KEY"):
        main.create_app(main.Settings(**(vars(settings) | {"operator_ca_key": ""})))
    settings = main.Settings(**(vars(settings) | {"tls_cert": ""}))
    with pytest.raises(ValueError, match="ZT_TLS_CERT"):
        main.server_config(settings, main.create_app(settings))


def test_idle_connections_do_not_hold_up_a_restart(conn, settings, ca):
    with client(ca, name="pep-station-1") as pep:
        with running(uvicorn.Server(main.server_config(settings, main.create_app(settings)))) as port:
            assert pep.post(f"https://127.0.0.1:{port}/pep/register").status_code == 200
            started = time.monotonic()
        assert time.monotonic() - started < 2


@pytest.fixture
def pep_listener(ca):
    """A stand-in for the PEP's kill listener that insists on a client certificate."""
    received = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            received.append((self.path, auth.peer_name(self.peer_scope()), json.loads(body)))
            self.send_response(200 if received[-1][2]["session_id"] != "refuse" else 404)
            self.end_headers()

        def peer_scope(self):
            return {auth.PEER_CERT_KEY: self.connection.getpeercert()}

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile=ca.path)
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_cert_chain(*ca.issue("pep-station-1"))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
    thread.start()
    yield server.server_address[1], received
    server.shutdown()
    server.server_close()
    thread.join(10)


def test_kill_push(settings, pep_listener):
    port, received = pep_listener
    settings = main.Settings(**(vars(settings) | {"pep_url": f"https://127.0.0.1:{port}"}))
    assert main.push_kill(settings, "pep-station-1", "s-1", "drill") is True
    assert received == [("/kill", "pdp", {"session_id": "s-1", "reason": "drill"})]
    assert main.push_kill(settings, "pep-station-1", "refuse", "drill") is False


def test_kill_push_does_not_trust_another_ca(settings, pep_listener, tmp_path):
    port, received = pep_listener
    rogue = CA(tmp_path, "rogue-ca")
    changes = {"pep_url": f"https://127.0.0.1:{port}", "tls_ca": str(rogue.path)}
    assert main.push_kill(main.Settings(**(vars(settings) | changes)), "pep-station-1", "s-1", "x") is False
    assert received == []


def test_kill_push_to_an_unreachable_pep(settings):
    settings = main.Settings(**(vars(settings) | {"pep_url": "https://127.0.0.1:1"}))
    assert main.push_kill(settings, "pep-station-1", "s-1", "x") is False
