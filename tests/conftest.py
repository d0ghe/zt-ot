import asyncio
import datetime
import hashlib
import socket
import threading
import time
from contextlib import contextmanager

import pytest
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
from pki import CA

from lab import plc
from pdp import auth, certs, main, models

NOW = 1_780_000_000


@pytest.fixture(autouse=True)
def cheap_scrypt(monkeypatch):
    monkeypatch.setitem(auth.SCRYPT, "n", 2)


@pytest.fixture
def conn(tmp_path):
    connection = models.connect(tmp_path / "ztot.db")
    models.init_db(connection)
    yield connection
    connection.close()


ALL_DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]


def shift_around(now):
    """A daily shift that began an hour ago and goes on for ten more."""
    start, end = (datetime.datetime.fromtimestamp(now + hours * 3600, datetime.UTC) for hours in (-1, 10))
    return models.Window(days=ALL_DAYS, start=f"{start:%H:%M}", end=f"{end:%H:%M}", tz="UTC")


def fingerprint(subject_id):
    """Of the certificate that equip gives to a subject."""
    return hashlib.sha256(subject_id.encode()).hexdigest()


def equip(conn, now, *subject_ids, tablet_id="tab-s1-01", shift=None):
    """Give people what the field demands: a healthy tablet, a pinned certificate and,
    for those who have shifts at all, one that is on."""
    conn.execute("UPDATE assets SET health = 'healthy', health_checked_at = ? WHERE id = ?", (now, tablet_id))
    shift = (shift or shift_around(now)).model_dump_json()
    for subject_id in subject_ids:
        cert = models.ClientCert(
            serial=f"c-{subject_id}",
            subject_id=subject_id,
            tablet_id=tablet_id,
            fingerprint_sha256=fingerprint(subject_id),
            not_before=now,
            not_after=now + models.MAX_CERT_LIFETIME_S,
            issued_at=now,
            issued_by=subject_id,
        )
        models.insert(conn, cert)
        conn.execute("UPDATE subjects SET pinned_cert_serial = ? WHERE id = ?", (cert.serial, subject_id))
        conn.execute(
            "UPDATE subjects SET shift_window = ? WHERE id = ? AND shift_window IS NOT NULL", (shift, subject_id)
        )


@pytest.fixture
def make_policy():
    def build(**overrides):
        fields = {
            "id": "test-policy",
            "subject_group": "operators",
            "mfa_max_age_s": 900,
            "zone": "station-1",
            "asset_class": "iec104_rtu",
            "tag": "primary",
            "actions": ["read"],
            "source_zone": "field",
            "max_session_s": 600,
            "effect": "allow",
        }
        return models.Policy(**(fields | overrides))

    return build


@pytest.fixture
def make_session(conn):
    def build(**overrides):
        fields = {
            "id": "s-1",
            "subject_id": "op.lena",
            "asset_id": "rtu-s1-feeder",
            "action": "write",
            "policy_id": "ops-s1-rtu-write",
            "pep_id": "pep-station-1",
            "source_zone": "field",
            "source_ip": "10.20.0.11",
            "tablet_id": "tab-s1-01",
            "state": "pending_approval",
            "created_at": NOW,
        }
        session = models.Session(**(fields | overrides))
        models.insert(conn, session)
        return session

    return build


@pytest.fixture
def make_cert(conn):
    def build(**overrides):
        fields = {
            "serial": "0a01",
            "subject_id": "op.lena",
            "tablet_id": "tab-s1-01",
            "fingerprint_sha256": "ab" * 32,
            "not_before": NOW,
            "not_after": NOW + models.MAX_CERT_LIFETIME_S,
            "issued_at": NOW,
            "issued_by": "adm.ot",
        }
        cert = models.ClientCert(**(fields | overrides))
        models.insert(conn, cert)
        return cert

    return build


@pytest.fixture
def make_approval(conn):
    def build(**overrides):
        fields = {
            "id": "a-1",
            "session_id": "s-1",
            "requested_by": "op.lena",
            "requested_at": NOW,
            "expires_at": NOW + 300,
        }
        approval = models.Approval(**(fields | overrides))
        models.insert(conn, approval)
        return approval

    return build


@pytest.fixture
def make_decision(conn):
    def build(**overrides):
        fields = {
            "decided_at": NOW,
            "subject_id": "op.lena",
            "resource": "rtu-s1-feeder",
            "action": "read",
            "context": {"source_zone": "field", "source_ip": "10.20.0.11"},
            "verdict": "allow",
            "reason": "policy_allow",
            "policy_id": "ops-s1-rtu-read",
            "ttl_s": 60,
            "latency_ms": 1.5,
        }
        return models.insert(conn, models.Decision(**(fields | overrides)))

    return build


@pytest.fixture(scope="session")
def ca(tmp_path_factory):
    return CA(tmp_path_factory.mktemp("pki"), "zt-ot-ca")


@pytest.fixture(scope="session")
def operator_ca(tmp_path_factory):
    """Paths of the operator CA's certificate and key."""
    return certs.create_ca(tmp_path_factory.mktemp("operator-ca"))


def signing_request(key=None, name="whoever"):
    """A key and a PEM signing request for it, as a tablet makes them."""
    key = key or ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    csr = x509.CertificateSigningRequestBuilder().subject_name(subject).sign(key, hashes.SHA256())
    return key, csr.public_bytes(serialization.Encoding.PEM).decode()


@contextmanager
def running(server: uvicorn.Server):
    """Run a server in a thread and yield its port."""
    thread = threading.Thread(target=server.run)
    thread.start()
    try:
        wait_until(lambda: server.started or not thread.is_alive())
        assert server.started
        yield server.servers[0].sockets[0].getsockname()[1]
    finally:
        server.should_exit = True
        thread.join(10)
        assert not thread.is_alive(), "the server does not stop"


def wait_until(condition, timeout=10):
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "condition was not met in time"
        time.sleep(0.01)


def free_port(host="127.0.0.1"):
    with socket.socket() as probe:
        probe.bind((host, 0))
        return probe.getsockname()[1]


JWT_SECRET = "test-secret-that-is-long-enough-for-hs256"
PASSWORD = "correct horse battery"


class WithPeer:
    """Stands in for the TLS server: puts a verified client certificate on the scope."""

    def __init__(self, app, name):
        self.app = app
        self.cert = {"subject": ((("commonName", name),),)}

    async def __call__(self, scope, receive, send):
        await self.app(scope | {auth.PEER_CERT_KEY: self.cert}, receive, send)


@pytest.fixture
def pushed():
    return []


@pytest.fixture
def app(tmp_path, conn, pushed, operator_ca):
    def push(pep_id, session_id, reason):
        pushed.append((pep_id, session_id, reason))
        return pep_id != "pep-station-3"

    cert, key = operator_ca
    settings = main.Settings(
        jwt_secret=JWT_SECRET,
        db_path=str(tmp_path / "ztot.db"),
        operator_ca_cert=str(cert),
        operator_ca_key=str(key),
    )
    return main.create_app(settings, push)


@pytest.fixture
def client(app):
    """A caller without a client certificate."""
    return TestClient(app)


@pytest.fixture
def pep(app):
    return TestClient(WithPeer(app, "pep-station-1"))


@pytest.fixture
def token(conn):
    def issue(subject_id):
        return {"Authorization": f"Bearer {auth.issue_token(JWT_SECRET, subject_id, int(time.time()))}"}

    return issue


@pytest.fixture
def admin(token):
    return token("adm.ot")


@pytest.fixture
def connect():
    """Runs a simulated PLC and returns a connection that keeps what was sent."""
    loop = asyncio.new_event_loop()
    thread = threading.Thread(target=loop.run_forever)
    thread.start()
    opened = []

    class Recorder:
        def __init__(self, sock):
            self.sock, self.sent = sock, []

        def sendall(self, data):
            self.sent.append(data)
            self.sock.sendall(data)

        def recv(self, length):
            return self.sock.recv(length)

    def run(serve):
        memory = next(state() for device, state in plc.DEVICES.values() if device is serve)

        async def accept(reader, writer):
            try:
                await serve(reader, writer, memory, "tester")
            except (asyncio.IncompleteReadError, ConnectionError):
                pass
            finally:
                writer.close()

        async def start():
            return await asyncio.start_server(accept, "127.0.0.1", 0)

        server = asyncio.run_coroutine_threadsafe(start(), loop).result(5)
        opened.append(server)
        recorder = Recorder(socket.create_connection(server.sockets[0].getsockname(), 5))
        opened.append(recorder.sock)
        return recorder

    async def tidy_up():
        for task in asyncio.all_tasks() - {asyncio.current_task()}:
            task.cancel()
        await asyncio.sleep(0)

    yield run
    for item in reversed(opened):
        if isinstance(item, socket.socket):
            item.close()
        else:
            loop.call_soon_threadsafe(item.close)
    asyncio.run_coroutine_threadsafe(tidy_up(), loop).result(5)
    loop.call_soon_threadsafe(loop.stop)
    thread.join(5)
    loop.close()
