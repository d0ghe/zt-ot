"""The PEP agent against real TCP connections on loopback, with a scripted PDP."""

import asyncio
import socket
import time
from contextlib import asynccontextmanager

import pytest

from pep import agent as pep
from pep.agent import Access, Decision, PdpUnreachable
from pep.approval import PendingSession

READ = b"\x00\x01\x00\x00\x00\x06\x01\x03\x00\x00\x00\x02"
WRITE = b"\x00\x02\x00\x00\x00\x06\x01\x06\x00\x01\x00\x03"
IEC104_START = bytes.fromhex("680407000000")
S7_CONNECT = bytes.fromhex("0300001611e00000000100c0010ac1020100c2020101")
CERT = "ab" * 32
TABLET, OTHER_TABLET, FRONT = "127.0.0.11", "127.0.0.12", "127.0.0.2"


class FakePdp:
    def __init__(self):
        self.up = True
        self.ttl_s, self.cap_s = 60, 600
        self.deny = None
        # Seconds left to approve. While this is set, every answer is "not yet".
        self.approval_s = None
        self.asked, self.reports, self.refusals = [], [], []
        self.assets = []

    async def register(self):
        if not self.up:
            raise PdpUnreachable("down")
        return self.assets

    async def decide(self, subject_id, body, timeout_s=None):
        self.asked.append((time.monotonic(), subject_id, body))
        await asyncio.sleep(0)
        if not self.up:
            raise PdpUnreachable("down")
        if self.deny:
            return Decision(verdict="deny", reason=self.deny, ttl_s=5)
        session_id = body.get("session_id", f"s-{len(self.asked)}")
        if self.approval_s is not None:
            return Decision.model_construct(
                verdict="deny",
                reason="approval_pending",
                ttl_s=0.05,
                session_id=session_id,
                expires_in_s=None,
                approval_expires_in_s=self.approval_s,
            )
        # Without validation, so that the tests can use fractions of a second.
        return Decision.model_construct(
            verdict="allow",
            reason="policy_allow",
            ttl_s=self.ttl_s,
            session_id=session_id,
            expires_in_s=self.cap_s,
            approval_expires_in_s=None,
        )

    async def report(self, path, entry):
        if not self.up:
            raise PdpUnreachable("down")
        if path == "/pep/refusals":
            self.refusals.append((entry["asset_id"], entry["reason"]))
        else:
            self.reports.append((entry["session_id"], entry["event"], entry["detail"]))
        return 204

    async def close(self):
        pass


class FakePlc:
    """Echoes every frame and remembers what it was sent and by how many connections."""

    def __init__(self):
        self.received = b""
        self.writers = []
        self.open = 0

    async def handle(self, reader, writer):
        self.writers.append(writer)
        self.open += 1
        try:
            while data := await reader.read(4096):
                self.received += data
                writer.write(data)
        except OSError:
            pass
        finally:
            self.open -= 1
            writer.transport.abort()


class World:
    def __init__(self, agent, pdp, plc, port):
        self.agent, self.pdp, self.plc, self.port = agent, pdp, plc, port
        self.clients = []

    async def session(self, action="read", source_ip=TABLET):
        return await self.agent.open(Access("op.lena", "plc-1", action, source_ip, "field", CERT))

    async def connect(self, source_ip=TABLET):
        reader, writer = await asyncio.open_connection(FRONT, self.port, local_addr=(source_ip, 0))
        self.clients.append(writer)
        return Client(reader, writer)


class Client:
    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer

    async def ask(self, frame):
        self.writer.write(frame)
        return await asyncio.wait_for(self.reader.readexactly(len(frame)), 2)

    async def dropped(self, within=2):
        try:
            return await asyncio.wait_for(self.reader.read(), within) == b""
        except ConnectionError:
            return True
        except TimeoutError:
            return False


@asynccontextmanager
async def world(asset_class="modbus_plc", **settings):
    plc, pdp = FakePlc(), FakePdp()
    plc_server = await asyncio.start_server(plc.handle, "127.0.0.1", 0)
    port = plc_server.sockets[0].getsockname()[1]
    pdp.assets = [
        pep.Asset(id="plc-1", asset_class=asset_class, address="127.0.0.1", port=port, front_address=FRONT)
    ]
    defaults = {"retry_s": 0.05, "tick_s": 0.02, "grace_s": 0.3, "source_zones": pep.parse_zones("127.0.0.0/8=field")}
    files = dict.fromkeys(("tls_cert", "tls_key", "tls_ca", "operator_ca"), __file__)
    agent = pep.Agent(pep.Settings("pep-station-1", "https://pdp", **files, **(defaults | settings)), pdp)
    await agent.start()
    w = World(agent, pdp, plc, port)
    try:
        yield w
    finally:
        await agent.stop()
        plc_server.close()
        for writer in plc.writers + w.clients:
            writer.transport.abort()
        await asyncio.sleep(0.02)


async def until(condition, timeout=2):
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "condition was not met in time"
        await asyncio.sleep(0.01)


def scenario(**options):
    """Run an async test body inside a fresh world."""

    def wrap(body):
        def test():
            async def run():
                async with world(**options) as w:
                    await body(w)

            asyncio.run(run())

        test.__name__ = body.__name__
        test.__doc__ = body.__doc__
        return test

    return wrap


# Getting to a PLC


@scenario()
async def test_no_session_no_connection(w):
    client = await w.connect()
    assert await client.dropped()
    assert w.plc.writers == []


@scenario()
async def test_session_passes_requests_and_answers(w):
    await w.session()
    client = await w.connect()
    assert await client.ask(READ) == READ
    assert await client.ask(READ) == READ
    assert w.plc.received == READ * 2


@scenario()
async def test_session_is_bound_to_its_source_address(w):
    await w.session()
    assert await (await w.connect(OTHER_TABLET)).dropped()
    assert w.plc.writers == []


@scenario()
async def test_denied_and_unanswered_requests_open_nothing(w):
    w.pdp.deny = "no_policy"
    with pytest.raises(pep.Refused, match="no_policy"):
        await w.session()
    w.pdp.deny, w.pdp.up = None, False
    with pytest.raises(PdpUnreachable):
        await w.session()
    assert w.agent.sessions == {}
    assert await (await w.connect()).dropped()


@scenario()
async def test_one_session_per_client_and_asset(w):
    results = await asyncio.gather(w.session(), w.session("write"), return_exceptions=True)
    assert [type(result) for result in results] == [pep.Session, pep.Refused]
    with pytest.raises(pep.Refused, match="session_exists"):
        await w.session()
    await w.session(source_ip=OTHER_TABLET)


@scenario()
async def test_an_asset_without_a_listener_is_refused(w):
    del w.agent.assets["plc-1"]
    with pytest.raises(pep.Refused, match="asset_not_served"):
        await w.session()
    await until(lambda: w.pdp.reports == [("s-1", "closed", "asset_not_served")])


# Actions


@scenario()
async def test_write_in_a_read_session_never_reaches_the_plc(w):
    session = await w.session("read")
    client = await w.connect()
    assert await client.ask(READ) == READ
    client.writer.write(WRITE + READ)
    assert await client.dropped()
    assert w.plc.received == READ
    detail = "modbus function 0x06 needs write, session has read"
    await until(lambda: w.pdp.reports == [(session.id, "blocked", detail)])


@scenario()
async def test_write_session_may_write(w):
    await w.session("write")
    client = await w.connect()
    assert await client.ask(READ + WRITE) == READ + WRITE


@scenario()
async def test_garbage_is_blocked(w):
    await w.session("program")
    client = await w.connect()
    client.writer.write(b"GET / HTTP/1.1\r\n\r\n")
    assert await client.dropped()
    assert w.plc.received == b""
    await until(lambda: [report[1] for report in w.pdp.reports] == ["blocked"])


# TTL and cap


@scenario()
async def test_expired_ttl_forces_a_new_decision(w):
    w.pdp.ttl_s = 0.15
    session = await w.session()
    client = await w.connect()
    await until(lambda: len(w.pdp.asked) >= 3)
    (first, _, opening), (second, subject, body), *_ = w.pdp.asked
    assert "session_id" not in opening
    assert subject == "op.lena"
    assert body == opening | {"session_id": session.id}
    assert body["client_cert_sha256"] == CERT
    assert 0.14 <= second - first < 0.5
    assert await client.ask(READ) == READ


@scenario()
async def test_denial_on_reevaluation_drops_both_connections(w):
    w.pdp.ttl_s = 0.15
    await w.session()
    client = await w.connect()
    assert await client.ask(READ) == READ
    w.pdp.deny = "mfa_stale"
    assert await client.dropped()
    await until(lambda: w.plc.open == 0)
    assert w.agent.sessions == {}
    assert w.pdp.reports == []


@scenario()
async def test_session_ends_at_its_cap(w):
    w.pdp.cap_s = 0.3
    session = await w.session()
    client = await w.connect()
    assert await client.ask(READ) == READ
    assert await client.dropped()
    await until(lambda: w.plc.open == 0)
    await until(lambda: w.pdp.reports == [(session.id, "closed", "session_cap")])


@scenario()
async def test_a_bug_in_supervision_ends_the_session(w):
    w.pdp.ttl_s = 0.1
    await w.session()
    client = await w.connect()
    w.pdp.decide = None
    assert await client.dropped()
    assert w.agent.sessions == {}


# PDP outage


@scenario()
async def test_established_session_survives_a_pdp_outage(w):
    w.pdp.ttl_s = 0.1
    await w.session()
    client = await w.connect()
    assert await client.ask(READ) == READ
    w.pdp.up = False
    asked = len(w.pdp.asked)
    for _ in range(10):
        assert await client.ask(READ) == READ
        await asyncio.sleep(0.05)
    assert len(w.pdp.asked) - asked >= 3, "the PEP keeps trying"
    assert len(w.plc.writers) == 1, "still the first PLC connection"
    with pytest.raises(PdpUnreachable):
        await w.session(source_ip=OTHER_TABLET)

    w.pdp.up = True
    asked = len(w.pdp.asked)
    await until(lambda: len(w.pdp.asked) >= asked + 2)
    assert await client.ask(READ) == READ


@scenario()
async def test_decision_after_an_outage_is_enforced(w):
    w.pdp.ttl_s = 0.1
    await w.session()
    client = await w.connect()
    w.pdp.up = False
    await until(lambda: len(w.pdp.asked) >= 3)
    w.pdp.deny, w.pdp.up = "session_killed", True
    assert await client.dropped()


@scenario()
async def test_cap_holds_during_an_outage_and_is_reported_afterwards(w):
    w.pdp.ttl_s, w.pdp.cap_s = 0.1, 0.4
    session = await w.session()
    client = await w.connect()
    w.pdp.up = False
    assert await client.dropped()
    await until(lambda: w.plc.open == 0)
    assert w.pdp.reports == []
    w.pdp.up = True
    await until(lambda: w.pdp.reports == [(session.id, "closed", "session_cap")])


# Kill


@scenario()
async def test_kill_drops_both_connections_at_once(w):
    session = await w.session()
    client = await w.connect()
    assert await client.ask(READ) == READ
    started = time.monotonic()
    session.end("killed", report=False)
    assert await client.dropped()
    await until(lambda: w.plc.open == 0)
    assert time.monotonic() - started < 0.5
    assert await (await w.connect()).dropped()


# Approval


@scenario()
async def test_session_is_held_back_until_it_is_approved(w):
    w.pdp.approval_s = 60
    pending = await w.session("write")
    assert isinstance(pending, PendingSession)
    assert await (await w.connect()).dropped()
    with pytest.raises(pep.Refused, match="session_exists"):
        await w.session("write")
    await until(lambda: len(w.pdp.asked) >= 3)
    assert w.pdp.asked[1][2]["session_id"] == pending.id
    assert w.agent.sessions == {} and w.plc.writers == []

    w.pdp.approval_s = None
    await until(lambda: pending.id in w.agent.sessions)
    assert w.agent.pending == {}
    client = await w.connect()
    assert await client.ask(WRITE) == WRITE
    with pytest.raises(pep.Refused, match="session_exists"):
        await w.session("write")
    w.agent.sessions[pending.id].end("done")
    await w.session()


@scenario()
async def test_refused_approval_opens_nothing(w):
    w.pdp.approval_s = 60
    pending = await w.session("write")
    w.pdp.deny = "approval_denied"
    await until(lambda: w.agent.pending == {})
    assert w.agent.ended[pending.id] == (TABLET, "approval_denied")
    assert w.agent.sessions == {}
    assert w.pdp.reports == [], "the PDP knows"
    w.pdp.deny = w.pdp.approval_s = None
    await w.session()


@scenario()
async def test_an_unreachable_pdp_releases_nothing(w):
    w.pdp.approval_s = 60
    pending = await w.session("write")
    w.pdp.up, w.pdp.approval_s = False, None
    await until(lambda: len(w.pdp.asked) >= 4)
    assert list(w.agent.pending) == [pending.id] and w.agent.sessions == {}
    w.pdp.up = True
    await until(lambda: pending.id in w.agent.sessions)


@scenario()
async def test_waiting_ends_when_the_time_is_up(w):
    w.pdp.approval_s = 0.3
    pending = await w.session("write")
    w.pdp.up = False
    await until(lambda: w.agent.pending == {})
    w.pdp.up, w.pdp.approval_s = True, None
    await until(lambda: w.pdp.reports == [(pending.id, "closed", "approval_expired")])
    assert w.agent.sessions == {}


@scenario()
async def test_an_approval_that_crosses_a_kill_is_worth_nothing(w):
    w.pdp.approval_s = 60
    pending = await w.session("write")
    answer, asked = asyncio.Event(), asyncio.Event()
    decide = w.pdp.decide

    async def slow(*args):
        asked.set()
        await answer.wait()
        return await decide(*args)

    w.pdp.decide, w.pdp.approval_s = slow, None
    await asked.wait()
    pending.refuse("killed: drill", by_pdp=True)
    answer.set()
    await until(lambda: w.agent.pending == {})
    assert w.agent.sessions == {}
    assert w.agent.ended[pending.id] == (TABLET, "killed: drill")


@scenario()
async def test_a_bug_while_waiting_does_not_block_the_client_for_good(w):
    w.pdp.approval_s = 60
    pending = await w.session("write")
    decide, w.pdp.decide = w.pdp.decide, None
    await until(lambda: w.agent.pending == {})
    assert w.agent.ended[pending.id] == (TABLET, "pep_error")
    w.pdp.decide, w.pdp.approval_s = decide, None
    await w.session()


# Refusals


@scenario()
async def test_refusals_wait_for_the_pdp_but_leave_room_for_session_events(w):
    w.pdp.up = False
    access = Access("op.lena", "plc-1", "write", TABLET, "field")
    limit, pep.MAX_WAITING_EVENTS = pep.MAX_WAITING_EVENTS, 6
    try:
        for _ in range(10):
            w.agent.report_refusal(access, "pdp_unreachable")
        w.agent.report("s-9", "blocked", "x")
    finally:
        pep.MAX_WAITING_EVENTS = limit
    w.pdp.up = True
    await until(lambda: w.pdp.reports == [("s-9", "blocked", "x")])
    assert w.pdp.refusals == [("plc-1", "pdp_unreachable")] * 3


# Lost and closed connections


@scenario()
async def test_lost_link_keeps_the_plc_connection_and_the_client_can_resume(w):
    session = await w.session()
    client = await w.connect()
    assert await client.ask(READ) == READ
    # What the event loop does when keepalive probes stay unanswered.
    session.client.transport._force_close(TimeoutError())
    await asyncio.sleep(0.5)  # longer than the grace period
    assert w.plc.open == 1
    back = await w.connect()
    assert await back.ask(READ) == READ
    assert len(w.plc.writers) == 1
    await until(lambda: w.pdp.reports == [(session.id, "reconnect", "connection 2")])


@scenario()
async def test_lost_link_does_not_extend_the_cap(w):
    w.pdp.cap_s = 0.4
    session = await w.session()
    await w.connect()
    await until(lambda: session.client is not None)
    session.client.transport._force_close(TimeoutError())
    await until(lambda: session.ended)
    await until(lambda: w.plc.open == 0)


@scenario()
async def test_closed_client_may_return_within_the_grace_period(w):
    session = await w.session()
    first = await w.connect()
    assert await first.ask(READ) == READ
    first.writer.close()
    await until(lambda: session.client is None)
    second = await w.connect()
    assert await second.ask(READ) == READ
    await asyncio.sleep(0.5)
    assert not session.ended
    second.writer.close()
    await until(lambda: session.ended)
    await until(lambda: w.plc.open == 0)
    await until(lambda: (session.id, "closed", "client_gone") in w.pdp.reports)


@scenario()
async def test_session_that_is_never_used_ends(w):
    session = await w.session()
    await until(lambda: session.ended)
    assert w.plc.writers == []


@scenario()
async def test_new_connection_replaces_a_dead_one(w):
    await w.session()
    stale = await w.connect()
    assert await stale.ask(READ) == READ
    fresh = await w.connect()
    assert await fresh.ask(READ) == READ
    assert await stale.dropped()
    assert await fresh.ask(READ) == READ


async def comes_back(w, first_message):
    await w.session()
    first = await w.connect()
    assert await first.ask(first_message) == first_message
    second = await w.connect()
    assert await second.ask(first_message) == first_message
    assert len(w.plc.writers) == 2
    await until(lambda: w.plc.open == 1)


@scenario(asset_class="s7_plc")
async def test_s7_client_that_returns_gets_a_new_plc_connection(w):
    """A PLC refuses a second COTP handshake on the same connection."""
    await comes_back(w, S7_CONNECT)


@scenario(asset_class="iec104_rtu")
async def test_iec104_client_that_returns_gets_a_new_plc_connection(w):
    """Both ends count their messages from the start of the connection."""
    await comes_back(w, IEC104_START)


@scenario()
async def test_plc_that_hangs_up_can_be_reached_again(w):
    session = await w.session()
    client = await w.connect()
    assert await client.ask(READ) == READ
    w.plc.writers[0].transport.abort()
    assert await client.dropped()
    assert not session.ended
    again = await w.connect()
    assert await again.ask(READ) == READ


@scenario()
async def test_unreachable_plc_drops_the_client(w):
    session = await w.session()
    session.asset = session.asset.model_copy(update={"port": 1})
    assert await (await w.connect()).dropped(within=6)


# Keepalive


@scenario()
async def test_keepalive_is_on_for_both_connections(w):
    session = await w.session()
    client = await w.connect()
    assert await client.ask(READ) == READ
    for writer, timing in ((session.plc, pep.PLC_KEEPALIVE), (session.client, pep.CLIENT_KEEPALIVE)):
        sock = writer.get_extra_info("socket")
        assert sock.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE)
        options = (socket.TCP_KEEPIDLE, socket.TCP_KEEPINTVL, socket.TCP_KEEPCNT)
        assert tuple(sock.getsockopt(socket.IPPROTO_TCP, option) for option in options) == timing


# Start and settings


def test_agent_waits_for_the_pdp_before_it_listens():
    async def run():
        async with world() as w:
            late = pep.Agent(w.agent.settings, FakePdp())
            late.pdp.up = False
            start = asyncio.create_task(late.start())
            await asyncio.sleep(0.2)
            assert not start.done() and late.listeners == []
            late.pdp.up = True
            await asyncio.wait_for(start, 2)
            await late.stop()

    asyncio.run(run())


def test_source_zones():
    zones = pep.parse_zones("10.0.0.0/8=plant, 10.20.0.0/24=field")
    assert pep.source_zone(zones, "10.20.0.11") == "field"
    assert pep.source_zone(zones, "10.40.0.1") == "plant"
    assert pep.source_zone(zones, "192.168.0.1") is None
    with pytest.raises(ValueError):
        pep.parse_zones("10.0.0.0/8")
    with pytest.raises(ValueError):
        pep.parse_zones("10.0.0.1/8=plant")


def test_settings_from_env(monkeypatch):
    for name in ("ZT_PEP_ID", "ZT_PDP_URL", "ZT_SOURCE_ZONES"):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(ValueError, match="ZT_PEP_ID, ZT_PDP_URL, ZT_SOURCE_ZONES"):
        pep.Settings.from_env()
    monkeypatch.setenv("ZT_PEP_ID", "pep-station-1")
    monkeypatch.setenv("ZT_PDP_URL", "https://pdp:8443")
    monkeypatch.setenv("ZT_SOURCE_ZONES", "10.20.0.0/24=field")
    with pytest.raises(ValueError, match="ZT_TLS_CERT"):
        pep.Settings.from_env()
    for name in ("ZT_TLS_CERT", "ZT_TLS_KEY", "ZT_TLS_CA"):
        monkeypatch.setenv(name, __file__)
    with pytest.raises(ValueError, match="ZT_OPERATOR_CA"):
        pep.Settings.from_env()
    monkeypatch.setenv("ZT_OPERATOR_CA", __file__)
    assert pep.Settings.from_env().kill_port == 9443
