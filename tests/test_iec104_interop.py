"""IEC 104 against an implementation that is not ours: c104, which is built on lib60870.

The simulated RTU and the tablet were written together and could agree on the same mistake.
Here each of them talks to the library, and the library talks to itself through the filter."""

import asyncio
import threading
import time

import pytest

from lab import plc, tablet
from pep.protocols import Iec104, permits

c104 = pytest.importorskip("c104")


@pytest.fixture
def loop():
    loop = asyncio.new_event_loop()
    thread = threading.Thread(target=loop.run_forever)
    thread.start()
    yield loop
    loop.call_soon_threadsafe(loop.stop)
    thread.join(5)
    loop.close()


def listen(loop, handle):
    server = asyncio.run_coroutine_threadsafe(asyncio.start_server(handle, "127.0.0.1", 0), loop).result(5)
    return server.sockets[0].getsockname()[1]


def until(condition, timeout=8):
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "did not happen in time"
        time.sleep(0.02)


@pytest.fixture
def their_rtu():
    """A feeder like the one in lab/plc.py. Returns its port and the commands it carried out."""
    from conftest import free_port

    port, commands = free_port(), []
    server = c104.Server(ip="127.0.0.1", port=port)
    station = server.add_station(common_address=1)
    position = station.add_point(io_address=1, type=c104.Type.M_DP_NA_1)
    position.value = c104.Double.ON
    station.add_point(io_address=2, type=c104.Type.M_ME_NC_1).value = 212.0
    command = station.add_point(io_address=101, type=c104.Type.C_DC_NA_1)
    command.command_mode = c104.CommandMode.SELECT_AND_EXECUTE

    def switch(
        point: c104.Point, previous_info: c104.Information, message: c104.IncomingMessage
    ) -> c104.ResponseState:
        commands.append(point.value)
        position.value = point.value
        return c104.ResponseState.SUCCESS

    command.on_receive(callable=switch)
    server.start()
    yield port, commands
    server.stop()


@pytest.fixture
def their_centre():
    """A control centre. Call it with a port to get its connection and its points."""
    clients = []

    def connect(port):
        client = c104.Client(command_timeout_ms=3000)
        clients.append(client)
        connection = client.add_connection(ip="127.0.0.1", port=port, init=c104.Init.MUTED)
        station = connection.add_station(common_address=1)
        position = station.add_point(io_address=1, type=c104.Type.M_DP_NA_1)
        current = station.add_point(io_address=2, type=c104.Type.M_ME_NC_1)
        command = station.add_point(io_address=101, type=c104.Type.C_DC_NA_1)
        command.command_mode = c104.CommandMode.SELECT_AND_EXECUTE
        client.start()
        # Left to itself, the library connects and then, about once in sixty times, never says a word.
        until(lambda: connection.is_connected)
        assert connection.unmute() and connection.interrogation(common_address=1)
        return connection, position, current, command

    yield connect
    for client in clients:
        client.stop()


def test_their_centre_switches_our_rtu(loop, their_centre):
    feeder = plc.Feeder()

    async def handle(reader, writer):
        try:
            await plc.serve_iec104(reader, writer, feeder, "centre")
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    _, position, current, command = their_centre(listen(loop, handle))
    until(lambda: position.value == c104.Double.ON and current.value == 212.0)
    command.value = c104.Double.OFF
    assert command.transmit(cause=c104.Cot.ACTIVATION)
    assert not feeder.closed
    until(lambda: position.value == c104.Double.OFF)


def test_our_tablet_switches_their_rtu(their_rtu):
    import socket

    port, commands = their_rtu
    with socket.create_connection(("127.0.0.1", port), 5) as connection:
        link = tablet.Iec104Link(connection)
        assert link.show() == "breaker closed, 212 A"
        link.write(0)
        assert commands == [c104.Double.OFF]
        assert link.read() == 0


@pytest.mark.parametrize("action", ["read", "write"])
def test_their_traffic_through_the_filter(loop, their_rtu, their_centre, action):
    """A read session can watch everything and switch nothing."""
    port, commands = their_rtu
    seen, blocked = [], []

    async def handle(reader, writer):
        rtu_reader, rtu_writer = await asyncio.open_connection("127.0.0.1", port)

        async def answers():
            while True:
                writer.write(await Iec104.read_frame(rtu_reader))

        back = asyncio.ensure_future(answers())
        try:
            while True:
                frame = await Iec104.read_frame(reader)
                needed, name = Iec104.classify(frame)
                if not permits(action, needed):
                    blocked.append(name)
                    return
                seen.append(needed)
                rtu_writer.write(frame)
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            back.cancel()
            writer.transport.abort()
            rtu_writer.transport.abort()

    _, position, current, command = their_centre(listen(loop, handle))
    until(lambda: position.value == c104.Double.ON and current.value == 212.0)
    assert set(seen) == {"read"} and not blocked
    command.value = c104.Double.OFF
    done = command.transmit(cause=c104.Cot.ACTIVATION)
    if action == "write":
        assert done and commands == [c104.Double.OFF]
        assert not blocked
    else:
        assert not done and commands == []
        assert blocked and set(blocked) == {"iec104 type 46"}
