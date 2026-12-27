"""The simulated PLCs and the tablet's side of the protocols have to fit the PEP's view."""

import time

import pytest

from lab import plc, tablet
from pep.protocols import PROTOCOLS


@pytest.mark.parametrize(
    ("asset_class", "serve", "link"),
    [("s7_plc", plc.serve_s7, tablet.S7Link), ("modbus_plc", plc.serve_modbus, tablet.ModbusLink)],
)
def test_reading_and_writing_a_word(connect, asset_class, serve, link):
    connection = connect(serve)
    device = link(connection)
    assert device.read() == 1200
    reads = list(connection.sent)
    device.write(1350)
    assert device.read() == 1350

    classify = PROTOCOLS[asset_class].classify
    assert {classify(frame)[0] for frame in reads} == {"read"}
    assert classify(connection.sent[len(reads)])[0] == "write"


def test_plc_refuses_what_it_does_not_know(connect):
    modbus = tablet.ModbusLink(connect(plc.serve_modbus))
    for request in ("0300000100", "030009000a", "06000a0001", "2b0e0100"):
        with pytest.raises(tablet.Failed, match="error"):
            modbus.ask(bytes.fromhex(request))
    assert modbus.read() == 1200
    s7 = tablet.S7Link(connect(plc.serve_s7))
    with pytest.raises(tablet.Failed, match="error"):
        s7.job(b"\x28\x00")
    assert s7.read() == 1200


def test_switching_a_breaker(connect):
    connection = connect(plc.serve_iec104)
    rtu = tablet.Iec104Link(connection)
    assert rtu.show() == "breaker closed, 212 A"
    reads = list(connection.sent)
    rtu.write(0)
    writes = connection.sent[len(reads) :]
    assert (rtu.read(), rtu.show()) == (0, "breaker open, 0 A")
    rtu.write(1)
    assert rtu.read() == 1

    classify = PROTOCOLS["iec104_rtu"].classify
    assert {classify(frame)[0] for frame in reads} == {"read"}
    assert [classify(frame)[0] for frame in writes] == ["write", "write"]  # select, then execute


def test_rtu_refuses_what_it_does_not_know(connect, monkeypatch):
    rtu = tablet.Iec104Link(connect(plc.serve_iec104))
    execute, select = b"\x01", b"\x81"
    with pytest.raises(tablet.Failed, match="cause 7"):
        rtu.ask(46, rtu.COMMAND, execute, rtu.ENDED)  # nobody selected the breaker
    with pytest.raises(tablet.Failed, match="cause 47"):
        rtu.ask(46, 999, select, rtu.CONFIRMED)
    with pytest.raises(tablet.Failed, match="cause 44"):
        rtu.ask(105, 0, b"\x01", rtu.CONFIRMED)
    with pytest.raises(tablet.Failed, match="open or closed"):
        rtu.write(1350)
    # A selection for the other position, and one that is too old.
    rtu.ask(46, rtu.COMMAND, select, rtu.CONFIRMED)
    with pytest.raises(tablet.Failed, match="cause 7"):
        rtu.ask(46, rtu.COMMAND, b"\x02", rtu.ENDED)
    rtu.ask(46, rtu.COMMAND, select, rtu.CONFIRMED)
    late = time.monotonic() + 11
    monkeypatch.setattr(plc.time, "monotonic", lambda: late)
    with pytest.raises(tablet.Failed, match="cause 7"):
        rtu.ask(46, rtu.COMMAND, execute, rtu.ENDED)
    monkeypatch.undo()
    assert rtu.read() == 1


def test_rtu_hangs_up_when_the_count_is_off(connect):
    rtu = tablet.Iec104Link(connect(plc.serve_iec104))
    rtu.sent = 5
    with pytest.raises(tablet.Failed, match="cut"):
        rtu.read()


def test_tablet_takes_positions_and_numbers():
    assert [tablet.value(text) for text in ("open", "closed", "1350")] == [0, 1, 1350]
