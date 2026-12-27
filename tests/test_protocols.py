import asyncio

import pytest

from pep.protocols import RANK, S7, Iec104, Malformed, Modbus, permits


def modbus(pdu, unit=1, transaction=7, protocol=0):
    head = transaction.to_bytes(2) + protocol.to_bytes(2) + (len(pdu) + 1).to_bytes(2)
    return head + bytes([unit]) + pdu


def cotp(payload, end=True):
    body = b"\x02\xf0" + (b"\x80" if end else b"\x00") + payload
    return b"\x03\x00" + (len(body) + 4).to_bytes(2) + body


def s7(parameters, data=b"", kind=1):
    lengths = len(parameters).to_bytes(2) + len(data).to_bytes(2)
    return cotp(b"\x32" + bytes([kind]) + b"\x00\x00\x00\x01" + lengths + parameters + data)


def userdata(group, subfunction):
    return s7(bytes([0, 1, 0x12, 4, 0x11, group, subfunction, 0]), b"\xff\x09\x00\x04\x00\x11\x00\x00", kind=7)


def iec104(kind, content=b"", cause=6, point=101, count=1, counts=bytes(4)):
    message = bytes([kind, count, cause, 0, 1, 0]) + point.to_bytes(3, "little") + content
    return bytes([0x68, 4 + len(message)]) + counts + message


STAMP = bytes(7)
IEC104_ACKNOWLEDGE = bytes.fromhex("680401000200")

# As sent by real clients: connect to rack 0 slot 1, set up communication, read and write DB1.
S7_CONNECT = bytes.fromhex("0300001611e00000000100c0010ac1020100c2020101")
S7_SETUP = bytes.fromhex("0300001902f08032010000000000080000f0000001000101e0")
S7_READ = bytes.fromhex("0300001f02f080320100000005000e00000401120a10020004000184000000")
S7_WRITE = bytes.fromhex("0300002402f080320100000006000e00050501120a1002000100018400000000040008ff")


def read(protocol, data):
    async def run():
        reader = asyncio.StreamReader()
        reader.feed_data(data)
        reader.feed_eof()
        frames = []
        while not reader.at_eof():
            frames.append(await protocol.read_frame(reader))
        return frames

    return asyncio.run(run())


@pytest.mark.parametrize(
    ("pdu", "needed"),
    [
        (b"\x01\x00\x00\x00\x08", "read"),
        (b"\x02\x00\x00\x00\x08", "read"),
        (b"\x03\x00\x00\x00\x02", "read"),
        (b"\x04\x00\x00\x00\x02", "read"),
        (b"\x2b\x0e\x01\x00", "read"),
        (b"\x05\x00\x01\xff\x00", "write"),
        (b"\x06\x00\x01\x00\x03", "write"),
        (b"\x0f\x00\x00\x00\x08\x01\xff", "write"),
        (b"\x10\x00\x01\x00\x01\x02\x00\x0a", "write"),
        (b"\x16\x00\x04\x00\xf2\x00\x25", "write"),
        (b"\x17\x00\x03\x00\x01\x00\x0e\x00\x01\x02\x00\xff", "write"),
        (b"\x08\x00\x01\x00\x00", "program"),  # restart communications
        (b"\x2b\x0d\x00", "program"),
        (b"\x2b", "program"),
        (b"\x5a\x00\x02", "program"),  # vendor specific, used to program PLCs
        (b"\x83\x02", "program"),
        (b"\x00", "program"),
    ],
)
def test_modbus_actions(pdu, needed):
    assert Modbus.classify(modbus(pdu))[0] == needed


@pytest.mark.parametrize(
    ("frame", "needed"),
    [
        (S7_CONNECT, "read"),
        (S7_SETUP, "read"),
        (S7_READ, "read"),
        (userdata(0x44, 0x01), "read"),
        (userdata(0x47, 0x01), "read"),
        (cotp(b""), "read"),
        (S7_WRITE, "write"),
        (s7(b"\x1a" + bytes(9)), "program"),  # request download
        (s7(b"\x1d" + bytes(9)), "program"),  # start upload
        (s7(b"\x28" + bytes(9)), "program"),  # start the CPU
        (s7(b"\x29" + bytes(9)), "program"),  # stop the CPU
        (userdata(0x47, 0x02), "program"),  # set the clock
        (userdata(0x45, 0x01), "program"),  # password
        (userdata(0x43, 0x01), "program"),  # list blocks
        (s7(b"\x04\x01", kind=3), "program"),
        (cotp(b"\x72\x01" + bytes(20)), "program"),  # S7comm-plus
        (cotp(S7_READ[7:], end=False), "program"),
        (cotp(S7_READ[7:] + S7_WRITE[7:]), "program"),  # a write hidden behind a read
        (cotp(b"\x32\x01"), "program"),
        (b"\x03\x00\x00\x07\x02\x80\x80", "program"),
        (b"\x03\x00\x00\x0a\x02\xe0\x80\x32\x01\x00", "program"),  # data after a short connect
    ],
)
def test_s7_actions(frame, needed):
    assert read(S7, frame) == [frame]
    assert S7.classify(frame)[0] == needed


def test_s7_write_cannot_pose_as_a_read_through_its_lengths():
    frame = bytearray(S7_READ)
    frame[14] += 1
    assert S7.classify(bytes(frame))[0] == "program"


@pytest.mark.parametrize(
    ("frame", "needed"),
    [
        *((bytes([0x68, 4, control, 0, 0, 0]), "read") for control in (0x07, 0x0B, 0x13, 0x23, 0x43, 0x83)),
        (IEC104_ACKNOWLEDGE, "read"),
        (iec104(100, b"\x14", point=0), "read"),  # interrogation
        (iec104(100, b"\x14", point=0, cause=8), "read"),  # and stop it
        (iec104(101, b"\x05", point=0), "read"),  # counters
        (iec104(102, cause=5), "read"),
        (iec104(104, b"\xaa\x55", point=0), "read"),
        (iec104(107, bytes(2) + STAMP, point=0), "read"),
        (iec104(45, b"\x01"), "write"),  # single command
        (iec104(46, b"\x81"), "write"),  # double command, select
        (iec104(46, b"\x01"), "write"),  # execute
        (iec104(46, b"\x01", cause=8), "write"),  # cancel
        (iec104(47, b"\x01"), "write"),  # tap changer up or down
        (iec104(48, bytes(3)), "write"),
        (iec104(49, bytes(3)), "write"),
        (iec104(50, bytes(5)), "write"),
        (iec104(51, bytes(4)), "write"),
        (iec104(58, b"\x01" + STAMP), "write"),
        (iec104(59, b"\x01" + STAMP), "write"),
        (iec104(60, b"\x01" + STAMP), "write"),
        (iec104(61, bytes(3) + STAMP), "write"),
        (iec104(62, bytes(3) + STAMP), "write"),
        (iec104(63, bytes(5) + STAMP), "write"),
        (iec104(64, bytes(4) + STAMP), "write"),
        (iec104(101, b"\x45", point=0), "program"),  # freeze the counters
        (iec104(101, b"\xc5", point=0), "program"),  # reset them
        (iec104(103, STAMP, point=0), "program"),  # set the clock
        (iec104(105, b"\x01", point=0), "program"),  # restart
        (iec104(110, bytes(3)), "program"),  # parameter
        (iec104(120, bytes(6)), "program"),  # file
        (iec104(136, b"\x01"), "program"),  # manufacturer's own
        (iec104(1, b"\x01", cause=3), "program"),  # what only an RTU says
        (iec104(100, b"\x14", cause=3), "program"),
        (iec104(102, cause=6), "program"),
        (iec104(100, b"\x14\x00", point=0), "program"),  # longer than it should be
        (iec104(46), "program"),
        (iec104(100, b"\x14", count=2), "program"),
        (iec104(100, b"\x14", count=0x81), "program"),
        (bytes.fromhex("680400000000"), "program"),  # a message without content
        (bytes.fromhex("680407010000"), "program"),
        (bytes.fromhex("68040f000000"), "program"),  # two controls at once
        (bytes.fromhex("680401010000"), "program"),
        (bytes.fromhex("680e01000000") + iec104(46, b"\x01")[6:], "program"),  # a command posing as an acknowledgement
        (bytes.fromhex("680e07000000") + iec104(46, b"\x01")[6:], "program"),
    ],
)
def test_iec104_actions(frame, needed):
    assert read(Iec104, frame) == [frame]
    assert Iec104.classify(frame)[0] == needed


def test_frames_are_split_correctly():
    first, second = modbus(b"\x03\x00\x00\x00\x02"), modbus(b"\x06\x00\x01\x00\x03")
    assert read(Modbus, first + second) == [first, second]
    assert read(S7, S7_CONNECT + S7_SETUP + S7_READ) == [S7_CONNECT, S7_SETUP, S7_READ]
    command = iec104(46, b"\x01")
    assert read(Iec104, IEC104_ACKNOWLEDGE + command) == [IEC104_ACKNOWLEDGE, command]


@pytest.mark.parametrize(
    ("protocol", "data"),
    [
        (Modbus, modbus(b"\x03\x00", protocol=1)),
        (Modbus, b"\x00\x01\x00\x00\x00\x01\x01"),
        (Modbus, b"\x00\x01\x00\x00\x01\x00" + bytes(256)),
        (S7, b"GET / HTTP/1.1\r\n\r\n"),
        (S7, b"\x03\x00\x00\x06\x01\xf0"),
        (S7, b"\x03\x00\xff\xff" + bytes(65531)),
        (Iec104, b"GET / HTTP/1.1\r\n\r\n"),
        (Iec104, b"\x68\x03\x07\x00\x00"),
        (Iec104, b"\x68\xfe" + bytes(254)),
    ],
)
def test_malformed_frames(protocol, data):
    with pytest.raises(Malformed):
        read(protocol, data)


def test_any_frame_can_be_classified():
    """No frame that passes the framing may crash the filter."""
    for length in range(3, 40):
        for fill in (0x00, 0x32, 0x80, 0xE0, 0xF0, 0xFF):
            body = bytes([fill]) * length
            assert S7.classify(b"\x03\x00" + (length + 4).to_bytes(2) + body)[0] in RANK
            assert Modbus.classify(modbus(body))[0] in RANK
            assert Iec104.classify(bytes([0x68, length + 1, fill]) + body)[0] in RANK


def test_permits():
    allowed = {(action, needed) for action in RANK for needed in RANK if permits(action, needed)}
    assert allowed == {
        ("read", "read"),
        ("write", "read"),
        ("write", "write"),
        ("program", "read"),
        ("program", "write"),
        ("program", "program"),
    }
