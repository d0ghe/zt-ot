"""Just enough IEC 60870-5-104, Modbus TCP and S7 to tell reading from writing.

An RTU or a PLC does whatever arrives on its port, so "read" only means something if the PEP looks
at each request before passing it on. A frame that is not positively known to be a read
or a write needs the program action.
"""

import asyncio

RANK = {"read": 0, "write": 1, "program": 2}


class Malformed(Exception):
    """The bytes do not form a valid frame, so nothing after them can be trusted."""


class Iec104:
    """IEC 60870-5-104, which control centres use to talk to substations. "Write" is a command,
    such as opening a breaker; "program" is what changes the RTU itself: its clock, its
    parameters and files, a restart."""

    # Both ends number their messages from the start of the connection. A client that comes
    # back starts at zero, so it needs a new connection to the RTU.
    resumable = False

    START = 0x68
    ACKNOWLEDGE = b"\x01\x00"
    # Start and stop of the data transfer and the test of the link, each with its confirmation.
    CONTROLS = frozenset({0x07, 0x0B, 0x13, 0x23, 0x43, 0x83})
    # Type of the message: length of its content, after the address of the point.
    # Interrogation, counter interrogation, read a point, test, test with time.
    READS = {100: 1, 101: 1, 102: 0, 104: 2, 107: 9}
    # Single, double and step command, three kinds of set point, bit string. The second row
    # is the same with a time stamp.
    WRITES = {45: 1, 46: 1, 47: 1, 48: 3, 49: 3, 50: 5, 51: 4}
    WRITES |= {58: 8, 59: 8, 60: 8, 61: 10, 62: 10, 63: 12, 64: 11}
    REQUEST, ACTIVATE, DEACTIVATE = 5, 6, 8
    COUNTERS, READ_POINT = 101, 102
    ADDRESSES = 9  # type, count, cause (2), station (2) and point (3)

    @classmethod
    async def read_frame(cls, reader: asyncio.StreamReader) -> bytes:
        header = await reader.readexactly(2)
        if header[0] != cls.START or not 4 <= header[1] <= 253:
            raise Malformed("not an IEC 104 header")
        return header + await reader.readexactly(header[1])

    @classmethod
    def classify(cls, frame: bytes) -> tuple[str, str]:
        """The action a message needs and a description for the log."""
        control, message = frame[2:6], frame[6:]
        if control[0] & 1:
            if not message and control[:2] == cls.ACKNOWLEDGE:
                return "read", "iec104 acknowledgement"
            if not message and control[0] in cls.CONTROLS and control[1:] == bytes(3):
                return "read", "iec104 link control"
            return "program", f"iec104 control 0x{control[0]:02x}"
        if len(message) < cls.ADDRESSES or message[1] != 1:
            # No request holds more than one point, so this hides something or is broken.
            return "program", "inconsistent iec104 message"
        kind, cause, content = message[0], message[2] & 0x3F, message[cls.ADDRESSES :]
        name = f"iec104 type {kind}"
        expected = (cls.REQUEST,) if kind == cls.READ_POINT else (cls.ACTIVATE, cls.DEACTIVATE)
        if cause not in expected:
            return "program", f"{name} with cause {cause}"
        if cls.READS.get(kind) == len(content):
            if kind == cls.COUNTERS and content[0] & 0xC0:
                return "program", f"{name}, freezes or resets counters"
            return "read", name
        if cls.WRITES.get(kind) == len(content):
            return "write", name
        return "program", name


class Modbus:
    # Requests are independent of each other, so a client that lost its link can carry
    # on over the PLC connection it had.
    resumable = True

    # Coils, discrete inputs, holding and input registers, report server id, read FIFO.
    READS = frozenset({0x01, 0x02, 0x03, 0x04, 0x11, 0x18})
    # Single and multiple coils and registers, mask write, read/write multiple registers.
    WRITES = frozenset({0x05, 0x06, 0x0F, 0x10, 0x16, 0x17})
    ENCAPSULATED, DEVICE_IDENTIFICATION = 0x2B, 0x0E

    @staticmethod
    async def read_frame(reader: asyncio.StreamReader) -> bytes:
        header = await reader.readexactly(6)
        length = int.from_bytes(header[4:6])
        if header[2:4] != b"\x00\x00" or not 2 <= length <= 254:
            raise Malformed("not a Modbus TCP header")
        return header + await reader.readexactly(length)

    @classmethod
    def classify(cls, frame: bytes) -> tuple[str, str]:
        """The action a request needs and a description for the log."""
        function = frame[7]
        name = f"modbus function 0x{function:02x}"
        if function in cls.READS:
            return "read", name
        if function in cls.WRITES:
            return "write", name
        if function == cls.ENCAPSULATED and frame[8:9] == bytes([cls.DEVICE_IDENTIFICATION]):
            return "read", name
        return "program", name


class S7:
    # A new client starts with a COTP handshake, which a PLC refuses on a connection that
    # already had one. So a client that comes back gets a new PLC connection.
    resumable = False

    MAX_FRAME = 8192
    COTP_CONNECT, COTP_DATA = 0xE0, 0xF0
    S7COMM = 0x32
    JOB, USERDATA = 0x01, 0x07
    READS = frozenset({0x04, 0xF0})  # read variable, set up communication
    WRITES = frozenset({0x05})  # write variable
    # Userdata requests by function group and subfunction: read system status list, read clock.
    USERDATA_READS = frozenset({(0x44, 0x01), (0x47, 0x01)})

    @classmethod
    async def read_frame(cls, reader: asyncio.StreamReader) -> bytes:
        header = await reader.readexactly(4)
        length = int.from_bytes(header[2:4])
        if header[0] != 3 or not 7 <= length <= cls.MAX_FRAME:
            raise Malformed("not a TPKT header")
        return header + await reader.readexactly(length - 4)

    @classmethod
    def classify(cls, frame: bytes) -> tuple[str, str]:
        """The action a request needs and a description for the log."""
        header_length, kind = frame[4], frame[5]
        if kind == cls.COTP_CONNECT and header_length == len(frame) - 5:
            return "read", "cotp connect"
        if kind != cls.COTP_DATA or header_length != 2:
            return "program", f"cotp 0x{kind:02x}"
        payload = frame[7:]
        if not frame[6] & 0x80:
            # A request split over several frames could hide its function from us.
            return "program", "fragmented s7 request"
        if not payload:
            return "read", "empty cotp data"
        if payload[0] != cls.S7COMM or len(payload) < 12:
            return "program", f"s7 protocol 0x{payload[0]:02x}"

        kind = payload[1]
        parameter_length, data_length = int.from_bytes(payload[6:8]), int.from_bytes(payload[8:10])
        parameters = payload[10 : 10 + parameter_length]
        if len(payload) != 10 + parameter_length + data_length or not parameters:
            return "program", "inconsistent s7 lengths"
        if kind == cls.JOB:
            name = f"s7 function 0x{parameters[0]:02x}"
            if parameters[0] in cls.READS:
                return "read", name
            if parameters[0] in cls.WRITES:
                return "write", name
            return "program", name
        if kind == cls.USERDATA and parameters[:3] == b"\x00\x01\x12" and len(parameters) >= 7:
            group = (parameters[5], parameters[6])
            name = f"s7 userdata 0x{group[0]:02x}/0x{group[1]:02x}"
            return ("read" if group in cls.USERDATA_READS else "program"), name
        return "program", f"s7 message type 0x{kind:02x}"


PROTOCOLS = {"iec104_rtu": Iec104, "modbus_plc": Modbus, "s7_plc": S7}


def permits(action: str, needed: str) -> bool:
    """A write session may read, and a program session may do anything."""
    return RANK[action] >= RANK[needed]
