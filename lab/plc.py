"""A controller as stations have them: it does whatever arrives on its port.

    python -m lab.plc iec104
    python -m lab.plc modbus
    python -m lab.plc s7

With Modbus and S7 it is a PLC that knows ten 16-bit words, as holding registers or in data
block 1, and how to read and write them. With IEC 104 it is the RTU of a feeder: it has a
circuit breaker and measures the current behind it. There is no login and no encryption, and the only log is
the line printed here for each write. Every write appears to come from the PEP, which is
why the real log is the PDP's.
"""

import asyncio
import struct
import sys
import time

PORTS = {"iec104": 2404, "modbus": 502, "s7": 102}
WORDS = 10


class Memory:
    def __init__(self) -> None:
        self.data = bytearray(2 * WORDS)
        self.data[0:2] = (1200).to_bytes(2)  # something to read

    def fits(self, offset: int, length: int) -> bool:
        return length > 0 and offset + length <= len(self.data)

    def write(self, offset: int, data: bytes, peer: str) -> None:
        self.data[offset : offset + len(data)] = data
        print(f"{peer} wrote {data.hex(' ')} at byte {offset}")


def modbus_answer(request: bytes, memory: Memory, peer: str) -> bytes:
    """request and answer without the length header."""
    unit, function, body = request[0], request[1], request[2:]

    def answer(data: bytes, code: int = function) -> bytes:
        return bytes([unit, code]) + data

    def error(code: int) -> bytes:
        return answer(bytes([code]), function | 0x80)

    offset, count = 2 * int.from_bytes(body[0:2]), int.from_bytes(body[2:4])
    if function == 0x03:
        if not memory.fits(offset, 2 * count):
            return error(2)
        data = memory.data[offset : offset + 2 * count]
        return answer(bytes([len(data)]) + data)
    if function == 0x06:
        if len(body) != 4 or not memory.fits(offset, 2):
            return error(2)
        memory.write(offset, body[2:4], peer)
        return answer(body)
    return error(1)


async def serve_modbus(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, memory: Memory, peer: str) -> None:
    while True:
        header = await reader.readexactly(6)
        request = await reader.readexactly(int.from_bytes(header[4:6]))
        answer = modbus_answer(request, memory, peer)
        writer.write(header[:4] + len(answer).to_bytes(2) + answer)
        await writer.drain()


def s7_answer(payload: bytes, memory: Memory, peer: str) -> bytes:
    """Answer to one S7 job: set up communication, or read or write one item."""
    reference, parameter_length = payload[4:6], int.from_bytes(payload[6:8])
    parameters, data = payload[10 : 10 + parameter_length], payload[10 + parameter_length :]

    def answer(parameters: bytes, data: bytes = b"", error: bytes = b"\x00\x00") -> bytes:
        lengths = len(parameters).to_bytes(2) + len(data).to_bytes(2)
        return b"\x32\x03\x00\x00" + reference + lengths + error + parameters + data

    function = parameters[0]
    if function == 0xF0:
        return answer(parameters)
    item = parameters[2:14]
    in_block_1 = len(item) == 12 and item[3] == 2 and item[6:8] == b"\x00\x01" and item[8] == 0x84
    if function not in (0x04, 0x05) or not in_block_1:
        return answer(parameters[:1], error=b"\x81\x04")
    length, offset = int.from_bytes(item[4:6]), int.from_bytes(item[9:12]) // 8
    if not memory.fits(offset, length):
        return answer(parameters[:2], b"\x05\x00\x00\x00")
    if function == 0x05:
        memory.write(offset, data[4 : 4 + length], peer)
        return answer(parameters[:2], b"\xff")
    value = bytes(memory.data[offset : offset + length])
    return answer(parameters[:2], b"\xff\x04" + (8 * length).to_bytes(2) + value)


async def serve_s7(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, memory: Memory, peer: str) -> None:
    while True:
        header = await reader.readexactly(4)
        cotp = await reader.readexactly(int.from_bytes(header[2:4]) - 4)
        if cotp[1] == 0xE0:
            answer = bytes([cotp[0], 0xD0]) + cotp[4:6] + b"\x00\x01" + cotp[6:]
        else:
            answer = cotp[:3] + s7_answer(cotp[3:], memory, peer)
        writer.write(b"\x03\x00" + (4 + len(answer)).to_bytes(2) + answer)
        await writer.drain()


class Feeder:
    """An outgoing 20 kV line. With its breaker open, everybody behind it is in the dark."""

    def __init__(self) -> None:
        self.closed = True

    @property
    def current(self) -> float:
        return 212.0 if self.closed else 0.0

    def switch(self, closed: bool, peer: str) -> None:
        self.closed = closed
        print(f"{peer} wrote breaker {'closed' if closed else 'open'}, {self.current:.0f} A")


class Rtu:
    """The answers of one IEC 104 connection. A breaker is switched in two steps, as is usual:
    select it, then execute the same command within ten seconds."""

    STATION = 1
    POSITION, CURRENT, COMMAND = 1, 2, 101  # addresses of the points
    OPEN, CLOSED = 1, 2
    SELECT_S = 10
    # Causes of transmission.
    ACTIVATE, CONFIRM, DEACTIVATE, DEACTIVATED, END, REMOTE, ASKED = 6, 7, 8, 9, 10, 11, 20
    UNKNOWN_TYPE, UNKNOWN_STATION, UNKNOWN_POINT = 44, 46, 47
    REFUSED = 0x40

    def __init__(self, feeder: Feeder, peer: str) -> None:
        self.feeder, self.peer = feeder, peer
        self.selected: tuple[int, float] | None = None

    def message(self, kind: int, cause: int, point: int, content: bytes) -> bytes:
        return bytes([kind, 1, cause, 0]) + struct.pack("<H", self.STATION) + point.to_bytes(3, "little") + content

    def position(self, cause: int) -> bytes:
        return self.message(3, cause, self.POSITION, bytes([self.CLOSED if self.feeder.closed else self.OPEN]))

    def answers(self, request: bytes) -> list[bytes]:
        def same(cause: int) -> bytes:
            """Requests are confirmed, ended and refused with a copy of themselves."""
            return request[:2] + bytes([cause]) + request[3:]

        kind, cause, station = request[0], request[2] & 0x3F, int.from_bytes(request[4:6], "little")
        point, content = int.from_bytes(request[6:9], "little"), request[9:]
        if station not in (self.STATION, 0xFFFF):
            return [same(self.UNKNOWN_STATION | self.REFUSED)]
        if kind == 100 and cause == self.ACTIVATE:
            current = self.message(13, self.ASKED, self.CURRENT, struct.pack("<fB", self.feeder.current, 0))
            return [same(self.CONFIRM), self.position(self.ASKED), current, same(self.END)]
        if kind != 46:
            return [same(self.UNKNOWN_TYPE | self.REFUSED)]
        if point != self.COMMAND:
            return [same(self.UNKNOWN_POINT | self.REFUSED)]
        return self.switch(content[0], cause, same)

    def switch(self, command: int, cause: int, same) -> list[bytes]:
        selected, self.selected = self.selected, None
        wanted, select = command & 0x03, command & 0x80
        if cause == self.DEACTIVATE:
            return [same(self.DEACTIVATED)]
        if cause != self.ACTIVATE or wanted not in (self.OPEN, self.CLOSED):
            return [same(self.CONFIRM | self.REFUSED)]
        if select:
            self.selected = (wanted, time.monotonic() + self.SELECT_S)
            return [same(self.CONFIRM)]
        if selected is None or selected[0] != wanted or time.monotonic() > selected[1]:
            return [same(self.CONFIRM | self.REFUSED)]
        self.feeder.switch(wanted == self.CLOSED, self.peer)
        return [same(self.CONFIRM), self.position(self.REMOTE), same(self.END)]


async def serve_iec104(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, feeder: Feeder, peer: str) -> None:
    rtu = Rtu(feeder, peer)
    started, received, sent = False, 0, 0
    while True:
        header = await reader.readexactly(2)
        frame = await reader.readexactly(header[1])
        if frame[0] & 3 == 3:
            # Start, stop, test. The confirmation is the next bit up.
            started = {0x07: True, 0x13: False}.get(frame[0], started)
            if frame[0] in (0x07, 0x13, 0x43):
                writer.write(b"\x68\x04" + bytes([(frame[0] & 0xFC) << 1 | 3, 0, 0, 0]))
        elif not frame[0] & 1:
            if not started or int.from_bytes(frame[0:2], "little") >> 1 != received:
                return  # the standard says to hang up when the count is off
            received = (received + 1) % 0x8000
            for answer in rtu.answers(frame[4:]):
                writer.write(bytes([0x68, 4 + len(answer)]) + struct.pack("<HH", sent << 1, received << 1) + answer)
                sent = (sent + 1) % 0x8000
        await writer.drain()


# What answers on the port, and what it keeps.
DEVICES = {"iec104": (serve_iec104, Feeder), "modbus": (serve_modbus, Memory), "s7": (serve_s7, Memory)}


async def main(protocol: str) -> None:
    serve, state = DEVICES[protocol]
    memory = state()

    async def accept(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")[0]
        print(f"{peer} connected")
        try:
            await serve(reader, writer, memory, peer)
        except (asyncio.IncompleteReadError, ConnectionError, IndexError):
            print(f"{peer} disconnected")
        finally:
            writer.close()

    server = await asyncio.start_server(accept, "0.0.0.0", PORTS[protocol])
    await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1]))
