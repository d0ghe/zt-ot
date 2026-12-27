"""What the software on a field tablet does, as a command line.

    tablet login op.lena               log in, report health, get a certificate if there is none
    tablet login op.lena --new-cert    get a new one, for example after a revocation
    tablet open rtu-s1-feeder read     ask for a session, and wait if it needs approval
    tablet read rtu-s1-feeder          read the breaker and the current, or the first word of a PLC
    tablet write rtu-s1-feeder open    open the breaker; for a PLC, a number
    tablet hold rtu-s1-feeder          read once a second, also after a loss of signal
    tablet status                      list the sessions
    tablet close rtu-s1-feeder         end a session

The tablet only talks to the PEP of its station, through the tunnel.
"""

import argparse
import getpass
import json
import os
import socket
import ssl
import struct
import sys
import time
from pathlib import Path

import httpx2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

PEP_URL = "https://10.20.0.1:8443"
CA = Path("/etc/zt-ot/ca.crt")
HOME = Path("/run/tablet")
CERT, KEY, STATE = HOME / "operator.crt", HOME / "operator.key", HOME / "state.json"


class Failed(Exception):
    pass


def load() -> dict:
    return json.loads(STATE.read_text()) if STATE.exists() else {"token": None, "sessions": {}}


def save(state: dict) -> None:
    keep(STATE, json.dumps(state).encode())


def keep(path: Path, data: bytes) -> None:
    HOME.mkdir(mode=0o700, exist_ok=True)
    path.unlink(missing_ok=True)
    with open(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600), "wb") as file:
        file.write(data)


def call(method: str, path: str, token: str | None = None, body: dict | None = None) -> httpx2.Response:
    context = ssl.create_default_context(cafile=CA)
    if CERT.exists():
        context.load_cert_chain(CERT, KEY)
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    try:
        with httpx2.Client(base_url=PEP_URL, verify=context, trust_env=False, timeout=10) as http:
            return http.request(method, path, headers=headers, json=body)
    except httpx2.TransportError as exc:
        raise Failed(f"the PEP does not answer: {exc}") from None


def why(response: httpx2.Response) -> str:
    body = response.json()
    return body.get("reason") or body.get("detail") or f"HTTP {response.status_code}"


def has_certificate(username: str) -> bool:
    if not CERT.exists():
        return False
    cert = x509.load_pem_x509_certificate(CERT.read_bytes())
    ours = cert.subject == x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, username)])
    return ours and cert.not_valid_after_utc.timestamp() > time.time()


def login(username: str, new_cert: bool) -> None:
    password = getpass.getpass("Password: ")
    code = getpass.getpass("Code: ")
    response = call("POST", "/auth/login", body={"username": username, "password": password, "totp": code})
    if response.status_code != 200:
        raise Failed(f"login refused: {why(response)}")
    token = response.json()["token"]
    save(load() | {"token": token})
    print(f"Logged in as {username}.")

    # A real tablet reports what its device management says about it.
    response = call("POST", "/tablet/health", body={"health": "healthy"})
    print("Health reported." if response.status_code == 204 else f"Health report refused: {why(response)}")

    # A new certificate voids the old one, and with it the sessions that are open.
    if has_certificate(username) and not new_cert:
        print("Certificate still valid.")
        return
    key = ec.generate_private_key(ec.SECP256R1())
    csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).sign(key, hashes.SHA256())
    pem = csr.public_bytes(serialization.Encoding.PEM).decode()
    response = call("POST", "/certs", token, {"csr_pem": pem})
    if response.status_code != 201:
        raise Failed(f"no certificate: {why(response)}")
    encoding = (serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    keep(KEY, key.private_bytes(*encoding))
    keep(CERT, response.json()["certificate_pem"].encode())
    print(f"Certificate valid until {time.strftime('%H:%M UTC', time.gmtime(response.json()['not_after']))}.")


def open_session(asset: str, action: str) -> None:
    state = load()
    response = call("POST", "/sessions", state["token"], {"asset_id": asset, "action": action})
    if response.status_code not in (201, 202):
        raise Failed(f"refused: {why(response)}")
    session = response.json()
    state["sessions"][asset] = session
    save(state)
    if session["state"] == "pending_approval":
        print(f"Waiting for approval, {session['approval_expires_in_s']} s left.", flush=True)
    while session["state"] == "pending_approval":
        time.sleep(1)
        session = call("GET", f"/sessions/{session['session_id']}").json()
    if session["state"] != "active":
        raise Failed(f"refused: {session.get('reason')}")
    state["sessions"][asset] = session
    save(state)
    print(f"Open: {session['host']}:{session['port']}, at most {session['expires_in_s']} s.")


def session_for(asset: str) -> dict:
    session = load()["sessions"].get(asset)
    if session is None or "host" not in session:
        raise Failed(f"open a session first: tablet open {asset} read")
    return session


# PLC protocols, as far as one word or one breaker needs them


def receive(connection: socket.socket, length: int) -> bytes:
    data = b""
    while len(data) < length:
        part = connection.recv(length - len(data))
        if not part:
            raise Failed("the connection was cut")
        data += part
    return data


class Link:
    def read(self) -> int:
        raise NotImplementedError

    def show(self) -> str:
        return str(self.read())


class Iec104Link(Link):
    """The control centre's side of IEC 104, for an RTU with one breaker: 1 closed, 0 open."""

    POSITION, CURRENT, COMMAND = 1, 2, 101
    CONFIRMED, ENDED = 7, 10
    START, STARTED, TEST, TESTED = (bytes([0x68, 4, control, 0, 0, 0]) for control in (0x07, 0x0B, 0x43, 0x83))

    def __init__(self, connection: socket.socket) -> None:
        self.connection = connection
        self.sent = self.received = 0
        self.connection.sendall(self.START)
        if self.frame() != self.STARTED:
            raise Failed("the RTU does not start")

    def frame(self) -> bytes:
        header = receive(self.connection, 2)
        return header + receive(self.connection, header[1])

    def ask(self, kind: int, point: int, content: bytes, until: int) -> dict[int, bytes]:
        """Send one request and return what the RTU says of its points up to the given cause.
        Each request also acknowledges all answers to the one before. That is soon enough: an RTU
        waits for it after twelve messages, and no request here has more than four answers."""
        message = bytes([kind, 1, 6, 0, 1, 0]) + point.to_bytes(3, "little") + content
        counts = struct.pack("<HH", self.sent << 1, self.received << 1)
        self.connection.sendall(bytes([0x68, 4 + len(message)]) + counts + message)
        self.sent += 1
        points = {}
        while True:
            frame = self.frame()
            if frame == self.TEST:
                self.connection.sendall(self.TESTED)
            if frame[2] & 1:
                continue
            self.received += 1
            answer = frame[6:]
            if answer[0] != kind:
                points[int.from_bytes(answer[6:9], "little")] = answer[9:]
            elif answer[2] & 0x40:
                raise Failed(f"the RTU refused, cause {answer[2] & 0x3F}")
            elif answer[2] & 0x3F == until:
                return points

    def points(self) -> dict[int, bytes]:
        return self.ask(100, 0, b"\x14", self.ENDED)

    def read(self) -> int:
        return int(self.points()[self.POSITION][0] & 3 == 2)

    def show(self) -> str:
        points = self.points()
        position = "closed" if points[self.POSITION][0] & 3 == 2 else "open"
        return f"breaker {position}, {struct.unpack('<f', points[self.CURRENT][:4])[0]:.0f} A"

    def write(self, value: int) -> None:
        if value not in (0, 1):
            raise Failed("a breaker can be open or closed")
        self.ask(46, self.COMMAND, bytes([0x80 | value + 1]), self.CONFIRMED)  # select
        self.ask(46, self.COMMAND, bytes([value + 1]), self.ENDED)  # execute


class ModbusLink(Link):
    def __init__(self, connection: socket.socket) -> None:
        self.connection = connection

    def ask(self, request: bytes) -> bytes:
        self.connection.sendall(b"\x00\x01\x00\x00" + (len(request) + 1).to_bytes(2) + b"\x01" + request)
        header = receive(self.connection, 6)
        answer = receive(self.connection, int.from_bytes(header[4:6]))
        if answer[1] & 0x80:
            raise Failed(f"the PLC answered with error {answer[2]}")
        return answer[2:]

    def read(self) -> int:
        return int.from_bytes(self.ask(bytes.fromhex("0300000001"))[1:3])

    def write(self, value: int) -> None:
        self.ask(bytes.fromhex("060000") + value.to_bytes(2))


class S7Link(Link):
    ITEM = bytes.fromhex("120a10020002000184000000")  # two bytes of data block 1

    def __init__(self, connection: socket.socket) -> None:
        self.connection = connection
        self.exchange(bytes.fromhex("11e00000000100c0010ac1020100c2020101"))
        self.job(bytes.fromhex("f0000001000101e0"))

    def exchange(self, cotp: bytes) -> bytes:
        self.connection.sendall(b"\x03\x00" + (4 + len(cotp)).to_bytes(2) + cotp)
        return receive(self.connection, int.from_bytes(receive(self.connection, 4)[2:4]) - 4)

    def job(self, parameters: bytes, data: bytes = b"") -> bytes:
        lengths = len(parameters).to_bytes(2) + len(data).to_bytes(2)
        answer = self.exchange(b"\x02\xf0\x80\x32\x01\x00\x00\x00\x01" + lengths + parameters + data)[3:]
        if answer[10:12] != b"\x00\x00":
            raise Failed(f"the PLC answered with error {answer[10:12].hex()}")
        return answer[12 + int.from_bytes(answer[6:8]) :]

    def read(self) -> int:
        return int.from_bytes(self.job(b"\x04\x01" + self.ITEM)[4:6])

    def write(self, value: int) -> None:
        self.job(b"\x05\x01" + self.ITEM, b"\x00\x04\x00\x10" + value.to_bytes(2))


def link(asset: str) -> Link:
    session = session_for(asset)
    try:
        connection = socket.create_connection((session["host"], session["port"]), 5)
        return {102: S7Link, 502: ModbusLink, 2404: Iec104Link}[session["port"]](connection)
    except OSError as exc:
        raise Failed(f"no connection: {exc}") from None


def hold(asset: str) -> None:
    """Goes on after a loss of signal: the PEP has kept the session and takes us back."""
    while True:
        try:
            plc = link(asset)
            while True:
                print(time.strftime("%H:%M:%S"), plc.show(), flush=True)
                time.sleep(1)
        except (Failed, OSError) as exc:
            print(time.strftime("%H:%M:%S"), exc, flush=True)
        if (reason := ended(asset)) is not None:
            raise Failed(f"session ended: {reason}")
        time.sleep(1)


def ended(asset: str) -> str | None:
    """Why the session is over, or None if it is not or the PEP cannot be asked."""
    try:
        response = call("GET", f"/sessions/{session_for(asset)['session_id']}")
    except Failed:
        return None
    return None if response.json().get("state") == "active" else why(response)


def value(text: str) -> int:
    positions = {"open": 0, "closed": 1}
    return positions[text] if text in positions else int(text)


def write(asset: str, value: int) -> None:
    link(asset).write(value)
    print("Written.")


def status() -> None:
    for asset, session in load()["sessions"].items():
        response = call("GET", f"/sessions/{session['session_id']}")
        now = response.json()
        text = now["state"] if response.status_code == 200 else why(response)
        if text == "active":
            text += f", decided again in {now['ttl_s']} s, ends in {now['expires_in_s']} s"
        elif now.get("reason"):
            text += f": {now['reason']}"
        print(f"{asset}: {text}")


def close(asset: str) -> None:
    state = load()
    session = state["sessions"].pop(asset, None)
    if session is None:
        raise Failed("there is no such session")
    response = call("DELETE", f"/sessions/{session['session_id']}")
    save(state)
    print("Closed." if response.status_code == 204 else f"Already over: {why(response)}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="tablet")
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("login")
    command.add_argument("username")
    command.add_argument("--new-cert", action="store_true")
    command = commands.add_parser("open")
    command.add_argument("asset")
    command.add_argument("action", choices=("read", "write", "program"))
    for name in ("read", "hold", "close"):
        commands.add_parser(name).add_argument("asset")
    command = commands.add_parser("write")
    command.add_argument("asset")
    command.add_argument("value", type=value, help="open or closed for a breaker, else a number")
    commands.add_parser("status")
    args = parser.parse_args(argv)
    try:
        match args.command:
            case "login":
                login(args.username, args.new_cert)
            case "open":
                open_session(args.asset, args.action)
            case "read":
                print(link(args.asset).show())
            case "write":
                write(args.asset, args.value)
            case "hold":
                hold(args.asset)
            case "status":
                status()
            case "close":
                close(args.asset)
    except (Failed, OSError) as exc:
        print(exc, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
