"""What the post-quantum key exchange costs.

    python -m tls.measure memory
    python -m tls.measure network pep-to-pdp
    python -m tls.measure network tablet-to-pep

memory      both ends in one process: exact bytes on the wire and processor time, no network
network     full handshakes with a running server of the lab, from the container that is its
            client in real life, with that client's own certificate where it has one

Both compare X25519 with X25519MLKEM768. The choice belongs to a process, so each is measured
in a process of its own, and they take turns, so that whatever else the machine does meanwhile
hits both. The server has to accept both for the network measurement:

    ZT_TLS_GROUPS=X25519MLKEM768:X25519 docker compose up -d
"""

import argparse
import datetime
import json
import os
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import tls

GROUPS = ("X25519", "X25519MLKEM768")
CONFIG = Path(__file__).with_name("openssl.cnf")
# host, port, name to check, own certificate
PATHS = {
    "pep-to-pdp": ("pdp", 8443, "pdp", ("/etc/zt-ot/tls.crt", "/etc/zt-ot/tls.key")),
    "tablet-to-pep": ("10.20.0.1", 8443, "10.20.0.1", ("/run/tablet/operator.crt", "/run/tablet/operator.key")),
}
CA = "/etc/zt-ot/ca.crt"


def make_pki(directory: Path) -> tuple[str, str]:
    """A CA and one certificate for both ends, P-256 like the real ones."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    now = datetime.datetime.now(datetime.UTC)
    ca_key, key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "measurement CA")])

    def certificate(name: x509.Name, public_key, ca: bool) -> bytes:
        return (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(ca_name)
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("pdp")]), critical=False)
            .sign(ca_key, hashes.SHA256())
            .public_bytes(serialization.Encoding.PEM)
        )

    ca_file, own_file = directory / "ca.crt", directory / "both.pem"
    ca_file.write_bytes(certificate(ca_name, ca_key.public_key(), True))
    own_file.write_bytes(
        certificate(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pdp")]), key.public_key(), False)
        + key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    return str(ca_file), str(own_file)


def memory_handshakes(ca: str, own: str, count: int) -> dict:
    """Mutual TLS between two ends that hand each other their bytes."""
    contexts = []
    for side in (ssl.PROTOCOL_TLS_CLIENT, ssl.PROTOCOL_TLS_SERVER):
        context = ssl.SSLContext(side)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(ca)
        context.load_cert_chain(own)
        contexts.append(context)
    contexts[1].num_tickets = 0  # not part of the handshake

    times, sent, group = [], {}, ""
    for _ in range(count):
        to_server, to_client = ssl.MemoryBIO(), ssl.MemoryBIO()
        ends = {
            "client": (contexts[0].wrap_bio(to_client, to_server, server_hostname="pdp"), to_server),
            "server": (contexts[1].wrap_bio(to_server, to_client, server_side=True), to_client),
        }
        sent, waiting = {"client": 0, "server": 0}, set(ends)
        started = time.process_time_ns()
        while waiting:
            for name, (end, out) in ends.items():
                before = out.pending
                try:
                    end.do_handshake()
                    waiting.discard(name)
                except ssl.SSLWantReadError:
                    pass
                if name == "server" and not sent["server"] and out.pending:
                    first = out.read()  # to look at it, and then put it back
                    group = tls.agreed(first)
                    out.write(first)
                sent[name] += out.pending - before
        times.append((time.process_time_ns() - started) / 1e6)
    return {"group": group, "ms": times, "client_bytes": sent["client"], "server_bytes": sent["server"]}


def network_handshakes(path: str, count: int) -> dict:
    """The TLS part of each connection, from our first byte until our last one is out."""
    host, port, name, (cert, key) = PATHS[path]
    context = ssl.create_default_context(cafile=CA)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    if Path(cert).exists():
        context.load_cert_chain(cert, key)
    times, received, sent, group = [], 0, 0, ""
    for _ in range(count):
        with socket.create_connection((host, port), 5) as connection:
            connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
            client = context.wrap_bio(incoming, outgoing, server_hostname=name)
            sent, answer = 0, b""
            started = time.perf_counter_ns()
            while True:
                try:
                    client.do_handshake()
                    done = True
                except ssl.SSLWantReadError:
                    done = False
                if data := outgoing.read():
                    sent += len(data)
                    connection.sendall(data)
                if done:
                    break
                data = connection.recv(65536)
                if not data:
                    raise ConnectionError("the server hung up")
                answer += data
                incoming.write(data)
            times.append((time.perf_counter_ns() - started) / 1e6)
            received, group = len(answer), tls.agreed(answer)
            # A whole request, so that the server does not log a broken connection.
            client.write(b"GET / HTTP/1.1\r\nHost: measure\r\nConnection: close\r\n\r\n")
            connection.sendall(outgoing.read())
            connection.recv(65536)
    return {"group": group, "ms": times, "client_bytes": sent, "server_bytes": received}


def in_a_process(group: str, *args: str) -> dict:
    env = os.environ | {"OPENSSL_CONF": str(CONFIG), "ZT_TLS_GROUPS": group}
    command = [sys.executable, "-m", "tls.measure", "--child", *args]
    result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=120)
    if result.returncode != 0:
        raise SystemExit(f"{group}: {result.stderr.strip().splitlines()[-1]}")
    return json.loads(result.stdout)


def compare(rounds: int, count: int, *args: str) -> dict:
    results: dict[str, dict] = {}
    for _ in range(rounds):
        for group in GROUPS:
            part = in_a_process(group, *args, str(count))
            if part["group"].lower() != group.lower():
                raise SystemExit(f"asked for {group}, the server settled on {part['group']}")
            part["ms"] = part["ms"][5:]  # the first few warm up caches
            if group in results:
                results[group]["ms"] += part["ms"]
            else:
                results[group] = part
    return results


def render(results: dict[str, dict]) -> str:
    lines = [f"{'':<18}{'handshakes':>11}{'median ms':>11}{'p95 ms':>9}{'client sends':>14}{'server sends':>14}"]
    for group, result in results.items():
        times = result["ms"]
        lines.append(
            f"{group:<18}{len(times):>11}{statistics.median(times):>11.3f}"
            f"{statistics.quantiles(times, n=20)[-1]:>9.3f}"
            f"{result['client_bytes']:>12} B{result['server_bytes']:>12} B"
        )
    old, new = (results[group] for group in GROUPS)
    lines.append(
        f"{'difference':<18}{'':>11}{statistics.median(new['ms']) - statistics.median(old['ms']):>+11.3f}{'':>9}"
        f"{new['client_bytes'] - old['client_bytes']:>+12} B{new['server_bytes'] - old['server_bytes']:>+12} B"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tls.measure")
    parser.add_argument("--child", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--rounds", type=int, default=10)
    parser.add_argument("--count", type=int, default=55, help="handshakes per round and group")
    parser.add_argument("what", choices=("memory", "network"))
    parser.add_argument("args", nargs="*")
    args = parser.parse_args(argv)

    if args.child:
        run = memory_handshakes if args.what == "memory" else network_handshakes
        print(json.dumps(run(*args.args[:-1], int(args.args[-1]))))
        return 0
    if args.what == "network":
        if len(args.args) != 1 or args.args[0] not in PATHS:
            parser.error(f"which path? {', '.join(PATHS)}")
        print(render(compare(args.rounds, args.count, "network", args.args[0])))
        return 0
    with tempfile.TemporaryDirectory() as directory:
        print(render(compare(args.rounds, args.count, "memory", *make_pki(Path(directory)))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
