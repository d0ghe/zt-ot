"""Phase 9: the key exchange is the one that was asked for, or nothing starts."""

import os
import ssl
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest
from conftest import JWT_SECRET

import tls
from lab import setup
from pdp import main
from pep import agent
from tls import measure

ROOT = Path(__file__).parent.parent
HYBRID = "X25519MLKEM768"
needs_ml_kem = pytest.mark.skipif(ssl.OPENSSL_VERSION_INFO < (3, 5), reason="needs OpenSSL 3.5")


def python(code, groups, config=measure.CONFIG, stdin=b""):
    """Run code in a process of its own, since the key exchange belongs to the process."""
    env = os.environ | {"OPENSSL_CONF": str(config), "ZT_TLS_GROUPS": groups}
    return subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env, input=stdin, capture_output=True, timeout=30)


REQUIRE = "import os, tls; print(*tls.require(os.environ['ZT_TLS_GROUPS']))"


def test_the_configuration_decides_what_is_offered():
    assert python(REQUIRE, "X25519").stdout.split() == [b"x25519"]
    assert python(REQUIRE, "secp256r1:X25519").stdout.split() == [b"secp256r1", b"x25519"]


@pytest.mark.parametrize(
    ("groups", "config"),
    [("X25519", "no-such-file.cnf"), ("X25519MLKEM76", measure.CONFIG)],
    ids=["file missing", "name misspelt"],
)
def test_what_openssl_ignores_does_not_go_unnoticed(groups, config):
    result = python(REQUIRE, groups, config)
    assert result.returncode != 0
    assert b"ZT_TLS_GROUPS" in result.stderr


def test_nothing_asked_nothing_checked():
    assert "x25519" in tls.require("")


def test_pdp_and_pep_do_not_start_with_another_key_exchange(tmp_path, ca, operator_ca):
    cert, key = map(str, ca.issue("pdp"))
    settings = main.Settings(jwt_secret=JWT_SECRET, db_path=str(tmp_path / "ztot.db"), tls_groups="secp521r1",
                             tls_cert=cert, tls_key=key, tls_ca=str(ca.path),
                             operator_ca_cert=str(operator_ca[0]), operator_ca_key=str(operator_ca[1]))  # fmt: skip
    app = main.create_app(settings)
    with pytest.raises(ValueError, match="ZT_TLS_GROUPS asks for secp521r1"):
        main.server_config(settings, app)
    assert main.server_config(replace(settings, tls_groups=""), app)

    pep = agent.Settings(pep_id="pep-station-1", pdp_url="https://127.0.0.1:1", tls_cert=cert, tls_key=key,
                         tls_ca=str(ca.path), operator_ca=str(operator_ca[0]), tls_groups="secp521r1",
                         source_zones=agent.parse_zones("10.20.0.0/24=field"))  # fmt: skip
    with pytest.raises(ValueError, match="ZT_TLS_GROUPS asks for secp521r1"):
        agent.asyncio.run(agent.run(pep))


SERVER = """
import ssl, sys, tls
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain({own!r})
incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
incoming.write(sys.stdin.buffer.read())
try:
    context.wrap_bio(incoming, outgoing, server_side=True).do_handshake()
except ssl.SSLWantReadError:
    print(tls.agreed(outgoing.read()))
except ssl.SSLError as exc:
    print("refused", exc.reason)
"""


@needs_ml_kem
def test_a_hybrid_server_refuses_a_classical_client(tmp_path):
    _, own = measure.make_pki(tmp_path)
    hello = "import sys, tls; sys.stdout.buffer.write(tls.client_hello())"
    answers = {}
    for groups in (HYBRID, "X25519"):
        first = python(hello, groups).stdout
        answers[groups] = python(SERVER.format(own=own), HYBRID, stdin=first).stdout.decode().split()
    assert answers[HYBRID] == [HYBRID]
    assert answers["X25519"][0] == "refused"


@needs_ml_kem
def test_the_cost_is_two_keys_of_known_size(tmp_path):
    results = measure.compare(1, 8, "memory", *measure.make_pki(tmp_path))
    old, new = results["X25519"], results[HYBRID]
    # FIPS 203: a key of 1184 bytes one way, a ciphertext of 1088 the other. Signatures and
    # an extension that is no longer needed move the sums by a few bytes.
    assert new["client_bytes"] - old["client_bytes"] == pytest.approx(1184, abs=20)
    assert new["server_bytes"] - old["server_bytes"] == pytest.approx(1088, abs=20)


def test_the_tunnel_has_a_shared_key_on_both_ends(tmp_path, monkeypatch):
    monkeypatch.setattr(setup.os, "chown", lambda *_: None, raising=False)
    pep, tablet = tmp_path / "pep-station-1", tmp_path / "tab-s1-01"
    pep.mkdir(), tablet.mkdir()

    def build():
        setup.tunnel(pep, tablet, "192.0.2.11", "10.20.0.11", ["10.30.1.10"])
        return (pep / "wg0.psk").read_text()

    shared = build()
    assert len(setup.base64.b64decode(shared)) == 32
    assert (tablet / "wg0.psk").read_text() == shared
    for end in (pep, tablet):
        config = (end / "wg0.conf").read_text()
        peer = config.partition("PublicKey = ")[2].split()[0]
        assert f"peer {peer} preshared-key /etc/zt-ot/%i.psk" in config
        assert shared.strip() not in config
    assert build() == shared, "what exists is kept"
    # A tunnel from before there was a shared key is made anew, on both ends.
    (tablet / "wg0.psk").chmod(0o600)
    (tablet / "wg0.psk").unlink()
    if os.name == "nt":
        for file in (*pep.iterdir(), *tablet.iterdir()):
            file.chmod(0o600)  # Windows does not delete read-only files
    assert build() != shared
    assert (tablet / "wg0.psk").read_text() == (pep / "wg0.psk").read_text()
