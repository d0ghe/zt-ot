"""The firewall rules as text. They need no privileges and run wherever there is a shell."""

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from pdp import models

SCRIPT = Path(__file__).parent.parent / "pep" / "iptables.sh"
WG_EXAMPLE = SCRIPT.with_name("wg0.conf.example")
STATION_1 = {
    "STATION_IF": "eth1",
    "PLCS": "10.10.1.10:2404 10.10.1.11:502 10.10.1.12:2404",
    "FRONT_NET": "10.30.1.0/24",
    "PDP_IP": "10.40.0.5",
    "CLIENT_NETS": "10.40.0.0/24",
    "AGENT_USER": "990",
    "CONDUIT_ENV": "/nonexistent",
}

pytestmark = pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")


def script(*args, **changes):
    env = os.environ | STATION_1 | changes
    return subprocess.run(["sh", str(SCRIPT), *args], env=env, capture_output=True, text=True, timeout=30)


@pytest.fixture(scope="module")
def tables():
    result = script("print")
    assert result.returncode == 0, result.stderr
    v4, v6, _ = result.stdout.split("COMMIT\n")
    return v4.splitlines(), v6.splitlines()


def chain(rules, name):
    return [rule.removeprefix(f"-A {name} ") for rule in rules if rule.startswith(f"-A {name} ")]


def test_only_the_agent_can_reach_only_the_listed_plcs(tables):
    into_the_station = chain(tables[0], "ZT-OUT")
    assert into_the_station == [
        "-o eth1 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
        "-o eth1 -d 10.10.1.10 -p tcp --dport 2404 -m owner --uid-owner 990 -j ACCEPT",
        "-o eth1 -d 10.10.1.11 -p tcp --dport 502 -m owner --uid-owner 990 -j ACCEPT",
        "-o eth1 -d 10.10.1.12 -p tcp --dport 2404 -m owner --uid-owner 990 -j ACCEPT",
        "-o eth1 -j ZT-DROP",
    ]


def test_nothing_is_forwarded(tables):
    for rules in tables:
        assert chain(rules, "ZT-FWD") == [
            "-i wg0 -j ZT-DROP",
            "-o wg0 -j ZT-DROP",
            "-i eth1 -j ZT-DROP",
            "-o eth1 -j ZT-DROP",
        ]


def test_spoofed_tablet_addresses_are_dropped_before_anything_is_accepted(tables):
    rules = chain(tables[0], "ZT-IN")
    assert rules[:3] == [
        "-i lo -j ACCEPT",
        "! -i wg0 -s 10.20.0.0/24 -j ZT-DROP",
        "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
    ]


def test_tunnel_and_station_end_in_a_drop(tables):
    rules = chain(tables[0], "ZT-IN")
    tunnel = [rule for rule in rules if rule.startswith("-i wg0")]
    assert tunnel == [
        "-i wg0 -s 10.20.0.0/24 -p tcp --dport 8443 -j ACCEPT",
        "-i wg0 -s 10.20.0.0/24 -d 10.30.1.0/24 -p tcp -m multiport --dports 502,2404 -j ACCEPT",
        "-i wg0 -j ZT-DROP",
    ]
    assert [rule for rule in rules if rule.startswith("-i eth1")] == ["-i eth1 -j ZT-DROP"]
    assert rules[-1] == "-p tcp -m multiport --dports 502,2404,8443,9443 -j ZT-DROP"
    # Interface drops come before every rule that is not tied to an interface.
    first_open = next(i for i, rule in enumerate(rules) if rule.startswith("-s 10.40.0.0/24"))
    assert rules.index("-i eth1 -j ZT-DROP") < first_open


def test_only_the_pdp_reaches_the_kill_listener(tables):
    kill = [rule for rule in chain(tables[0], "ZT-IN") if "9443" in rule and "ACCEPT" in rule]
    assert kill == ["-s 10.40.0.5 -p tcp --dport 9443 -j ACCEPT"]


def test_ipv6_accepts_nothing(tables):
    assert not [rule for rule in tables[1] if "ACCEPT" in rule]


@pytest.mark.parametrize("missing", ["STATION_IF", "PLCS", "FRONT_NET", "PDP_IP"])
def test_missing_settings_stop_the_script(missing):
    result = script("print", **{missing: ""})
    assert result.returncode != 0
    assert missing in result.stderr
    assert "*filter" not in result.stdout


def test_bad_arguments_stop_the_script():
    assert script("print", PLCS="10.10.1.10").returncode == 2
    assert script().returncode == 2


def test_wireguard_example_matches_the_seed():
    text = WG_EXAMPLE.read_text(encoding="utf-8")
    assets = {asset.id: asset for asset in models.load_seed(models.Asset)}
    held = {str(asset.front_address) for asset in assets.values() if asset.pep_id == "pep-station-1"}
    own, *fronts = re.search(r"^Address = (.+)$", text, re.M)[1].split(", ")
    assert {front.removesuffix("/32") for front in fronts} == held
    assert re.search(r"^AllowedIPs = (.+)$", text, re.M)[1] == f"{assets['tab-s1-01'].address}/32"
