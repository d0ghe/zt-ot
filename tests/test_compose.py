"""docker-compose.yml repeats addresses that the seed data has as well. They must agree."""

import json
import re
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

import pytest
import yaml

from pdp import models

ROOT = Path(__file__).parent.parent
COMPOSE = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
SERVICES = COMPOSE["services"]
ASSETS = {asset.id: asset for asset in models.load_seed(models.Asset)}
PLCS = [asset for asset in ASSETS.values() if asset.asset_class in models.PLC_CLASSES]
TABLETS = [asset for asset in ASSETS.values() if asset.asset_class == "field_tablet"]
PEPS = sorted({plc.pep_id for plc in PLCS})
# The detection and test-traffic services (profiles ids / attack). They are not assets, so the
# asset-shaped invariants below treat them on their own terms.
LAB_IDS = {"suricata", "attacker", "correlator"}


def address(service, network):
    return IPv4Address(SERVICES[service]["networks"][network]["ipv4_address"])


def test_there_is_a_service_for_every_asset_and_pep():
    assert SERVICES.keys() == ASSETS.keys() | set(PEPS) | {"pdp", "setup"} | LAB_IDS


@pytest.mark.parametrize("plc", PLCS, ids=lambda plc: plc.id)
def test_simulated_plcs_are_what_the_seed_says(plc):
    service = SERVICES[plc.id]
    assert list(service["networks"]) == [plc.zone], "a PLC is in its station and nowhere else"
    assert address(plc.id, plc.zone) == plc.address
    assert service["command"][-1] == {"iec104_rtu": "iec104", "modbus_plc": "modbus", "s7_plc": "s7"}[plc.asset_class]


@pytest.mark.parametrize("pep_id", PEPS)
def test_conduits_match_the_plcs_behind_them(pep_id):
    environment = SERVICES[pep_id]["environment"]
    behind = [plc for plc in PLCS if plc.pep_id == pep_id]
    station = behind[0].zone
    assert environment["ZT_PEP_ID"] == pep_id
    assert set(environment["PLCS"].split()) == {f"{plc.address}:{plc.port}" for plc in behind}
    assert all(plc.front_address in IPv4Network(environment["FRONT_NET"]) for plc in behind)
    assert address(pep_id, station) in IPv4Network(environment["STATION_NET"])
    assert environment["PDP_IP"] == str(address("pdp", "control"))
    assert set(SERVICES[pep_id]["networks"]) == {"field", "control", station}


def test_tablets_and_tunnels():
    endpoints = json.loads(SERVICES["setup"]["environment"]["LAB_PEPS"])
    assert endpoints == {pep_id: str(address(pep_id, "field")) for pep_id in PEPS}
    zones = [part.split("=") for part in COMPOSE["x-pep-environment"]["ZT_SOURCE_ZONES"].split(",")]
    for tablet in TABLETS:
        assert list(SERVICES[tablet.id]["networks"]) == ["field"], "a tablet has no way around the tunnel"
        assert [name for network, name in zones if tablet.address in IPv4Network(network)] == ["field"]


def test_only_the_pdp_can_be_reached_from_outside_and_only_from_this_machine():
    published = {name: service["ports"] for name, service in SERVICES.items() if "ports" in service}
    assert list(published) == ["pdp"]
    assert all(port.startswith("127.0.0.1:") for port in published["pdp"])
    assert [name for name, network in COMPOSE["networks"].items() if not (network or {}).get("internal")] == ["office"]
    assert [name for name, service in SERVICES.items() if "office" in service.get("networks", {})] == ["pdp"]


def test_nobody_gets_the_keys_of_someone_else():
    for name, service in SERVICES.items():
        if name == "setup":
            continue  # setup generates every secret, so it alone writes them all
        volumes = service.get("volumes", [])
        # The core services mount only their own secrets and data. The IDS services mount
        # shared, non-secret volumes (the sensor's logs, the PDP database read-only).
        if name not in LAB_IDS:
            mounted = {volume.split(":")[0] for volume in volumes}
            assert mounted <= {f"{name}-secrets", f"{name}-data"}
        # Whoever mounts a secrets volume, it is their own and read-only.
        for volume in volumes:
            if "secrets" in volume:
                assert volume.split(":")[0] == f"{name}-secrets"
                assert volume.endswith(":ro")


@pytest.mark.parametrize("name", sorted(SERVICES.keys() - {"setup", "suricata"}))
def test_containers_have_no_rights_they_do_not_need(name):
    # The sensor is the one exception (it needs to tap the wire); it is checked on its own below.
    service = SERVICES[name]
    assert service["cap_drop"] == ["ALL"] and service["read_only"]
    assert service["security_opt"] == ["no-new-privileges:true"]
    allowed = {"NET_ADMIN", "SETGID", "SETPCAP", "SETUID"} if name in PEPS else set()
    if name in {tablet.id for tablet in TABLETS}:
        allowed = {"NET_ADMIN"}
    assert set(service.get("cap_add", [])) == allowed


def test_the_sensor_taps_the_wire_with_only_the_rights_it_needs():
    sensor = SERVICES["suricata"]
    assert sensor["network_mode"] == "host"  # it sees the station bridges
    assert set(sensor["cap_add"]) == {"NET_ADMIN", "NET_RAW", "SYS_NICE"}
    assert "privileged" not in sensor
    for volume in sensor["volumes"]:
        assert "secret" not in volume
    assert any("zt-ot.rules" in v and v.endswith(":ro") for v in sensor["volumes"])  # rules read-only


def test_the_correlator_cannot_change_what_it_reads():
    volumes = SERVICES["correlator"]["volumes"]
    assert "pdp-data:/data:ro" in volumes  # the PDP log is read-only to the correlator
    assert all(volume.endswith(":ro") for volume in volumes)
    # Without any capability it can only open the database as the user that owns it.
    uid = re.search(r"--uid (\d+)", (ROOT / "pdp/Dockerfile").read_text(encoding="utf-8"))[1]
    assert SERVICES["correlator"]["user"] == uid
    assert SERVICES["correlator"]["network_mode"] == "none"


@pytest.mark.parametrize("part", ["pdp", "pep", "lab"])
def test_every_image_agrees_keys_post_quantum(part):
    dockerfile = (ROOT / part / "Dockerfile").read_text(encoding="utf-8")
    assert "\nCOPY tls tls\n" in dockerfile
    assert "\nENV OPENSSL_CONF=/opt/zt-ot/tls/openssl.cnf ZT_TLS_GROUPS=X25519MLKEM768\n" in dockerfile


def test_the_servers_accept_nothing_else_unless_told_to():
    for name in ("pdp", *PEPS):
        assert SERVICES[name]["environment"]["ZT_TLS_GROUPS"] == "${ZT_TLS_GROUPS:-X25519MLKEM768}"


def test_the_wireguard_example_matches_the_seed():
    text = (ROOT / "pep/wg0.conf.example").read_text(encoding="utf-8")
    addresses = re.search(r"^Address = (.+)$", text, re.MULTILINE)[1].split(", ")
    assert addresses[1:] == [f"{plc.front_address}/32" for plc in PLCS if plc.pep_id == "pep-station-1"]
    assert f"AllowedIPs = {ASSETS['tab-s1-01'].address}/32" in text
