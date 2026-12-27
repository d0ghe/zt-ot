"""Phase 8: the detection pieces, tested without the live lab.

The rules firing on real traffic is shown in docs/DETECTION.md with ids/measure; here we pin
down the parts that have to be right on their own: the rule file is well formed, the
attacker's writes really change a PLC, the correlator splits traffic the way the write-up says
it does, and the measurement does not count what it has not seen.
"""

import contextlib
import json
import re
import sqlite3
from pathlib import Path

import pytest

from ids import compare, correlate, measure
from lab import attacker, plc, tablet
from pdp import models
from pep.protocols import PROTOCOLS, Iec104

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "ids" / "suricata" / "zt-ot.rules"
SIDS = set(range(3100001, 3100010))


# --- the Suricata rule file ------------------------------------------------------------

def test_rule_file_has_the_sids_each_with_a_message():
    text = RULES.read_text(encoding="utf-8")
    sids = {int(m) for m in re.findall(r"\bsid:(\d+);", text)}
    assert sids == SIDS
    # every rule carries a message and a revision, and none is a duplicate sid
    assert len(re.findall(r"\bmsg:", text)) == len(SIDS)
    assert len(re.findall(r"\brev:\d+;", text)) == len(SIDS)


def test_rule_file_uses_the_address_and_port_groups():
    text = RULES.read_text(encoding="utf-8")
    for var in ("$PLC_NET", "$PEPS", "$PLC_PORTS"):
        assert var in text


def rule(sid):
    return next(line for line in RULES.read_text(encoding="utf-8").splitlines() if f"sid:{sid};" in line)


def matches(sid, payload):
    """What the rule's expression makes of some bytes. Python reads these as Suricata does."""
    return re.search(re.search(r'pcre:"/(.*)/s"', rule(sid))[1].encode(), payload, re.DOTALL) is not None


ACKNOWLEDGE = bytes.fromhex("680401000200")
INTERROGATION = bytes.fromhex("680e0000000064010600010000000014")


def test_iec104_rules_see_what_the_pep_would_stop():
    changes = {103, 105, 106, *range(110, 114), *range(120, 128)}
    for kind in range(1, 128):
        message = bytes([0x68, 14, 0, 0, 0, 0, kind, 1, 6, 0, 1, 0, 101, 0, 0, 1])
        for sent in (message, ACKNOWLEDGE + message, INTERROGATION + ACKNOWLEDGE + message):
            assert matches(3100006, sent) == (kind in Iec104.WRITES), kind
            assert matches(3100007, sent) == (kind in changes), kind
            assert matches(3100009, sent) == (kind in changes.union(Iec104.WRITES)), kind


def test_iec104_rules_are_silent_on_reads():
    """Whatever the counters in front of them are: they take on every value, 0x68 included."""
    sent = bytearray(bytes.fromhex("680407000000"))
    for number in range(0, 1 << 16, 2):
        ours, theirs = number.to_bytes(2, "little"), (number * 3 % (1 << 16)).to_bytes(2, "little")
        sent += ACKNOWLEDGE[:4] + theirs + INTERROGATION[:2] + ours + theirs + INTERROGATION[6:]
    assert not any(matches(sid, bytes(sent)) for sid in (3100006, 3100007, 3100009))


def test_a_request_in_pieces_is_left_to_the_rules_for_the_whole_connection():
    for sid in (3100004, 3100005, 3100006, 3100007):
        assert rule(sid).startswith("alert tcp-pkt ") and "flowbits:set,ztot.seen;" in rule(sid)
    for sid in (3100008, 3100009):
        assert rule(sid).startswith("alert tcp-stream ") and "flowbits:isnotset,ztot.seen;" in rule(sid)
    # Suricata ignores this one unless its reader for Modbus is on.
    assert rule(3100003).startswith("alert modbus ")
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "app-layer.protocols.modbus.enabled=yes" in compose


def test_every_write_rule_is_known_to_the_correlator_and_the_measurement():
    assert correlate.WRITE_SIDS | correlate.SCAN_SIDS | {3100001} == SIDS == measure.SID_KINDS.keys()
    wazuh = (ROOT / "ids" / "wazuh" / "local_rules.xml").read_text(encoding="utf-8")
    assert {int(sid) for sid in re.findall(r"\^(31\d+)\$", wazuh)} == SIDS


# --- the attacker ----------------------------------------------------------------------


def step(monkeypatch, capsys, connection, act, *args):
    """Run one step of the attacker against a simulated PLC."""
    monkeypatch.setattr(attacker.socket, "create_connection", lambda *_: contextlib.nullcontext(connection))
    act(*args)
    return json.loads(capsys.readouterr().out.splitlines()[-1])  # the PLC prints as well


@pytest.mark.parametrize(
    ("attack", "serve", "link", "asset_class", "function_at", "functions"),
    [
        ("iec104_command", plc.serve_iec104, tablet.Iec104Link, "iec104_rtu", 6, [46, 46]),
        ("modbus_write", plc.serve_modbus, tablet.ModbusLink, "modbus_plc", 7, [0x06]),
        ("s7_write", plc.serve_s7, tablet.S7Link, "s7_plc", 17, [0x05]),
    ],
)
def test_the_attackers_write_lands(
    monkeypatch, capsys, connect, attack, serve, link, asset_class, function_at, functions
):
    connection = connect(serve)
    result = step(monkeypatch, capsys, connection, attacker.write, attack, link, "10.10.1.10", 0)
    changes = {"iec104_command": "1 -> 0, now breaker open, 0 A"}
    assert (result["attack"], result["outcome"]) == (attack, changes.get(attack, "1200 -> 1201, now 1201"))
    # Frames the PEP would call a write as well, with the function where the rule looks.
    writes = [frame for frame in connection.sent if PROTOCOLS[asset_class].classify(frame)[0] == "write"]
    assert [frame[function_at] for frame in writes] == functions


@pytest.mark.parametrize(
    ("serve", "act", "asset_class", "name", "sid"),
    [
        (plc.serve_s7, attacker.stop_s7, "s7_plc", "s7 function 0x29", 3100005),
        (plc.serve_iec104, attacker.reset_rtu, "iec104_rtu", "iec104 type 105", 3100007),
    ],
)
def test_the_attackers_stop_is_a_whole_request(monkeypatch, capsys, connect, serve, act, asset_class, name, sid):
    connection = connect(serve)
    result = step(monkeypatch, capsys, connection, act, "10.10.1.10", 0)
    assert result["outcome"].startswith("refused: the ")  # it understood, and said no
    classify = PROTOCOLS[asset_class].classify
    stop = next(frame for frame in connection.sent if classify(frame)[0] == "program")
    assert classify(stop)[1] == name
    assert matches(sid, stop)


@pytest.mark.parametrize(
    ("attack", "serve", "link"),
    [
        ("iec104_command", plc.serve_iec104, tablet.Iec104Link),
        ("modbus_write", plc.serve_modbus, tablet.ModbusLink),
        ("s7_write", plc.serve_s7, tablet.S7Link),
    ],
)
def test_a_write_in_pieces_lands_and_no_packet_gives_it_away(monkeypatch, capsys, connect, attack, serve, link):
    connection = connect(serve)
    connection.setsockopt = lambda *_: None
    result = step(monkeypatch, capsys, connection, attacker.write, attack, link, "10.10.1.10", 0, True)
    assert "now" in result["outcome"]
    assert not any(matches(sid, part) for part in connection.sent for sid in (3100005, 3100006, 3100007, 3100008))
    assert not any(b"\x02\xf0\x80\x32\x01" in part for part in connection.sent)
    whole = b"".join(connection.sent)
    assert matches(3100009, whole) == (attack == "iec104_command")
    assert matches(3100008, whole) == (attack == "s7_write")


def test_the_attacker_knows_every_kind_of_plc():
    assert attacker.STEPS.keys() == set(models.PLC_CLASSES)


# --- the correlator --------------------------------------------------------------------

@pytest.fixture
def plant():
    asset = models.Asset(id="rtu-s1-feeder", name="Feeder", asset_class="iec104_rtu", zone="station-1",
                         tag="primary", address="10.10.1.10", port=2404,
                         front_address="10.30.1.10", pep_id="pep-s1")
    return correlate.Plant([asset], {"station-1": "10.10.1.2"})


def alert(sid, src, dst="10.10.1.10", port=102, at=1000.0):
    return correlate.Alert(at=at, src_ip=src, dst_ip=dst, dst_port=port, sid=sid,
                           signature=f"sid {sid}")


@pytest.fixture
def sessions_db():
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE sessions (id TEXT, asset_id TEXT, action TEXT, state TEXT,"
               " started_at INTEGER, ended_at INTEGER)")
    return db


def approve(db, asset_id, started_at, ended_at, action="write", state="closed"):
    db.execute("INSERT INTO sessions VALUES (?,?,?,?,?,?)",
               ("s1", asset_id, action, state, started_at, ended_at))
    db.commit()


def test_traffic_from_a_non_pep_is_always_an_incident(plant):
    report = correlate.correlate([alert(3100001, src="10.10.1.3")], plant)
    assert len(report.incidents) == 1
    assert report.incidents[0].kind == "direct_plc_access"
    assert report.incidents[0].severity == "high"


def test_a_port_sweep_from_a_non_pep_is_reconnaissance(plant):
    report = correlate.correlate([alert(3100002, src="10.10.1.3")], plant)
    assert report.incidents[0].kind == "reconnaissance"


def test_a_pep_write_with_an_approval_in_the_log_is_benign(plant, sessions_db):
    approve(sessions_db, "rtu-s1-feeder", started_at=990, ended_at=1010)  # covers at=1000
    report = correlate.correlate([alert(3100004, src="10.10.1.2")], plant, sessions_db)
    assert report.incidents == []
    assert report.benign_writes == 1


def test_a_pep_write_with_no_approval_is_an_incident(plant, sessions_db):
    report = correlate.correlate([alert(3100004, src="10.10.1.2")], plant, sessions_db)
    assert len(report.incidents) == 1
    assert report.incidents[0].kind == "write_without_approval"


def test_an_approval_for_another_plc_does_not_cover_this_one(plant, sessions_db):
    approve(sessions_db, "plc-s1-tapchanger", started_at=990, ended_at=1010)
    report = correlate.correlate([alert(3100004, src="10.10.1.2")], plant, sessions_db)
    assert report.incidents[0].kind == "write_without_approval"


def test_a_pep_doing_non_write_work_is_not_an_incident(plant, sessions_db):
    # sid 3100001 from the PEP: the proxy reaching the PLC, which is its whole job
    report = correlate.correlate([alert(3100001, src="10.10.1.2")], plant, sessions_db)
    assert report.incidents == []


def test_incident_event_has_the_fields_a_siem_reads(plant):
    report = correlate.correlate([alert(3100001, src="10.10.1.3")], plant)
    event = report.incidents[0].event()
    for key in ("program", "type", "severity", "kind", "src_ip", "asset", "sid", "signature"):
        assert key in event
    assert event["program"] == "zt-ot-correlator"
    assert event["type"] == "zt_ot_incident"


def test_from_seed_puts_each_pep_at_dot_two(plant):
    built = correlate.Plant.from_seed()
    assert built.pep_ips  # one entry per station that has a PLC
    for addr in built.pep_ips.values():
        assert addr.endswith(".2")


# --- end to end: main writes valid NDJSON for the SIEM ---------------------------------

def test_main_writes_ndjson_a_siem_can_read(tmp_path, capsys):
    target = next(a for a in models.load_seed(models.Asset) if a.asset_class in models.PLC_CLASSES)
    eve = tmp_path / "eve.json"
    eve.write_text(json.dumps({
        "event_type": "alert", "timestamp": "2026-12-24T17:02:20.000000+0000",
        "src_ip": "10.99.99.99", "dest_ip": str(target.address), "dest_port": target.port,
        "alert": {"signature_id": 3100001, "signature": "reached without the PEP"},
    }) + "\n", encoding="utf-8")
    out = tmp_path / "incidents.ndjson"

    assert correlate.main(["--eve", str(eve), "--ndjson", str(out), "--json"]) == 0

    lines = out.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["kind"] == "direct_plc_access"
    assert record["asset"] == target.id

    # The next run reads the same log again and must not report the same incident twice.
    assert correlate.main(["--eve", str(eve), "--ndjson", str(out)]) == 0
    assert out.read_text(encoding="utf-8").splitlines() == lines


# --- the measurement -------------------------------------------------------------------


def test_a_step_is_matched_by_rule_target_and_time():
    steps = [{"attack": "s7_write", "target_ip": "10.10.1.10", "at": 1000.0, "outcome": "written"}]
    peps = {"10.10.1.2"}

    def detected(*alerts):
        return measure.match(steps, list(alerts), peps)[0]["detected"]

    assert detected(alert(3100004, "10.10.1.3", at=1000.01))
    assert not detected(alert(3100004, "10.10.1.2", at=1000.01))  # an operator's write at that moment
    assert not detected(alert(3100003, "10.10.1.3", at=1000.01))  # another rule
    assert not detected(alert(3100004, "10.10.1.3", dst="10.10.1.12", at=1000.01))
    assert not detected(alert(3100004, "10.10.1.3", at=999.9), alert(3100004, "10.10.1.3", at=1016.0))


@pytest.mark.parametrize(("connections", "false_alarms"), [(0, None), (7, 0)])
def test_silence_is_not_reported_as_no_false_alarms(monkeypatch, capsys, connections, false_alarms):
    monkeypatch.setattr(measure.time, "sleep", lambda _: None)
    monkeypatch.setattr(measure, "clock", lambda: 1000.0)
    monkeypatch.setattr(measure, "work_seen", lambda since: {"connections": connections, "writes": 0})
    monkeypatch.setattr(measure, "correlated", lambda since, until: ([], correlate.Report()))
    monkeypatch.setattr(measure, "attack", lambda station: [])
    assert measure.main(["--json"]) == 0
    assert json.loads(capsys.readouterr().out)["baseline"]["false_alarms"] == false_alarms


# --- the comparison with a model -------------------------------------------------------


def make_flow(bytes_to, legitimate, port=102, packets=(9, 6)):
    features = dict(zip(compare.SHAPE, (port, bytes_to, 400, *packets, 5)))
    return compare.Flow(features | {"from_pep": float(legitimate)}, legitimate)


def test_a_model_sees_a_rogue_conversation_only_by_its_source():
    train = [make_flow(size, True) for size in (600, 640, 680, 700)]
    rogue = make_flow(640, False)
    assert compare.one_class(train, [rogue], compare.SHAPE) == [False]
    assert compare.one_class(train, [rogue], (*compare.SHAPE, "from_pep")) == [True]
    assert compare.one_class(train, [make_flow(640, True)], (*compare.SHAPE, "from_pep")) == [False]


def test_flows_are_told_apart_by_what_was_said():
    kinds = [make_flow(74, False, 443, (1, 1)), make_flow(272, False, packets=(4, 2)), make_flow(680, False)]
    assert [flow.kind for flow in kinds] == [
        "knock on a closed port",
        "knock on an open port",
        "conversation with a PLC",
    ]
