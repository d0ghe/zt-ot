"""Turns Suricata's alerts into incidents, read against what the PDP allowed.

    python -m ids.correlate --eve eve.json --db ztot.db

Suricata sees wires, not people. It can say "a Modbus write reached this PLC", but not whether
anyone was allowed to make it. The PDP's log holds exactly that. Putting the two together is
what separates the writes an operator made through the PEP, with an approval, from the writes
nobody signed off on.

The rule that carries the weight: inside a station only the PEP may talk to a PLC. So every alert
splits in two.

- The source is not the station's PEP. Then there is no PEP in the path and no session could
  exist: a device is on the station that should not be. Always an incident.
- The source is the PEP. Then it is the proxy doing its work. A write is an incident only if
  the PDP has no approved write session for that PLC at that moment, which would mean a PEP
  writing on its own.

This needs the addresses of the PEPs, which live in docker-compose.yml, not in the database.
Pass them with --pep, or let it assume the .2 host of each station, as the lab sets it.
"""

import argparse
import contextlib
import json
import shutil
import sqlite3
import sys
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

from pdp import models

WRITE_SIDS = set(range(3100003, 3100010))
SCAN_SIDS = {3100002}


@dataclass(frozen=True)
class Alert:
    at: float
    src_ip: str
    dst_ip: str
    dst_port: int
    sid: int
    signature: str


@dataclass
class Incident:
    alert: Alert
    asset_id: str | None
    station: str | None
    kind: str
    severity: str
    why: str
    authorized_by: str | None = None

    def row(self) -> dict:
        return {
            "at": iso(self.alert.at),
            "severity": self.severity,
            "kind": self.kind,
            "src_ip": self.alert.src_ip,
            "asset": self.asset_id or self.alert.dst_ip,
            "station": self.station,
            "why": self.why,
        }

    def event(self) -> dict:
        """One flat record for a SIEM to read: a line of this is what Wazuh ingests."""
        return {
            "program": "zt-ot-correlator",
            "type": "zt_ot_incident",
            "timestamp": datetime.fromtimestamp(self.alert.at, tz=timezone.utc).isoformat(),
            "severity": self.severity,
            "kind": self.kind,
            "src_ip": self.alert.src_ip,
            "dst_ip": self.alert.dst_ip,
            "dst_port": self.alert.dst_port,
            "asset": self.asset_id or self.alert.dst_ip,
            "station": self.station,
            "sid": self.alert.sid,
            "signature": self.alert.signature,
            "authorized_by": self.authorized_by,
            "why": self.why,
        }


@dataclass
class Report:
    incidents: list[Incident] = field(default_factory=list)
    benign_writes: int = 0
    alerts_seen: int = 0

    def summary(self) -> dict:
        by_severity: dict[str, int] = {}
        for incident in self.incidents:
            by_severity[incident.severity] = by_severity.get(incident.severity, 0) + 1
        return {
            "alerts_seen": self.alerts_seen,
            "incidents": len(self.incidents),
            "by_severity": by_severity,
            "writes_with_approval": self.benign_writes,
        }


def iso(at: float) -> str:
    return datetime.fromtimestamp(at).strftime("%H:%M:%S")


def parse_time(value: str) -> float:
    # Suricata writes e.g. 2026-12-24T15:59:13.123456+0000.
    return datetime.fromisoformat(value).timestamp()


def read_alerts(eve_path: Path, since: float = 0.0) -> list[Alert]:
    alerts = []
    for line in eve_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if '"event_type":"alert"' not in line.replace(" ", ""):
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if event.get("event_type") != "alert":
            continue
        at = parse_time(event["timestamp"])
        if at < since:
            continue
        alerts.append(
            Alert(
                at=at,
                src_ip=event.get("src_ip", ""),
                dst_ip=event.get("dest_ip", ""),
                dst_port=int(event.get("dest_port", 0)),
                sid=int(event["alert"]["signature_id"]),
                signature=event["alert"]["signature"],
            )
        )
    return alerts


class Plant:
    """What the correlator knows about the plant: which address is which PLC, and the PEPs."""

    def __init__(self, assets: list[models.Asset], pep_ips: dict[str, str]):
        self.by_address = {str(a.address): a for a in assets if a.asset_class in models.PLC_CLASSES}
        self.pep_ips = pep_ips  # station -> PEP address

    @classmethod
    def from_seed(cls, pep_ips: dict[str, str] | None = None) -> "Plant":
        assets = models.load_seed(models.Asset)
        if pep_ips is None:
            # The lab puts each PEP at .2 of its station network.
            stations = {a.zone: IPv4Network(f"{IPv4Address(int(IPv4Address(str(a.address))) & 0xFFFFFF00)}/24")
                     for a in assets if a.asset_class in models.PLC_CLASSES}
            pep_ips = {station: str(net.network_address + 2) for station, net in stations.items()}
        return cls(assets, pep_ips)

    def asset_at(self, address: str) -> models.Asset | None:
        return self.by_address.get(address)

    def is_pep(self, station: str | None, address: str) -> bool:
        return station is not None and self.pep_ips.get(station) == address


def approved_write(db: sqlite3.Connection, asset_id: str, at: float, window_s: int = 90) -> str | None:
    """The id of an approved write session that covered this PLC at this time, if any."""
    row = db.execute(
        "SELECT id FROM sessions WHERE asset_id = ? AND action IN ('write', 'program')"
        " AND state IN ('active', 'closed', 'killed', 'expired')"
        " AND started_at IS NOT NULL AND started_at <= ?"
        " AND coalesce(ended_at, ?) >= ?"
        " ORDER BY started_at DESC LIMIT 1",
        (asset_id, at + window_s, at - window_s, at - window_s),
    ).fetchone()
    return row[0] if row else None


def correlate(alerts: list[Alert], plant: Plant, db: sqlite3.Connection | None = None) -> Report:
    report = Report(alerts_seen=len(alerts))
    for alert in alerts:
        asset = plant.asset_at(alert.dst_ip)
        station = asset.zone if asset else None
        from_pep = plant.is_pep(station, alert.src_ip)

        if not from_pep:
            kind = "reconnaissance" if alert.sid in SCAN_SIDS else "direct_plc_access"
            report.incidents.append(
                Incident(alert, asset.id if asset else None, station, kind, "high",
                         f"{alert.src_ip} is not the station's PEP; it reached the PLC directly")
            )
            continue

        # From the PEP. Writes are checked against the log; everything else is the proxy working.
        if alert.sid in WRITE_SIDS:
            session = approved_write(db, asset.id, alert.at) if db and asset else None
            if session is not None:
                report.benign_writes += 1
            else:
                report.incidents.append(
                    Incident(alert, asset.id if asset else None, station, "write_without_approval", "high",
                             "the PEP wrote to the PLC with no approved write session in the log")
                )
    return report


def render(report: Report) -> str:
    lines = [json.dumps(report.summary())]
    if not report.incidents:
        lines.append("no incidents")
        return "\n".join(lines)
    table = [("TIME", "SEVERITY", "KIND", "SOURCE", "PLC", "WHY")]
    for incident in sorted(report.incidents, key=lambda i: i.alert.at):
        r = incident.row()
        table.append((r["at"], r["severity"], r["kind"], r["src_ip"], r["asset"], r["why"]))
    widths = [max(len(row[i]) for row in table) for i in range(len(table[0]) - 1)] + [0]
    for row in table:
        lines.append("  ".join(text.ljust(w) for text, w in zip(row, widths)).rstrip())
    return "\n".join(lines)


@contextlib.contextmanager
def snapshot(db_path: Path | None) -> Iterator[sqlite3.Connection | None]:
    """A read-only copy of the PDP database. It is copied first, with its write-ahead log,
    so a WAL database on a read-only mount still reads cleanly and the live PDP is untouched."""
    if db_path is None:
        yield None
        return
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / "snapshot.db"
        for suffix in ("", "-wal", "-shm"):
            source = db_path.with_name(db_path.name + suffix)
            if source.exists():
                shutil.copy(source, copy.with_name(copy.name + suffix))
        conn = sqlite3.connect(copy)
        conn.execute("PRAGMA query_only = 1")
        try:
            yield conn
        finally:
            conn.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m ids.correlate")
    parser.add_argument("--eve", type=Path, required=True, help="Suricata eve.json")
    parser.add_argument("--db", type=Path, help="the PDP database, to check approvals")
    parser.add_argument("--pep", action="append", default=[], metavar="STATION=IP", help="a PEP's address")
    parser.add_argument("--json", action="store_true", help="print incidents as JSON")
    parser.add_argument("--ndjson", type=Path, help="append new incidents as JSON lines, for a SIEM to tail")
    args = parser.parse_args(argv)

    if not args.eve.is_file():
        print(f"no eve.json at {args.eve}", file=sys.stderr)
        return 1
    pep_ips = dict(item.split("=", 1) for item in args.pep) or None
    plant = Plant.from_seed(pep_ips)
    with snapshot(args.db) as db:
        report = correlate(read_alerts(args.eve), plant, db)
    if args.ndjson:
        # Each run reads all of eve.json again, so leave out what an earlier run wrote.
        known = set(args.ndjson.read_text(encoding="utf-8").splitlines()) if args.ndjson.exists() else set()
        lines = [json.dumps(i.event()) for i in sorted(report.incidents, key=lambda i: i.alert.at)]
        with args.ndjson.open("a", encoding="utf-8", newline="\n") as out:
            out.writelines(line + "\n" for line in dict.fromkeys(lines) if line not in known)
    if args.json:
        print(json.dumps({"summary": report.summary(), "incidents": [i.row() for i in report.incidents]}, indent=2))
    else:
        print(render(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
