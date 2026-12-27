"""Measures the detection: how much of an attack the rules catch, how fast, and how often
they cry wolf.

    python -m ids.measure --station station-1 --station station-2 --baseline 60

It runs on the host, against the lab with the ids profile, and works through the docker CLI:

1. Baseline. For a while it only watches. Nothing attacks, so an incident in this window is a
   false alarm. That says something only if people are working meanwhile, so it counts what
   the PLCs saw of the PEPs in the same window, from the PLCs' own output. Without any, the
   number of false alarms is reported as unknown and not as zero.
2. Attack. It runs lab.attacker in each station, which prints a line per step with the time, and
   lines the alerts up with those steps by rule, target and time.

A write through the PEP raises an alert as well, on purpose. Whether it is an incident is for
ids/correlate.py to say, so the false alarms are counted after the correlator, not before.
"""

import argparse
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from ids import correlate
from pdp import models

# Which rule is meant to catch which step. The scan and the writes to one PLC fall in the
# same second, so an alert is tied to its step by rule, not only by target and time.
SID_KINDS = {
    3100001: {"scan"},
    3100002: {"scan"},
    3100003: {"modbus_write"},
    3100004: {"s7_write"},
    3100005: {"s7_stop"},
    3100006: {"iec104_command"},
    3100007: {"iec104_reset"},
    3100008: {"s7_write", "s7_stop"},
    3100009: {"iec104_command", "iec104_reset"},
}
MATCH_WINDOW_S = 15.0
SETTLE_S = 6  # for Suricata to write its log


def docker(*args: str) -> str:
    result = subprocess.run(["docker", *args], capture_output=True, text=True, encoding="utf-8", timeout=120)
    if result.returncode != 0:
        raise RuntimeError(f"docker {' '.join(args)}: {result.stderr.strip()}")
    return result.stdout


def clock() -> float:
    """The time in the containers, which stamps both the alerts and the attacker's steps."""
    return float(docker("compose", "exec", "-T", "pdp", "python", "-c", "import time; print(time.time())"))


def correlated(since: float, until: float) -> tuple[list[correlate.Alert], correlate.Report]:
    """The alerts of a window, and what they come to when read against the PDP's log."""
    with tempfile.TemporaryDirectory() as tmp:
        eve = Path(tmp) / "eve.json"
        docker("compose", "cp", "suricata:/var/log/suricata/eve.json", str(eve))
        docker("compose", "cp", "pdp:/var/lib/zt-ot/.", tmp)
        alerts = [alert for alert in correlate.read_alerts(eve, since) if alert.at < until]
        with correlate.snapshot(Path(tmp) / "ztot.db") as db:
            return alerts, correlate.correlate(alerts, correlate.Plant.from_seed(), db)


def work_seen(since: float) -> dict[str, int]:
    """What the PLCs themselves say the PEPs did: connections and writes."""
    plcs = [asset.id for asset in models.load_seed(models.Asset) if asset.asset_class in models.PLC_CLASSES]
    lines = docker("compose", "logs", "--no-log-prefix", "--since", str(int(since)), *plcs)
    peps = "|".join(map(re.escape, correlate.Plant.from_seed().pep_ips.values()))
    return {
        "connections": len(re.findall(rf"^(?:{peps}) connected$", lines, re.MULTILINE)),
        "writes": len(re.findall(rf"^(?:{peps}) wrote ", lines, re.MULTILINE)),
    }


def attack(station: str, *options: str) -> list[dict]:
    """Run the rogue device on that station's own network and return the steps it reported."""
    attacker = ("zt-ot-lab", "python", "-m", "lab.attacker", station, *options)
    out = docker("run", "--rm", "--network", f"zt-ot_{station}", *attacker)
    return [json.loads(line) for line in out.splitlines() if line.startswith("{")]


def match(steps: list[dict], alerts: list[correlate.Alert], peps: set[str]) -> list[dict]:
    results = []
    for step in steps:
        hits = [
            alert
            for alert in alerts
            if step["attack"] in SID_KINDS.get(alert.sid, ())
            and alert.src_ip not in peps
            # A scan sweeps several PLCs and trips its rule at one of them.
            and (step["attack"] == "scan" or alert.dst_ip == step["target_ip"])
            and 0 <= alert.at - step["at"] <= MATCH_WINDOW_S
        ]
        first = min((alert.at - step["at"] for alert in hits), default=None)
        results.append(step | {"detected": bool(hits), "after_s": first, "sids": sorted({a.sid for a in hits})})
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m ids.measure")
    parser.add_argument("--station", action="append", help="a station to attack; repeatable")
    parser.add_argument("--baseline", type=int, default=60, help="seconds to watch before attacking")
    parser.add_argument("--pieces", action="store_true", help="let the attacker cut its requests in two")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    peps = set(correlate.Plant.from_seed().pep_ips.values())

    start = clock()
    time.sleep(args.baseline)
    end = clock()
    work = work_seen(start)
    time.sleep(SETTLE_S)
    alerts, calm = correlated(start, end)
    baseline = {
        "seconds": args.baseline,
        "legitimate": work,
        "alerts": len(alerts),
        "writes_with_approval": calm.benign_writes,
        "false_alarms": len(calm.incidents) if work["connections"] else None,
    }

    start = clock()
    options = ["--pieces"] if args.pieces else []
    steps = [step for station in args.station or ["station-1"] for step in attack(station, *options)]
    time.sleep(SETTLE_S)
    alerts, storm = correlated(start, clock())
    results = match(steps, alerts, peps)
    delays = sorted(result["after_s"] for result in results if result["detected"])
    attacked = {
        "steps": len(results),
        "detected": sum(result["detected"] for result in results),
        "median_after_ms": round(1000 * delays[len(delays) // 2], 1) if delays else None,
        "max_after_ms": round(1000 * delays[-1], 1) if delays else None,
        "incidents": len(storm.incidents),
    }

    if args.json:
        print(json.dumps({"baseline": baseline, "attack": attacked, "steps": results}))
        return 0
    print("baseline", json.dumps(baseline))
    if baseline["false_alarms"] is None:
        print("  nobody was working, so this says nothing about false alarms")
    print("attack  ", json.dumps(attacked))
    for result in results:
        found = f"{1000 * result['after_s']:6.1f} ms" if result["detected"] else "   MISSED"
        print(f"  {result['attack']:<15}{result['target_ip']:<12}{found}  {result['sids']}  {result['outcome']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
