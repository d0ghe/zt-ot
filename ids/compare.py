"""What a learned model sees of the same attacks, without being told who the PEP is.

    python -m ids.compare --eve eve.json

The plan for detection was: rules first, a model only if it adds something. This looks at
Suricata's flow records of traffic to the PLCs. A flow is legitimate if it came from the
station's PEP. The model is trained on legitimate flows only and flags what lies far from them,
once by the traffic's shape alone (port, bytes, packets, duration), and once with the source
as a further feature.

The rule "not from the PEP" has no line here. The flows are labelled by that very fact, so it
would score a perfect result by definition. What the rules really catch is measured on live
traffic by ids/measure.py. The question here is only what a model finds without the fact, and
the answer is worth reading per kind of flow and not as one percentage: most rogue flows are
knocks on closed ports, which are easy and not the ones that matter.
"""

import argparse
import json
import math
import sys
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from ids import correlate

SHAPE = ("port", "bytes_toserver", "bytes_toclient", "pkts_toserver", "pkts_toclient", "duration_ms")
CONTROL_PORTS = (102, 502, 2404)


@dataclass(frozen=True)
class Flow:
    features: dict[str, float]
    legitimate: bool

    @property
    def kind(self) -> str:
        """What the flow was, going by its content: a TCP handshake is three packets, and a
        client that asked the PLC for something has sent more."""
        port = int(self.features["port"])
        if port not in CONTROL_PORTS or self.features["pkts_toclient"] <= 1:
            return "knock on a closed port"
        if self.features["pkts_toserver"] <= 4:
            return "knock on an open port"
        return "conversation with a PLC"


def load_flows(eve: Path, plant: correlate.Plant) -> list[Flow]:
    flows = []
    peps = set(plant.pep_ips.values())
    for line in eve.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue  # the last line may be half written
        if event.get("event_type") != "flow" or plant.asset_at(event.get("dest_ip", "")) is None:
            continue
        flow = event["flow"]
        lasted = datetime.fromisoformat(flow["end"]) - datetime.fromisoformat(flow["start"])
        features = {name: float(flow[name]) for name in SHAPE if name in flow}
        features |= {"port": float(event["dest_port"]), "duration_ms": 1000 * lasted.total_seconds()}
        legitimate = event["src_ip"] in peps
        flows.append(Flow(features | {"from_pep": float(legitimate)}, legitimate))
    return flows


def one_class(train: list[Flow], flows: list[Flow], names: tuple[str, ...]) -> list[bool]:
    """Flags each flow that is further from every training flow than those are from each
    other. Features are scaled by their spread in training; one that never varied there is
    given almost none, so any departure from it counts as far."""
    scale = {}
    for name in names:
        values = [flow.features[name] for flow in train]
        mean = sum(values) / len(values)
        scale[name] = (mean, math.sqrt(sum((value - mean) ** 2 for value in values) / len(values)) or 1e-6)

    def point(flow: Flow) -> list[float]:
        return [(flow.features[name] - scale[name][0]) / scale[name][1] for name in names]

    cloud = [point(flow) for flow in train]
    limit = max(min(math.dist(p, q) for j, q in enumerate(cloud) if j != i) for i, p in enumerate(cloud))
    return [min(math.dist(point(flow), other) for other in cloud) > limit for flow in flows]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m ids.compare")
    parser.add_argument("--eve", type=Path, required=True)
    args = parser.parse_args(argv)

    flows = load_flows(args.eve, correlate.Plant.from_seed())
    legitimate = [flow for flow in flows if flow.legitimate]
    rogue = [flow for flow in flows if not flow.legitimate]
    if len(legitimate) < 20 or not rogue:
        print(f"not enough traffic: {len(legitimate)} legitimate flows, {len(rogue)} others", file=sys.stderr)
        return 1
    # Every other flow, so that both halves have the same mix of stations and protocols.
    train, held_out = legitimate[::2], legitimate[1::2]

    ports = Counter(int(flow.features["port"]) for flow in legitimate)
    print(f"{len(legitimate)} legitimate flows, by port {dict(ports)}; {len(train)} of them for training")
    print(f"{len(rogue)} rogue flows")
    for title, names in (("shape only", SHAPE), ("shape and source", (*SHAPE, "from_pep"))):
        print(f"\nmodel, {title}")
        false = sum(one_class(train, held_out, names))
        print(f"  {'false alarms':<26}{false}/{len(held_out)}")
        found, total = Counter(), Counter(flow.kind for flow in rogue)
        for flow, flagged in zip(rogue, one_class(train, rogue, names)):
            found[flow.kind] += flagged
        for kind, count in sorted(total.items()):
            print(f"  {kind:<26}{found[kind]}/{count} caught")
    return 0


if __name__ == "__main__":
    sys.exit(main())
