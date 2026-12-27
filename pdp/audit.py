"""Append-only decision log: one row in SQLite and one JSON line on the audit logger.

    python -m pdp.audit would-deny --days 7

sums up what stations in monitor mode let through and would deny once they are enforced.
"""

import argparse
import json
import logging
import os
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any

from pdp.models import Decision, connect, insert

logger = logging.getLogger("pdp.audit")

LEVELS = {"info": logging.INFO, "warning": logging.WARNING, "critical": logging.CRITICAL}
FILTERS = ("kind", "subject_id", "resource", "action", "verdict", "reason", "session_id", "mode")


def record(conn: sqlite3.Connection, decision: Decision) -> int:
    """Write a decision. Inside a transaction, a failed write also undoes whatever the
    decision changed, so nothing takes effect without being logged."""
    decision_id = insert(conn, decision)
    entry = decision.model_dump(mode="json") | {"id": decision_id}
    logger.log(LEVELS[decision.log_level], json.dumps(entry))
    return decision_id


def event(
    conn: sqlite3.Connection,
    now: int,
    kind: str,
    subject_id: str,
    resource: str,
    action: str,
    verdict: str,
    reason: str,
    context: dict[str, Any],
    *,
    log_level: str = "warning",
    mode: str = "enforce",
    ttl_s: int = 0,
    policy_id: str | None = None,
    session_id: str | None = None,
    started: float | None = None,
) -> int:
    """Log something other than an access decision: a login, an approval, a kill, an
    administrative act. Pass time.perf_counter() from the beginning as started."""
    return record(
        conn,
        Decision(
            decided_at=now,
            kind=kind,
            subject_id=subject_id,
            resource=resource,
            action=action,
            context=context,
            verdict=verdict,
            reason=reason,
            policy_id=policy_id,
            session_id=session_id,
            ttl_s=ttl_s,
            latency_ms=(time.perf_counter() - started) * 1000 if started is not None else 0,
            log_level=log_level,
            mode=mode,
        ),
    )


def search(
    conn: sqlite3.Connection,
    *,
    since: int | None = None,
    until: int | None = None,
    before_id: int | None = None,
    limit: int = 100,
    **equals: str | None,
) -> list[Decision]:
    """Newest first. Pass the last id of one page as before_id to get the next."""
    unknown = equals.keys() - set(FILTERS)
    if unknown:
        raise ValueError(f"cannot filter decisions by {', '.join(sorted(unknown))}")
    clauses = [f"{column} = :{column}" for column, value in equals.items() if value is not None]
    if since is not None:
        clauses.append("decided_at >= :since")
    if until is not None:
        clauses.append("decided_at < :until")
    if before_id is not None:
        clauses.append("id < :before_id")
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params = equals | {"since": since, "until": until, "before_id": before_id, "limit": limit}
    rows = conn.execute(f"SELECT * FROM decisions {where} ORDER BY id DESC LIMIT :limit", params)
    return [Decision.from_row(row) for row in rows]


def would_deny(conn: sqlite3.Connection, since: int) -> list[sqlite3.Row]:
    """One row for each combination of reason, person, PLC, action and source zone. Counts
    sessions, because an open one is decided again every minute."""
    return conn.execute(
        "SELECT why.value AS reason, subject_id, subject_group, resource, action,"
        " json_extract(context, '$.source_zone') AS source_zone,"
        " count(DISTINCT session_id) AS sessions, max(decided_at) AS last_at"
        " FROM decisions JOIN json_each(context, '$.let_through') AS why"
        " LEFT JOIN subjects ON subjects.id = subject_id"
        " WHERE mode = 'monitor' AND verdict = 'deny' AND decided_at >= ?"
        " GROUP BY 1, 2, 3, 4, 5, 6 ORDER BY 1, 2, 4, 5",
        (since,),
    ).fetchall()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m pdp.audit")
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("would-deny", help="what monitored stations let through")
    command.add_argument("--days", type=int, default=7, help="how far to look back (default: 7)")
    args = parser.parse_args(argv)

    path = os.environ.get("ZT_DB", "ztot.db")
    if not Path(path).is_file():
        print(f"no database at {path}", file=sys.stderr)
        return 1
    conn = connect(path)
    try:
        rows = would_deny(conn, int(time.time()) - args.days * 86400)
    finally:
        conn.close()
    if not rows:
        print(f"Nothing was let through in the last {args.days} days.")
        return 0
    table = [("REASON", "WHO", "GROUP", "PLC", "ACTION", "FROM", "SESSIONS", "LAST")]
    for row in rows:
        last = time.strftime("%Y-%m-%dT%H:%MZ", time.gmtime(row["last_at"]))
        table.append((*(str(value or "-") for value in tuple(row)[:-1]), last))
    widths = [max(map(len, column)) for column in zip(*table, strict=True)]
    for line in table:
        print("  ".join(station.ljust(width) for station, width in zip(line, widths, strict=True)).rstrip())
    return 0


if __name__ == "__main__":
    sys.exit(main())
