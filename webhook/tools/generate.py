"""Send synthetic or replayed Fireblocks audit events straight to Sentinel.

Every generated row has Synthetic set to true so that generated rows can be filtered out.
The replay mode reads a JSON file that holds a list of audit events and shifts them so
that the newest event lands at the current time.
The category, subject and event names in the scenarios come from the Fireblocks
Audit Log Events reference (https://developers.fireblocks.com/reference/audit-log-events).

Usage:
  python tools/generate.py scenario off-hours-admin
  python tools/generate.py scenario policy-change
  python tools/generate.py scenario rejection-burst
  python tools/generate.py replay events.json

You need the Monitoring Metrics Publisher role on the data collection rule
(the deployment grants it when you pass adminPrincipalId).
"""

import argparse
import json
import os
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "function"))

from poller import build_uploader, event_id, to_epoch_ms, to_row  # noqa: E402

TENANT = "synthetic-tenant"


def _event(category, subject, event, user, ts_ms):
    return {
        "id": f"synthetic-{uuid.uuid4()}",
        "timestamp": ts_ms,
        "category": category,
        "subject": subject,
        "event": event,
        "user": user,
        "userId": f"synthetic-user-{user}",
        "tenantId": TENANT,
    }


def off_hours_admin(now_ms):
    """An admin change at 03:15 UTC, the most recent one that is not in the future."""
    now = datetime.fromtimestamp(now_ms / 1000, tz=timezone.utc)
    when = now.replace(hour=3, minute=15, second=0, microsecond=0)
    if when > now:
        when -= timedelta(days=1)
    ts = int(when.timestamp() * 1000)
    return [
        _event("Administration", "User", "Changed role", "synthetic-admin", ts),
        _event("Administration", "Whitelisted IP", "List updated", "synthetic-admin", ts + 60_000),
    ]


def policy_change(now_ms):
    return [
        _event("Policies", "Policy states", "Published policy", "synthetic-policy-owner", now_ms - 30_000),
        _event("Policies", "Policy states", "Put policy into effect", "synthetic-policy-owner", now_ms),
    ]


def rejection_burst(now_ms):
    return [
        _event("Transactions", "Transaction", "Rejected", "synthetic-trader", now_ms - i * 20_000)
        for i in range(8)
    ]


SCENARIOS = {
    "off-hours-admin": off_hours_admin,
    "policy-change": policy_change,
    "rejection-burst": rejection_burst,
}


def replay(path, now_ms):
    """Shift a captured sample so its newest event lands at the current time."""
    events = json.loads(Path(path).read_text())
    stamped = [(e, to_epoch_ms(e.get("timestamp") or e.get("createdAt"))) for e in events]
    stamped = [(e, ts) for e, ts in stamped if ts is not None]
    if not stamped:
        return []
    shift = now_ms - max(ts for _, ts in stamped)
    out = []
    for e, ts in stamped:
        copy = dict(e)
        copy["id"] = f"replay-{event_id(e)}"
        copy["timestamp"] = ts + shift
        out.append(copy)
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="mode", required=True)
    s = sub.add_parser("scenario")
    s.add_argument("name", choices=SCENARIOS)
    r = sub.add_parser("replay")
    r.add_argument("path")
    args = parser.parse_args()

    now_ms = int(time.time() * 1000)
    events = SCENARIOS[args.name](now_ms) if args.mode == "scenario" else replay(args.path, now_ms)
    rows = [to_row(e, synthetic=True, now_ms=now_ms, channel="synthetic") for e in events]
    if not rows:
        print("Nothing to send.")
        return

    upload = build_uploader(
        os.environ["DCR_ENDPOINT"], os.environ["DCR_IMMUTABLE_ID"], os.environ["DCR_STREAM_NAME"]
    )
    upload(rows)
    print(f"Sent {len(rows)} synthetic rows. Allow a few minutes for them to appear in Logs.")


if __name__ == "__main__":
    main()
