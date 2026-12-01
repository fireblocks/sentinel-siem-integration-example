"""Save audit events from a Fireblocks workspace.

Writes samples/audit_sample.json (the .gitignore file excludes the samples/ folder because
the file holds workspace data) and prints every distinct category, subject and event, which is the
vocabulary the detection rules need.

Usage: python tools/capture_sample.py [--hours 24]
"""

import argparse
import json
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "function"))

import os  # noqa: E402

from poller import build_client, fetch_events, load_secret_key  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--hours", type=int, default=24)
    args = parser.parse_args()

    client = build_client(
        os.environ["FIREBLOCKS_API_KEY"],
        load_secret_key(),
        os.environ.get("FIREBLOCKS_BASE_PATH", "https://sandbox-api.fireblocks.io/v1"),
    )
    end_ms = int(time.time() * 1000)
    events, complete = fetch_events(client, end_ms - args.hours * 3_600_000, end_ms)
    if not complete:
        print("Warning: page cap reached; the sample holds only the oldest events. Use fewer --hours.")

    out = Path(__file__).resolve().parent.parent / "samples" / "audit_sample.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(events, indent=2, default=str))
    print(f"Saved {len(events)} events to {out}")

    vocabulary = Counter((e.get("category"), e.get("subject"), e.get("event")) for e in events)
    for (category, subject, event), count in sorted(vocabulary.items(), key=str):
        print(f"{count:5d}  {category} / {subject} / {event}")

    if events:
        print("\nFirst event, to confirm field names and the timestamp unit:")
        print(json.dumps(events[0], indent=2, default=str))


if __name__ == "__main__":
    main()
