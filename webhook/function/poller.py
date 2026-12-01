"""Reconcile job: pull Fireblocks audit logs and push them to a Sentinel custom table.

This optional job reads the Audit Logs API on a schedule and uploads the events it
reads. It queries an overlapping time window, drops events it has already uploaded
(by event id), uploads the rest, and only then advances the stored watermark, so a
failed upload is retried on the next run instead of lost. Rows it uploads carry
Channel "poll".
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

log = logging.getLogger("fb-sentinel")


def env_positive_int(name: str, default: int) -> int:
    """Read a positive integer setting, falling back to the default when it is bad."""
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw)
    except ValueError:
        value = 0
    if value <= 0:
        log.warning("Ignoring invalid value for %s; using the default %d", name, default)
        return default
    return value


OVERLAP_MS = env_positive_int("RECONCILE_OVERLAP_MS", 120_000)
FIRST_RUN_LOOKBACK_MS = env_positive_int("RECONCILE_LOOKBACK_MS", 3_600_000)
PAGE_SIZE = 500
MAX_PAGES = 50
MAX_SEEN = 500
# Table Storage rejects string properties longer than 32K characters.
MAX_SEEN_CHARS = 30_000
# Timestamps outside 1970 to 2100 are treated as unreadable.
MAX_EVENT_MS = 4_102_444_800_000


# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------


def _need(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"Missing required setting {name}")
    return value


def load_secret_key() -> str:
    """Return the Fireblocks API private key (PEM text).

    In Azure the value arrives through a Key Vault reference in
    FIREBLOCKS_SECRET_KEY. For local tools it can instead be read from the file
    named by FIREBLOCKS_SECRET_KEY_PATH, which must stay out of git.
    """
    inline = os.environ.get("FIREBLOCKS_SECRET_KEY")
    if inline:
        return inline
    return Path(_need("FIREBLOCKS_SECRET_KEY_PATH")).read_text()


@dataclass(frozen=True)
class Settings:
    api_key: str
    secret_key: str
    base_path: str
    dcr_endpoint: str
    dcr_immutable_id: str
    stream_name: str
    state_account_url: str

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            api_key=_need("FIREBLOCKS_API_KEY"),
            secret_key=load_secret_key(),
            base_path=os.environ.get(
                "FIREBLOCKS_BASE_PATH", "https://sandbox-api.fireblocks.io/v1"
            ),
            dcr_endpoint=_need("DCR_ENDPOINT"),
            dcr_immutable_id=_need("DCR_IMMUTABLE_ID"),
            stream_name=_need("DCR_STREAM_NAME"),
            state_account_url=_need("STATE_ACCOUNT_URL"),
        )


# --------------------------------------------------------------------------
# Event shaping
# --------------------------------------------------------------------------


def _parse_js_date(text: str) -> Optional[datetime]:
    """Parse JavaScript Date text, as the audit-event webhook sends in createdAt.

    An example is "Thu Jan 15 2026 09:30:00 GMT+0000 (Coordinated Universal Time)",
    which has a resolution of one second and ends with a time zone name.
    """
    head = text.split(" (", 1)[0]
    try:
        return datetime.strptime(head, "%a %b %d %Y %H:%M:%S GMT%z")
    except ValueError:
        return None


def to_epoch_ms(value: Any) -> Optional[int]:
    """Convert epoch seconds, epoch milliseconds, ISO 8601 or JavaScript Date text to epoch milliseconds."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return int(value if value > 1e11 else value * 1000)
    text = str(value).strip()
    try:
        return to_epoch_ms(float(text))
    except ValueError:
        pass
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        parsed = _parse_js_date(text)
        if parsed is None:
            raise
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return int(parsed.timestamp() * 1000)


def event_ts(event: dict) -> Optional[int]:
    """Epoch milliseconds for an event, or None when it has no usable timestamp.

    A malformed value must not raise: one bad event would otherwise block every run.
    """
    try:
        ts = to_epoch_ms(event.get("timestamp") or event.get("createdAt"))
    except (ValueError, TypeError, OverflowError, OSError):
        log.warning("Event %s has an unreadable timestamp", event.get("id"))
        return None
    if ts is not None and not 0 <= ts <= MAX_EVENT_MS:
        log.warning("Event %s has an out-of-range timestamp", event.get("id"))
        return None
    return ts


def event_id(event: dict) -> str:
    if event.get("id"):
        return str(event["id"])
    canonical = json.dumps(event, sort_keys=True, default=str)
    return "h-" + hashlib.sha256(canonical.encode()).hexdigest()[:32]


def to_row(
    event: dict,
    *,
    synthetic: bool = False,
    now_ms: Optional[int] = None,
    channel: str = "poll",
) -> dict:
    fallback_ms = now_ms if now_ms is not None else int(time.time() * 1000)
    ts = event_ts(event)
    if ts is None:
        ts = fallback_ms
    try:
        when = datetime.fromtimestamp(ts / 1000, tz=timezone.utc)
    except (ValueError, OverflowError, OSError):
        # A numeric timestamp outside the range of datetime is treated as a missing one.
        when = datetime.fromtimestamp(fallback_ms / 1000, tz=timezone.utc)
    return {
        "TimeGenerated": when.isoformat().replace("+00:00", "Z"),
        "EventId": event_id(event),
        "Category": event.get("category"),
        "Subject": event.get("subject"),
        "Event": event.get("event"),
        "UserName": event.get("user"),
        "UserId": event.get("userId"),
        "FbTenantId": event.get("tenantId"),
        "Synthetic": synthetic,
        "Channel": channel,
        "Raw": event,
    }


# --------------------------------------------------------------------------
# Fireblocks and Azure clients
# --------------------------------------------------------------------------


def build_client(api_key: str, secret_key: str, base_path: str):
    from fireblocks.client import Fireblocks
    from fireblocks.client_configuration import ClientConfiguration

    return Fireblocks(
        ClientConfiguration(api_key=api_key, secret_key=secret_key, base_path=base_path)
    )


def build_uploader(endpoint: str, rule_id: str, stream_name: str) -> Callable[[list], None]:
    from azure.identity import DefaultAzureCredential
    from azure.monitor.ingestion import LogsIngestionClient

    client = LogsIngestionClient(endpoint=endpoint, credential=DefaultAzureCredential())

    def upload(rows: list) -> None:
        # Raises HttpResponseError if any chunk fails, which keeps the watermark put.
        client.upload(rule_id=rule_id, stream_name=stream_name, logs=rows)

    return upload


def serialize_seen(seen: list) -> str:
    """Serialize the seen list, dropping the oldest ids first to stay under MAX_SEEN_CHARS."""
    seen = list(seen)
    text = json.dumps(seen)
    while len(text) >= MAX_SEEN_CHARS and seen:
        seen = seen[1:]
        text = json.dumps(seen)
    return text


class TableState:
    """Watermark and recently seen event ids, kept in Azure Table Storage."""

    def __init__(self, account_url: str):
        from azure.data.tables import TableServiceClient
        from azure.identity import DefaultAzureCredential

        service = TableServiceClient(endpoint=account_url, credential=DefaultAzureCredential())
        self._table = service.create_table_if_not_exists("fbstate")

    def load(self) -> Optional[dict]:
        from azure.core.exceptions import ResourceNotFoundError

        try:
            entity = self._table.get_entity("audit", "watermark")
        except ResourceNotFoundError:
            return None
        return {"next_start_ms": int(entity["next_start_ms"]), "seen": json.loads(entity["seen"])}

    def save(self, state: dict) -> None:
        self._table.upsert_entity(
            {
                "PartitionKey": "audit",
                "RowKey": "watermark",
                # Stored as text because Table Storage integers default to 32 bits.
                "next_start_ms": str(state["next_start_ms"]),
                "seen": serialize_seen(state["seen"]),
            }
        )


# --------------------------------------------------------------------------
# Polling
# --------------------------------------------------------------------------


def fetch_events(client: Any, start_ms: int, end_ms: int) -> tuple:
    """Return (events, complete). Events are oldest first.

    complete is False when MAX_PAGES was reached before the cursor ran out, so the
    caller must continue from the last event instead of treating the window as done.
    """
    events: list = []
    cursor = None
    for _ in range(MAX_PAGES):
        response = client.audit_logs.get_audit_logs(
            start_time=start_ms,
            end_time=end_ms,
            order="ASC",
            page_size=PAGE_SIZE,
            page_cursor=cursor,
        ).result()
        body = response.data
        events.extend(
            e.model_dump(by_alias=True, exclude_none=True) for e in (body.data or [])
        )
        cursor = body.next
        if not cursor:
            return events, True
    return events, False


def run_once(
    settings: Optional[Settings] = None,
    *,
    client: Any = None,
    uploader: Optional[Callable[[list], None]] = None,
    state: Any = None,
    now_ms: Optional[int] = None,
) -> int:
    """Run one poll cycle and return the number of events uploaded."""
    if client is None or uploader is None or state is None:
        settings = settings or Settings.from_env()
    if client is None:
        client = build_client(settings.api_key, settings.secret_key, settings.base_path)
    if uploader is None:
        uploader = build_uploader(
            settings.dcr_endpoint, settings.dcr_immutable_id, settings.stream_name
        )
    if state is None:
        state = TableState(settings.state_account_url)

    end_ms = now_ms if now_ms is not None else int(time.time() * 1000)
    saved = state.load()
    if saved:
        start_ms = saved["next_start_ms"]
        seen = {sid: ts for sid, ts in saved["seen"]}
    else:
        start_ms = end_ms - FIRST_RUN_LOOKBACK_MS
        seen = {}

    events, complete = fetch_events(client, start_ms, end_ms)
    fresh = [e for e in events if event_id(e) not in seen]
    if fresh:
        uploader([to_row(e, now_ms=end_ms) for e in fresh])

    real = []  # timestamps that were actually parsed from events, never a fallback
    for e in events:
        ts = event_ts(e)
        if ts is not None:
            real.append(ts)
        # The seen list only drives de-duplication, so a fallback value is safe here.
        seen[event_id(e)] = ts if ts is not None else end_ms

    if complete:
        # The whole window is uploaded. Re-query the last OVERLAP_MS next time to
        # catch events that reach the audit log late; the seen ids drop duplicates.
        next_start_ms = end_ms - OVERLAP_MS
    elif not real:
        # Nothing to resume from. Fail closed: keep the start point so no event is skipped.
        next_start_ms = start_ms
        log.error(
            "AUDIT_POLL_CAP_HIT: fetched %d events without a usable timestamp, so the start "
            "point stays at %d ms and the next run repeats this window. Alert on this message.",
            len(events), start_ms,
        )
    else:
        # The page cap was hit. The fetched events are uploaded; resume from the newest
        # real timestamp, minus the overlap margin when that still moves forward. Events
        # in the margin that fall outside the capped seen list are uploaded again, which
        # is a duplicate rather than a loss.
        newest = max(real)
        next_start_ms = newest - OVERLAP_MS
        if next_start_ms <= start_ms:
            next_start_ms = max(newest, start_ms + 1)
        log.error(
            "AUDIT_POLL_CAP_HIT: fetched %d events (%d pages) without reaching the end of "
            "%d..%d ms; resuming from %d on the next run. Alert on this message.",
            len(events), MAX_PAGES, start_ms, end_ms, next_start_ms,
        )

    pruned = sorted(((s, t) for s, t in seen.items() if t >= next_start_ms), key=lambda p: p[1])
    if len(pruned) > MAX_SEEN:
        log.warning("Seen-id list capped at %d; consider a shorter poll interval", MAX_SEEN)
        pruned = pruned[-MAX_SEEN:]
    state.save({"next_start_ms": next_start_ms, "seen": [list(p) for p in pruned]})

    log.info("Fetched %d events, uploaded %d", len(events), len(fresh))
    return len(fresh)
