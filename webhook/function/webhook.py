"""Webhook path: receive Fireblocks audit-event webhooks and relay them to Sentinel.

The receiver (handle_delivery) authenticates a delivery, wraps it in an envelope
and puts it on a queue. The processor (process_message) reads the envelope back,
parses the events and uploads rows through the same uploader the reconcile
poller uses. Everything here is plain Python that does not need Azure;
function_app.py only adapts it to the Functions runtime.

The audit event webhook sends the x-webhook-secret header as an HS256 JWT signed
with the secret key entered in the Console. The body is one JSON event. Capture
mode stores a sanitized record of a delivery, without the secret.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import re
import secrets
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Optional

import poller

log = logging.getLogger("fb-sentinel.webhook")

AUTH_MODES = ("capture", "jwt")
SECRET_HEADER = "x-webhook-secret"
SAFE_HEADERS = (
    "content-type",
    "content-length",
    "user-agent",
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-request-id",
    "traceparent",
)
SENSITIVE_NAME_PARTS = ("secret", "token", "signature", "auth", "key", "cookie")
SENSITIVE_KEY_PARTS = (
    "secret", "signature", "password", "token", "authorization", "private",
    "apikey", "api_key", "credential", "passphrase", "seed", "mnemonic", "otp", "cookie",
)
EVENT_KEYS = ("id", "timestamp", "createdAt", "user", "subject", "event", "category",
              "tenantId", "userId")
MAX_EVENTS_PER_MESSAGE = 1000
MAX_WRAPPER_DEPTH = 3

# Table Storage rejects string properties longer than 32K characters.
CAPTURE_PROPERTY_LIMIT = 29_000
CAPTURE_BODY_LIMIT = 28_000
CAPTURE_PARSE_LIMIT = 1_000_000

_B64URL = re.compile(r"^[A-Za-z0-9_-]+$")
# The key text on each side of the sensitive part is limited to 100 characters, which keeps
# the match time linear in the length of the input.
_SENSITIVE_PAIR = re.compile(
    r'("[^"\\]{0,100}(?:' + "|".join(SENSITIVE_KEY_PARTS) + r')[^"\\]{0,100}"\s*:\s*)'
    r'("(?:[^"\\]|\\.)*"|[^,}\]\s]+)',
    re.IGNORECASE,
)


# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class WebhookSettings:
    auth_mode: str = "jwt"
    secret: str = ""
    max_body_bytes: int = 32_768
    max_envelope_chars: int = 45_000
    capture_max: int = 10
    capture_retention_days: int = 7
    capture_table: str = "fbcapture"
    state_account_url: str = ""

    @property
    def secret_configured(self) -> bool:
        """False for an empty secret or an unresolved Key Vault reference."""
        return bool(self.secret) and not self.secret.startswith("@Microsoft.KeyVault")

    @classmethod
    def from_env(cls) -> "WebhookSettings":
        import os

        return cls(
            auth_mode=os.environ.get("WEBHOOK_AUTH_MODE", "jwt").strip().lower() or "jwt",
            secret=os.environ.get("WEBHOOK_SECRET", ""),
            max_body_bytes=poller.env_positive_int("WEBHOOK_MAX_BODY_BYTES", 32_768),
            max_envelope_chars=poller.env_positive_int("WEBHOOK_MAX_ENVELOPE_CHARS", 45_000),
            capture_max=poller.env_positive_int("WEBHOOK_CAPTURE_MAX", 10),
            capture_retention_days=poller.env_positive_int("WEBHOOK_CAPTURE_RETENTION_DAYS", 7),
            capture_table=os.environ.get("WEBHOOK_CAPTURE_TABLE", "fbcapture") or "fbcapture",
            state_account_url=os.environ.get("STATE_ACCOUNT_URL", ""),
        )


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------


def normalize_headers(items: Any) -> dict:
    """Return a dict with lower-case names from a mapping or an iterable of pairs."""
    pairs = items.items() if isinstance(items, Mapping) else items
    out: dict = {}
    for name, value in pairs:
        key = str(name).lower()
        out[key] = f"{out[key]}, {value}" if key in out else str(value)
    return out


def _utc(now: Optional[datetime]) -> datetime:
    return (now or datetime.now(timezone.utc)).astimezone(timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.isoformat(timespec="seconds")


def _is_sensitive_name(name: str) -> bool:
    return any(part in name for part in SENSITIVE_NAME_PARTS)


def _safe_headers(headers: dict) -> dict:
    return {
        name: headers[name]
        for name in SAFE_HEADERS
        if name in headers and not _is_sensitive_name(name)
    }


def _b64url_decode(part: str) -> Optional[bytes]:
    if not _B64URL.match(part):
        return None
    try:
        return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
    except ValueError:
        return None


def _json_object(raw: Optional[bytes]) -> Optional[dict]:
    if raw is None:
        return None
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def _split_jws(value: str):
    """Return (header, payload, signing_input, signature) for a compact JWS, else None."""
    parts = value.split(".")
    if len(parts) != 3:
        return None
    header = _json_object(_b64url_decode(parts[0]))
    payload = _json_object(_b64url_decode(parts[1]))
    signature = _b64url_decode(parts[2])
    if header is None or payload is None or signature is None:
        return None
    return header, payload, f"{parts[0]}.{parts[1]}".encode("ascii"), signature


def _hs256_valid(signing_input: bytes, signature: bytes, secret: str) -> bool:
    expected = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return hmac.compare_digest(expected, signature)


def _redact(node: Any) -> Any:
    """Replace the value of any sensitive-looking JSON key, recursively."""
    if isinstance(node, dict):
        return {
            key: "[redacted]"
            if any(part in str(key).lower() for part in SENSITIVE_KEY_PARTS)
            else _redact(value)
            for key, value in node.items()
        }
    if isinstance(node, list):
        return [_redact(item) for item in node]
    return node


# --------------------------------------------------------------------------
# Event parsing (shared by the processor and the capture sanitizer)
# --------------------------------------------------------------------------


def _wrapper_key(node: dict) -> Optional[str]:
    if "events" in node:
        return "events"
    if "data" in node and not any(k in node for k in ("event", "category", "subject")):
        return "data"
    return None


def _unwrap(node: Any, depth: int) -> list:
    if isinstance(node, list):
        events: list = []
        for item in node:
            if not isinstance(item, dict):
                raise ValueError("a list member is not an object")
            events.extend(_unwrap(item, depth))
        return events
    if not isinstance(node, dict):
        raise ValueError("expected an object or a list of objects")
    key = _wrapper_key(node)
    if key is None:
        if not any(k in node for k in EVENT_KEYS):
            raise ValueError("object has no recognized event fields")
        return [node]
    if depth >= MAX_WRAPPER_DEPTH:
        raise ValueError("wrappers are nested too deeply")
    return _unwrap(node[key], depth + 1)


def events_from_json(parsed: Any) -> list:
    events = _unwrap(parsed, 0)
    if not events:
        raise ValueError("no events found")
    if len(events) > MAX_EVENTS_PER_MESSAGE:
        raise ValueError("too many events in one message")
    return events


def parse_events(body_text: str) -> list:
    """Return the list of events in a delivery body.

    A body that cannot be read as events raises ValueError, so the queue retries
    the message and then moves it to the poison queue.
    """
    try:
        parsed = json.loads(body_text)
    except (ValueError, RecursionError) as exc:
        raise ValueError("body is not valid JSON") from exc
    return events_from_json(parsed)


def describe_shape(body_text: str) -> str:
    """One-line summary of how parse_events reads a body, for the capture record."""
    try:
        parsed = json.loads(body_text)
    except (ValueError, RecursionError):
        return "not JSON"
    try:
        count = len(events_from_json(parsed))
    except ValueError:
        if isinstance(parsed, dict):
            return f"unrecognized: top-level keys {sorted(parsed)[:20]}"
        return f"unrecognized: JSON {type(parsed).__name__}"
    noun = "event" if count == 1 else "events"
    if isinstance(parsed, list):
        return f"list of {count} {noun}"
    key = _wrapper_key(parsed)
    if key:
        return f"object wrapped in '{key}' with {count} {noun}"
    return "single event"


# --------------------------------------------------------------------------
# Receiver
# --------------------------------------------------------------------------


def _finish(mode: str, status: int, text: str, size: int) -> tuple:
    log.info("webhook mode=%s status=%d bytes=%d outcome=%s", mode, status, size, text)
    return status, text


def _check_jwt(value: str, secret: str, now: datetime) -> bool:
    # The audit event webhook sends this header as an HS256 JWT signed with the
    # secret key entered in the Console. This check accepts an HS256 JWT that is
    # signed with the shared secret and has an exp claim in the future.
    parts = _split_jws(value)
    if parts is None:
        return False
    header, payload, signing_input, signature = parts
    if header.get("alg") != "HS256":
        return False
    if not _hs256_valid(signing_input, signature, secret):
        return False
    exp = payload.get("exp")
    if not isinstance(exp, (int, float)) or isinstance(exp, bool):
        return False
    return exp > now.timestamp()


def handle_delivery(
    headers: Any,
    body: bytes,
    settings: WebhookSettings,
    enqueue: Callable[[str], None],
    capture_store: Optional[Callable[[dict], None]] = None,
    now: Optional[datetime] = None,
) -> tuple:
    """Authenticate one delivery and queue it. Returns (status code, response text)."""
    mode = settings.auth_mode
    size = len(body)
    moment = _utc(now)
    headers = normalize_headers(headers)

    if mode not in AUTH_MODES:
        log.error("WEBHOOK_AUTH_MODE is not one of %s; refusing all deliveries", AUTH_MODES)
        return _finish(mode, 503, "not configured", size)

    # The size limits apply to both modes and are checked before any parsing and before
    # the credential, so they never depend on it.
    declared = headers.get("content-length", "")
    if declared.isascii() and declared.isdigit():
        # A header of more than 18 digits is larger than any body limit, and int() rejects
        # digit strings of several thousand characters.
        declared_size = int(declared) if len(declared) <= 18 else settings.max_body_bytes + 1
    else:
        declared_size = 0
    if size > settings.max_body_bytes or declared_size > settings.max_body_bytes:
        return _finish(mode, 413, "payload too large", size)

    if mode == "capture":
        # Capture never enqueues, so unauthenticated content cannot reach Sentinel.
        # This mode forwards nothing to Sentinel.
        if capture_store is None:
            log.error("Capture mode is on but no capture store is available")
            return _finish(mode, 503, "not configured", size)
        try:
            capture_store(sanitize_capture(headers, body, settings, moment))
        except Exception as exc:
            log.error("Capture failed: %s", type(exc).__name__)
            return _finish(mode, 500, "capture failed", size)
        return _finish(mode, 200, "captured", size)

    if not settings.secret_configured:
        log.error("WEBHOOK_SECRET is empty or an unresolved Key Vault reference")
        return _finish(mode, 503, "not configured", size)

    presented = headers.get(SECRET_HEADER, "")
    if not _check_jwt(presented, settings.secret, moment):
        return _finish(mode, 401, "unauthorized", size)

    try:
        body_text = body.decode("utf-8")
    except UnicodeDecodeError:
        return _finish(mode, 400, "body is not UTF-8", size)

    envelope = json.dumps(
        {
            "v": 1,
            "received": _iso(moment),
            "content_type": headers.get("content-type", ""),
            "headers": _safe_headers(headers),
            "body": body_text,
        },
        ensure_ascii=True,
    )
    if len(envelope) > settings.max_envelope_chars:
        return _finish(mode, 413, "payload too large", size)

    try:
        enqueue(envelope)
    except Exception as exc:
        log.error("Enqueue failed: %s", type(exc).__name__)
        return _finish(mode, 503, "enqueue failed", size)
    return _finish(mode, 200, "ok", size)


# --------------------------------------------------------------------------
# Capture
# --------------------------------------------------------------------------


def _clip(text: str, limit: int = CAPTURE_PROPERTY_LIMIT) -> str:
    return text if len(text) <= limit else text[:limit]


def _auth_scheme(value: str) -> str:
    """First word of an Authorization header, never its credentials."""
    word, _, rest = value.strip().partition(" ")
    if not rest.strip():
        return "(no scheme)"
    return word[:20]


def _secret_header_report(value: Optional[str], settings: WebhookSettings) -> dict:
    """Describe the x-webhook-secret header without ever storing its value."""
    configured = settings.secret_configured
    report: dict = {
        "present": value is not None,
        "has_three_dot_separated_base64url_parts": False,
        "jwt_header": None,
        "jwt_payload": None,
        "hs256_signature_valid_with_configured_secret": None,
    }
    if value is None:
        return report
    parts = value.split(".")
    report["has_three_dot_separated_base64url_parts"] = len(parts) == 3 and all(
        _b64url_decode(p) is not None for p in parts
    )
    jws = _split_jws(value)
    if jws is not None:
        header, payload, signing_input, signature = jws
        report["jwt_header"] = _redact(header)
        report["jwt_payload"] = _redact(payload)
        if header.get("alg") == "HS256" and configured:
            report["hs256_signature_valid_with_configured_secret"] = _hs256_valid(
                signing_input, signature, settings.secret
            )
    return report


def _capture_body(body: bytes, limit: int) -> tuple:
    """Return (text, truncated) for the stored body, with sensitive keys redacted."""
    if len(body) > CAPTURE_PARSE_LIMIT:
        text = _SENSITIVE_PAIR.sub(r'\1"[redacted]"', body[:limit].decode("utf-8", "replace"))
        return text, True
    raw = body.decode("utf-8", "replace")
    jws = _split_jws(raw.strip())
    try:
        if jws is not None:
            text = json.dumps(
                {"jws_header": _redact(jws[0]), "jws_payload": _redact(jws[1])}, indent=2
            )
        else:
            text = json.dumps(_redact(json.loads(raw)), indent=2)
    except (ValueError, RecursionError):
        text = _SENSITIVE_PAIR.sub(r'\1"[redacted]"', raw)
    return text[:limit], len(text) > limit


def sanitize_capture(headers: Any, body: bytes, settings: WebhookSettings, now: datetime) -> dict:
    """Build the record capture mode stores. It never holds a secret or a signature."""
    headers = normalize_headers(headers)
    moment = _utc(now)
    limit = min(settings.max_body_bytes, CAPTURE_BODY_LIMIT)
    text, truncated = _capture_body(body, limit)
    truncated = truncated or len(body) > settings.max_body_bytes

    jws = _split_jws(body.decode("utf-8", "replace").strip())
    if len(body) > CAPTURE_PARSE_LIMIT:
        shape = "body too large to analyze"
    elif jws is not None:
        shape = "compact JWS; payload is " + describe_shape(json.dumps(jws[1]))
    else:
        shape = describe_shape(body.decode("utf-8", "replace"))

    safe = {name: value[:500] for name, value in _safe_headers(headers).items()}
    secret_value = headers.get(SECRET_HEADER)
    return {
        "received_utc": _iso(moment),
        "retain_until_utc": _iso(moment + timedelta(days=settings.capture_retention_days)),
        "content_type": _clip(headers.get("content-type", ""), 500),
        "body_bytes": len(body),
        "body_truncated": truncated,
        "header_names": _clip(",".join(sorted(headers))),
        "safe_headers": json.dumps(safe),
        "auth_scheme": _auth_scheme(headers["authorization"]) if "authorization" in headers else "",
        "secret_header": _clip(json.dumps(_secret_header_report(secret_value, settings))),
        "body": text,
        "body_shape": _clip(shape, 1000),
    }


class TableCaptureStore:
    """Keeps a few recent capture records in Table Storage, newest first."""

    PARTITION = "capture"

    def __init__(
        self,
        account_url: str,
        table_name: str,
        max_records: int,
        retention_days: int,
        table: Any = None,
    ):
        self._account_url = account_url
        self._table_name = table_name
        self._max_records = max_records
        self._retention_days = retention_days
        self._table = table

    def _get_table(self) -> Any:
        if self._table is None:
            from azure.data.tables import TableServiceClient
            from azure.identity import DefaultAzureCredential

            service = TableServiceClient(
                endpoint=self._account_url, credential=DefaultAzureCredential()
            )
            self._table = service.create_table_if_not_exists(self._table_name)
        return self._table

    @staticmethod
    def _expired(retain_until: Any, now: datetime) -> bool:
        try:
            return datetime.fromisoformat(str(retain_until)) <= now
        except ValueError:
            return True

    def __call__(self, record: dict) -> None:
        table = self._get_table()
        now = datetime.now(timezone.utc)
        live = 0
        entities = table.query_entities(
            f"PartitionKey eq '{self.PARTITION}'", select=["RowKey", "retain_until_utc"]
        )
        for entity in list(entities):
            if self._expired(entity.get("retain_until_utc"), now):
                table.delete_entity(self.PARTITION, entity["RowKey"])
            else:
                live += 1
        if live >= self._max_records:
            log.info("Capture table already holds %d records; not storing this delivery", live)
            return
        reverse_ms = 9_999_999_999_999 - int(now.timestamp() * 1000)
        row_key = f"{reverse_ms:013d}-{secrets.token_hex(3)}"
        table.create_entity({"PartitionKey": self.PARTITION, "RowKey": row_key, **record})


# --------------------------------------------------------------------------
# Processor
# --------------------------------------------------------------------------


def _received_ms(envelope: dict) -> Optional[int]:
    try:
        return int(datetime.fromisoformat(envelope["received"]).timestamp() * 1000)
    except (KeyError, TypeError, ValueError):
        return None


def process_message(text: str, uploader: Callable[[list], None], *, now_ms: Optional[int] = None) -> int:
    """Parse one queued envelope and upload its events. Returns the row count.

    Raises ValueError for a malformed envelope or an unusable body, and lets
    uploader errors through, so the queue retries and finally poisons the message.
    """
    envelope = json.loads(text)
    if not isinstance(envelope, dict) or not isinstance(envelope.get("body"), str):
        raise ValueError("envelope must be an object with a string body")
    events = parse_events(envelope["body"])
    if now_ms is None:
        now_ms = _received_ms(envelope)
    rows = [poller.to_row(e, now_ms=now_ms, channel="webhook") for e in events]
    uploader(rows)
    return len(rows)


def process_with_poison_log(
    text: str,
    uploader: Callable[[list], None],
    dequeue_count: int,
    message_id: str,
    max_dequeue: int,
) -> int:
    """Run process_message and log a searchable line when the last attempt fails."""
    try:
        return process_message(text, uploader)
    except Exception as exc:
        if dequeue_count >= max_dequeue:
            log.error(
                "WEBHOOK_POISON: message %s failed on attempt %d with %s and moves to the "
                "poison queue. Alert on this message.",
                message_id, dequeue_count, type(exc).__name__,
            )
        else:
            log.warning(
                "Webhook message %s failed on attempt %d with %s; it will be retried",
                message_id, dequeue_count, type(exc).__name__,
            )
        raise
