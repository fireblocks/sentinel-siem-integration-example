import base64
import hashlib
import hmac
import json
import sys
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "function"))

import poller  # noqa: E402
import webhook  # noqa: E402

SECRET = "test-secret-value"
NOW = datetime(2027, 1, 15, 8, 0, 0, tzinfo=timezone.utc)
NOW_MS = int(NOW.timestamp() * 1000)
EVENT = {
    "id": "evt-1", "timestamp": NOW_MS - 5_000, "createdAt": "2027-01-15T07:59:55Z",
    "user": "someone@example.test", "subject": "Workspace", "event": "Login",
    "category": "Security", "tenantId": "tenant-test", "userId": "user-test",
}


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def make_jwt(secret=SECRET, header=None, payload=None, signature=None) -> str:
    header = {"alg": "HS256", "typ": "JWT"} if header is None else header
    payload = {"exp": int(NOW.timestamp()) + 300} if payload is None else payload
    signing = f"{b64url(json.dumps(header).encode())}.{b64url(json.dumps(payload).encode())}"
    if signature is None:
        signature = hmac.new(secret.encode(), signing.encode(), hashlib.sha256).digest()
    return f"{signing}.{b64url(signature)}"


def settings(**overrides) -> webhook.WebhookSettings:
    base = dict(auth_mode="jwt", secret=SECRET)
    base.update(overrides)
    return webhook.WebhookSettings(**base)


class Queue:
    def __init__(self):
        self.messages = []

    def __call__(self, text):
        self.messages.append(text)


class CaptureSink:
    def __init__(self):
        self.records = []

    def __call__(self, record):
        self.records.append(record)


def auth(**kwargs) -> dict:
    return {"x-webhook-secret": make_jwt(**kwargs)}


def deliver(headers=None, body=b"{}", cfg=None, queue=None, store=None):
    queue = Queue() if queue is None else queue
    code, text = webhook.handle_delivery(
        headers or {}, body, cfg or settings(), queue, store, NOW
    )
    return code, text, queue


class ReceiverTests(unittest.TestCase):
    def test_valid_token_is_accepted(self):
        code, text, queue = deliver(auth(), b'{"id": "1"}')
        self.assertEqual((code, text), (200, "ok"))
        self.assertEqual(len(queue.messages), 1)

    def test_missing_and_invalid_values_are_rejected_with_a_fixed_body(self):
        for headers in (
            {"x-webhook-secret": "wrong"},
            {},
            {"x-webhook-secret": ""},
            {"x-webhook-secret": "café-\ud800"},
            {"x-webhook-secret": "☃☃"},
            {"x-webhook-secret": SECRET},
        ):
            with self.subTest(headers=headers):
                code, text, queue = deliver(headers)
                self.assertEqual((code, text), (401, "unauthorized"))
                self.assertEqual(queue.messages, [])

    def test_compare_digest_is_used(self):
        real = hmac.compare_digest
        with mock.patch.object(webhook.hmac, "compare_digest", side_effect=real) as spy:
            code, _, _ = deliver(auth())
        self.assertEqual(code, 200)
        spy.assert_called()
        args = spy.call_args[0]
        self.assertTrue(all(isinstance(a, bytes) for a in args))

    def test_unknown_mode_fails_closed(self):
        with self.assertLogs("fb-sentinel", level="ERROR"):
            code, _, queue = deliver(auth(), cfg=settings(auth_mode="open"))
        self.assertEqual(code, 503)
        self.assertEqual(queue.messages, [])

    def test_missing_secret_returns_503_and_logs_no_value(self):
        for secret in ("", "@Microsoft.KeyVault(SecretUri=https://vault.example.test/secrets/x)"):
            with self.subTest(secret=secret):
                with self.assertLogs("fb-sentinel", level="ERROR") as logs:
                    code, text, queue = deliver(auth(), cfg=settings(secret=secret))
                self.assertEqual((code, text), (503, "not configured"))
                self.assertEqual(queue.messages, [])
                self.assertNotIn("vault.example.test", "\n".join(logs.output))

    def test_the_header_name_is_case_insensitive(self):
        code, _, _ = deliver([("X-WEBHOOK-SECRET", make_jwt())])
        self.assertEqual(code, 200)


class SizeLimitTests(unittest.TestCase):
    def test_oversize_body_is_413_before_the_credential_is_checked(self):
        cfg = settings(max_body_bytes=10)
        for headers in ({"x-webhook-secret": "wrong"}, auth(), {}):
            with mock.patch.object(webhook, "_check_jwt") as check:
                code, _, queue = deliver(headers, b"x" * 11, cfg)
            self.assertEqual(code, 413)
            self.assertEqual(queue.messages, [])
            check.assert_not_called()

    def test_declared_content_length_above_max_is_413(self):
        code, _, queue = deliver(
            {**auth(), "Content-Length": "999999"}, b"{}", settings(max_body_bytes=100)
        )
        self.assertEqual(code, 413)
        self.assertEqual(queue.messages, [])

    def test_content_length_with_thousands_of_digits_is_413(self):
        code, _, queue = deliver({**auth(), "content-length": "9" * 5000})
        self.assertEqual(code, 413)
        self.assertEqual(queue.messages, [])

    def test_unusable_content_length_is_ignored(self):
        code, _, _ = deliver({**auth(), "content-length": "²"})
        self.assertEqual(code, 200)

    def test_envelope_too_large_is_413(self):
        cfg = settings(max_envelope_chars=100)
        code, _, queue = deliver(auth(), b"y" * 200, cfg)
        self.assertEqual(code, 413)
        self.assertEqual(queue.messages, [])

    def test_non_utf8_body_is_400(self):
        code, _, queue = deliver(auth(), b"\xff\xfe\xfa")
        self.assertEqual(code, 400)
        self.assertEqual(queue.messages, [])


class EnqueueTests(unittest.TestCase):
    def test_enqueue_failure_is_503_and_logs_only_the_exception_type(self):
        def boom(_text):
            raise RuntimeError(f"queue down {SECRET} sensitive-body-marker")

        body = b'{"id": "sensitive-body-marker"}'
        with self.assertLogs("fb-sentinel", level="INFO") as logs:
            code, text = webhook.handle_delivery(
                auth(), body, settings(), boom, None, NOW
            )
        self.assertEqual((code, text), (503, "enqueue failed"))
        joined = "\n".join(logs.output)
        self.assertIn("RuntimeError", joined)
        self.assertNotIn(SECRET, joined)
        self.assertNotIn("sensitive-body-marker", joined)

    def test_success_queues_one_envelope_with_only_safe_headers(self):
        headers = {
            "x-webhook-secret": make_jwt(),
            "Authorization": "Bearer test-bearer-value",
            "Cookie": "session=test-cookie-value",
            "x-api-key": "test-api-key-value",
            "Content-Type": "application/json",
            "User-Agent": "test-agent",
            "X-Forwarded-For": "192.0.2.1",
        }
        body = '{"id": "1", "note": "café"}'.encode()
        code, _, queue = deliver(headers, body)
        self.assertEqual(code, 200)
        self.assertEqual(len(queue.messages), 1)
        text = queue.messages[0]
        for forbidden in (SECRET, "test-bearer-value", "test-cookie-value", "test-api-key-value"):
            self.assertNotIn(forbidden, text)
        self.assertTrue(text.isascii())
        envelope = json.loads(text)
        self.assertEqual(envelope["v"], 1)
        self.assertEqual(envelope["received"], "2027-01-15T08:00:00+00:00")
        self.assertEqual(envelope["content_type"], "application/json")
        self.assertEqual(envelope["body"], body.decode())
        self.assertEqual(
            envelope["headers"],
            {"content-type": "application/json", "user-agent": "test-agent",
             "x-forwarded-for": "192.0.2.1"},
        )


class JwtModeTests(unittest.TestCase):
    def check(self, value):
        code, _, queue = deliver({"x-webhook-secret": value})
        return code, queue

    def test_valid_hs256_is_accepted(self):
        code, queue = self.check(make_jwt())
        self.assertEqual(code, 200)
        self.assertEqual(len(queue.messages), 1)

    def test_missing_or_non_numeric_exp_is_rejected(self):
        for payload in ({"sub": "x"}, {"exp": "soon"}, {"exp": True}):
            with self.subTest(payload=payload):
                self.assertEqual(self.check(make_jwt(payload=payload))[0], 401)

    def test_tampered_signature_is_rejected(self):
        token = make_jwt()
        self.assertEqual(self.check(token[:-2] + ("AA" if token[-2:] != "AA" else "BB"))[0], 401)

    def test_wrong_secret_is_rejected(self):
        self.assertEqual(self.check(make_jwt(secret="another-test-secret"))[0], 401)

    def test_alg_none_and_other_algs_are_rejected(self):
        for alg in ("none", "HS512", "RS256"):
            with self.subTest(alg=alg):
                self.assertEqual(self.check(make_jwt(header={"alg": alg}))[0], 401)
        unsigned = f"{b64url(b'{\"alg\":\"none\"}')}.{b64url(b'{}')}."
        self.assertEqual(self.check(unsigned)[0], 401)

    def test_expired_is_rejected(self):
        past = int(NOW.timestamp())
        self.assertEqual(self.check(make_jwt(payload={"exp": past - 120}))[0], 401)
        self.assertEqual(self.check(make_jwt(payload={"exp": past - 30}))[0], 401)
        self.assertEqual(self.check(make_jwt(payload={"exp": past + 30}))[0], 200)

    def test_two_part_and_garbage_values_are_rejected(self):
        two_part = ".".join(make_jwt().split(".")[:2])
        for value in (two_part, "not-a-jwt", "", "a.b.c", "a.b.c.d"):
            with self.subTest(value=value):
                self.assertEqual(self.check(value)[0], 401)

    def test_raw_secret_is_not_a_jwt(self):
        self.assertEqual(self.check(SECRET)[0], 401)


class CaptureModeTests(unittest.TestCase):
    def capture(self, headers=None, body=b"{}", cfg=None, store=None):
        store = CaptureSink() if store is None else store
        cfg = cfg or settings(auth_mode="capture")
        queue = Queue()
        code, text = webhook.handle_delivery(headers or {}, body, cfg, queue, store, NOW)
        return code, text, queue, store

    def test_accepts_anything_and_never_enqueues(self):
        code, text, queue, store = self.capture({"x-webhook-secret": "wrong"}, b"\xff not json")
        self.assertEqual((code, text), (200, "captured"))
        self.assertEqual(queue.messages, [])
        self.assertEqual(len(store.records), 1)

    def test_a_raw_secret_header_is_reported_without_the_value(self):
        _, _, _, store = self.capture({"X-Webhook-Secret": SECRET})
        record = store.records[0]
        self.assertNotIn(SECRET, json.dumps(record))
        report = json.loads(record["secret_header"])
        self.assertTrue(report["present"])
        self.assertFalse(report["has_three_dot_separated_base64url_parts"])
        self.assertIsNone(report["jwt_header"])
        self.assertIsNone(report["hs256_signature_valid_with_configured_secret"])

    def test_jwt_header_is_decoded_and_the_signature_is_not_stored(self):
        token = make_jwt(payload={"exp": 4_102_444_800, "iss": "test-issuer"})
        signature = token.rsplit(".", 1)[1]
        _, _, _, store = self.capture({"x-webhook-secret": token})
        record = store.records[0]
        dumped = json.dumps(record)
        self.assertNotIn(signature, dumped)
        self.assertNotIn(token, dumped)
        report = json.loads(record["secret_header"])
        self.assertTrue(report["has_three_dot_separated_base64url_parts"])
        self.assertEqual(report["jwt_header"]["alg"], "HS256")
        self.assertEqual(report["jwt_payload"]["iss"], "test-issuer")
        self.assertTrue(report["hs256_signature_valid_with_configured_secret"])

    def test_jwt_signed_with_another_secret_reports_invalid(self):
        _, _, _, store = self.capture({"x-webhook-secret": make_jwt(secret="another-test-secret")})
        report = json.loads(store.records[0]["secret_header"])
        self.assertFalse(report["hs256_signature_valid_with_configured_secret"])

    def test_booleans_are_null_without_a_configured_secret(self):
        cfg = settings(auth_mode="capture", secret="")
        _, _, _, store = self.capture({"x-webhook-secret": make_jwt()}, cfg=cfg)
        report = json.loads(store.records[0]["secret_header"])
        self.assertIsNone(report["hs256_signature_valid_with_configured_secret"])
        self.assertEqual(report["jwt_header"]["alg"], "HS256")

    def test_missing_secret_header_is_reported_as_absent(self):
        _, _, _, store = self.capture({})
        report = json.loads(store.records[0]["secret_header"])
        self.assertFalse(report["present"])

    def test_header_names_are_listed_but_unsafe_values_are_not_stored(self):
        basic = base64.b64encode(b"placeholder-user:placeholder-pass").decode()
        headers = {
            "Cookie": "session=test-cookie-value",
            "Authorization": f"Basic {basic}",
            "Content-Type": "application/json",
            "User-Agent": "test-agent",
        }
        _, _, _, store = self.capture(headers)
        record = store.records[0]
        dumped = json.dumps(record)
        self.assertEqual(record["header_names"], "authorization,content-type,cookie,user-agent")
        self.assertNotIn("test-cookie-value", dumped)
        self.assertNotIn(basic, dumped)
        self.assertEqual(record["auth_scheme"], "Basic")
        self.assertEqual(record["content_type"], "application/json")
        self.assertEqual(
            json.loads(record["safe_headers"]),
            {"content-type": "application/json", "user-agent": "test-agent"},
        )

    def test_a_bare_authorization_credential_is_never_stored_as_the_scheme(self):
        _, _, _, store = self.capture({"Authorization": "test-bare-credential"})
        self.assertNotIn("test-bare-credential", json.dumps(store.records[0]))

    def test_no_authorization_header_gives_an_empty_scheme(self):
        _, _, _, store = self.capture({})
        self.assertEqual(store.records[0]["auth_scheme"], "")

    def test_sensitive_json_keys_are_redacted_recursively(self):
        body = json.dumps({
            "events": [{"id": "1", "apiToken": "test-token-value",
                        "nested": {"client_secret": "test-nested-secret", "ok": "visible"}}],
            "Signature": "test-signature-value",
        }).encode()
        _, _, _, store = self.capture(body=body)
        record = store.records[0]
        for value in ("test-token-value", "test-nested-secret", "test-signature-value"):
            self.assertNotIn(value, record["body"])
        self.assertIn("visible", record["body"])
        self.assertIn("[redacted]", record["body"])
        self.assertIn("\n  ", record["body"])
        self.assertEqual(record["body_shape"], "object wrapped in 'events' with 1 event")

    def test_credential_style_key_names_are_redacted_in_json_and_in_text(self):
        names = ("apiKey", "api_key", "credential", "passphrase", "seedPhrase",
                 "mnemonic", "otp", "Cookie")
        values = {name: f"test-value-{i}" for i, name in enumerate(names)}
        _, _, _, store = self.capture(body=json.dumps({"id": "1", **values, "ok": "visible"}).encode())
        body = store.records[0]["body"]
        for value in values.values():
            self.assertNotIn(value, body)
        self.assertIn("visible", body)
        text = ", ".join(f'"{name}": "{value}"' for name, value in values.items()) + ', "x": '
        _, _, _, store = self.capture(body=text.encode())
        for value in values.values():
            self.assertNotIn(value, store.records[0]["body"])

    def test_unparseable_text_is_still_scrubbed_for_sensitive_pairs(self):
        body = b'{"id": "1", "password": "test-password-value", "x": '
        _, _, _, store = self.capture(body=body)
        self.assertNotIn("test-password-value", store.records[0]["body"])
        self.assertEqual(store.records[0]["body_shape"], "not JSON")

    def test_a_body_that_is_a_jws_is_stored_decoded_without_the_signature(self):
        token = make_jwt(payload={"events": [EVENT], "exp": 4_102_444_800})
        signature = token.rsplit(".", 1)[1]
        _, _, _, store = self.capture(body=token.encode())
        record = store.records[0]
        self.assertNotIn(signature, json.dumps(record))
        self.assertNotIn(token, json.dumps(record))
        decoded = json.loads(record["body"])
        self.assertEqual(decoded["jws_header"]["alg"], "HS256")
        self.assertEqual(decoded["jws_payload"]["events"][0]["id"], "evt-1")
        self.assertIn("compact JWS", record["body_shape"])
        self.assertIn("1 event", record["body_shape"])

    def test_store_failure_returns_500_and_logs_the_type_only(self):
        def boom(_record):
            raise OSError("detail with test-secret-value")

        with self.assertLogs("fb-sentinel", level="INFO") as logs:
            code, _, queue, _ = self.capture(store=boom)
        self.assertEqual(code, 500)
        self.assertEqual(queue.messages, [])
        self.assertIn("OSError", "\n".join(logs.output))
        self.assertNotIn("test-secret-value", "\n".join(logs.output))

    def test_oversized_body_is_413_and_nothing_is_stored(self):
        cfg = settings(auth_mode="capture", max_body_bytes=50)
        code, text, queue, store = self.capture(body=b"z" * 500, cfg=cfg)
        self.assertEqual((code, text), (413, "payload too large"))
        self.assertEqual(queue.messages, [])
        self.assertEqual(store.records, [])

    def test_declared_content_length_above_max_is_413_in_capture_mode(self):
        for declared in ("999999", "9" * 5000):
            with self.subTest(digits=len(declared)):
                code, _, _, store = self.capture({"Content-Length": declared}, b"{}")
                self.assertEqual(code, 413)
                self.assertEqual(store.records, [])

    def test_crafted_oversized_body_is_413_in_under_a_second(self):
        body = ('"' + "secret" * 50_000).encode()
        started = time.perf_counter()
        code, _, _, store = self.capture(body=body)
        self.assertEqual(code, 413)
        self.assertEqual(store.records, [])
        self.assertLess(time.perf_counter() - started, 1.0)

    def test_crafted_body_within_the_limit_is_processed_in_under_a_second(self):
        body = ('"' + "secret" * 3_333).encode()
        self.assertLess(len(body), 20_100)
        started = time.perf_counter()
        code, _, _, store = self.capture(body=body)
        self.assertEqual(code, 200)
        self.assertLess(time.perf_counter() - started, 1.0)
        self.assertEqual(len(store.records), 1)

    def test_redaction_pattern_runs_in_linear_time(self):
        crafted = '"' + "secret" * 50_000 + '":' + '"x' * 50_000
        started = time.perf_counter()
        webhook._SENSITIVE_PAIR.sub(r'\1"[redacted]"', crafted)
        self.assertLess(time.perf_counter() - started, 1.0)

    def test_non_json_pairs_are_redacted_and_other_text_is_kept(self):
        body = b'{"id": "1", "apiToken": "test-token-value", "note": "kept", "x": '
        _, _, _, store = self.capture(body=body)
        text = store.records[0]["body"]
        self.assertNotIn("test-token-value", text)
        self.assertIn('"apiToken": "[redacted]"', text)
        self.assertIn('"note": "kept"', text)

    def test_record_values_are_table_safe(self):
        body = json.dumps({"id": "1", "pad": "p" * 100_000}).encode()
        cfg = settings(auth_mode="capture", max_body_bytes=200_000)
        _, _, _, store = self.capture(body=body, cfg=cfg)
        record = store.records[0]
        for key, value in record.items():
            self.assertIsInstance(value, (str, bool, int, float), key)
            if isinstance(value, str):
                self.assertLess(len(value), 30_000, key)
        self.assertTrue(record["body_truncated"])
        self.assertEqual(
            record["retain_until_utc"],
            (NOW + timedelta(days=7)).isoformat(timespec="seconds"),
        )

    def test_missing_store_is_503(self):
        with self.assertLogs("fb-sentinel", level="ERROR"):
            code, _ = webhook.handle_delivery(
                {}, b"{}", settings(auth_mode="capture"), Queue(), None, NOW
            )
        self.assertEqual(code, 503)


class ParseEventsTests(unittest.TestCase):
    def parse(self, value):
        return webhook.parse_events(json.dumps(value))

    def test_single_event(self):
        self.assertEqual(self.parse(EVENT), [EVENT])

    def test_list_of_events(self):
        self.assertEqual(self.parse([EVENT, EVENT]), [EVENT, EVENT])

    def test_events_wrapper(self):
        self.assertEqual(self.parse({"events": [EVENT]}), [EVENT])

    def test_data_list_and_data_object(self):
        self.assertEqual(self.parse({"data": [EVENT]}), [EVENT])
        self.assertEqual(self.parse({"data": EVENT}), [EVENT])

    def test_nested_data_events(self):
        self.assertEqual(self.parse({"data": {"events": [EVENT, EVENT]}}), [EVENT, EVENT])

    def test_an_event_with_its_own_data_field_stays_a_single_event(self):
        event = {"event": "Login", "data": {"detail": "x"}}
        self.assertEqual(self.parse(event), [event])

    def test_invalid_json_raises(self):
        with self.assertRaises(ValueError):
            webhook.parse_events("{not json")

    def test_empty_inputs_raise(self):
        for value in ([], {"events": []}, {"data": []}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.parse(value)

    def test_non_dict_members_raise(self):
        for value in ([EVENT, "text"], [1], {"events": [None]}, "text", 5, None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.parse(value)

    def test_more_than_1000_events_raises_but_1000_is_fine(self):
        self.assertEqual(len(self.parse([EVENT] * 1000)), 1000)
        with self.assertRaises(ValueError):
            self.parse([EVENT] * 1001)

    def test_unknown_object_shape_raises(self):
        with self.assertRaises(ValueError):
            self.parse({"hello": "world"})

    def test_wrappers_nested_too_deeply_raise(self):
        value = {"data": {"data": {"data": {"data": [EVENT]}}}}
        with self.assertRaises(ValueError):
            self.parse(value)

    def test_shape_descriptions(self):
        cases = {
            json.dumps([EVENT] * 3): "list of 3 events",
            json.dumps({"events": [EVENT] * 2}): "object wrapped in 'events' with 2 events",
            json.dumps({"data": EVENT}): "object wrapped in 'data' with 1 event",
            json.dumps(EVENT): "single event",
            json.dumps({"b": 1, "a": 2}): "unrecognized: top-level keys ['a', 'b']",
            json.dumps([]): "unrecognized: JSON list",
            "nope": "not JSON",
        }
        for text, expected in cases.items():
            with self.subTest(expected=expected):
                self.assertEqual(webhook.describe_shape(text), expected)


def envelope_for(body: str) -> str:
    return json.dumps({"v": 1, "received": "2027-01-15T08:00:00+00:00", "body": body})


class ProcessMessageTests(unittest.TestCase):
    def test_rows_carry_the_webhook_channel_and_reuse_to_row(self):
        sent = []
        count = webhook.process_message(
            envelope_for(json.dumps({"events": [EVENT]})), sent.extend, now_ms=NOW_MS
        )
        self.assertEqual(count, 1)
        self.assertEqual(sent[0]["Channel"], "webhook")
        self.assertEqual(sent[0], poller.to_row(EVENT, now_ms=NOW_MS, channel="webhook"))

    def test_missing_timestamp_falls_back_to_the_received_time(self):
        sent = []
        webhook.process_message(envelope_for(json.dumps({"id": "x", "event": "e"})), sent.extend)
        self.assertEqual(sent[0]["TimeGenerated"], "2027-01-15T08:00:00Z")

    def test_uploader_failure_propagates(self):
        def boom(_rows):
            raise RuntimeError("ingestion unavailable")

        with self.assertRaises(RuntimeError):
            webhook.process_message(envelope_for(json.dumps(EVENT)), boom)

    def test_malformed_envelopes_raise(self):
        for text in ("not json", "[]", json.dumps({"v": 1}), json.dumps({"body": 5}),
                     envelope_for("not json"), envelope_for("[]")):
            with self.subTest(text=text), self.assertRaises(ValueError):
                webhook.process_message(text, lambda rows: None)


class PoisonLogTests(unittest.TestCase):
    BAD = envelope_for('{"hello": "sensitive-body-marker"}')

    def run_failing(self, dequeue_count):
        with self.assertLogs("fb-sentinel", level="INFO") as logs:
            with self.assertRaises(ValueError):
                webhook.process_with_poison_log(
                    self.BAD, lambda rows: None, dequeue_count, "msg-1", 5
                )
            # assertLogs needs at least one record.
            webhook.log.info("end of test")
        return "\n".join(logs.output)

    def test_no_poison_line_before_the_last_attempt(self):
        self.assertNotIn("WEBHOOK_POISON:", self.run_failing(4))

    def test_poison_line_at_and_after_the_last_attempt(self):
        for count in (5, 6):
            output = self.run_failing(count)
            self.assertIn("WEBHOOK_POISON:", output)
            self.assertIn("msg-1", output)
            self.assertIn("ValueError", output)
            self.assertNotIn("sensitive-body-marker", output)

    def test_success_returns_the_row_count(self):
        n = webhook.process_with_poison_log(
            envelope_for(json.dumps(EVENT)), lambda rows: None, 1, "msg-2", 5
        )
        self.assertEqual(n, 1)


class FakeTable:
    def __init__(self):
        self.entities = {}
        self.deleted = []

    def query_entities(self, query_filter, **_):
        return [dict(e) for _, e in sorted(self.entities.items())]

    def delete_entity(self, partition_key, row_key):
        self.deleted.append(row_key)
        del self.entities[row_key]

    def create_entity(self, entity):
        self.entities[entity["RowKey"]] = dict(entity)


class CaptureStoreTests(unittest.TestCase):
    def record(self, days_from_now):
        when = datetime.now(timezone.utc) + timedelta(days=days_from_now)
        return {"retain_until_utc": when.isoformat(timespec="seconds"), "body": "x"}

    def test_writes_with_the_capture_partition_and_a_row_key(self):
        table = FakeTable()
        store = webhook.TableCaptureStore("https://unused.test", "t", 3, 7, table=table)
        store(self.record(7))
        (entity,) = table.entities.values()
        self.assertEqual(entity["PartitionKey"], "capture")
        self.assertEqual(entity["body"], "x")

    def test_newer_records_sort_first(self):
        table = FakeTable()
        store = webhook.TableCaptureStore("https://unused.test", "t", 5, 7, table=table)
        far_future = {"retain_until_utc": "2099-01-01T00:00:00+00:00"}
        with mock.patch.object(webhook, "datetime") as fake_datetime:
            fake_datetime.fromisoformat = datetime.fromisoformat
            fake_datetime.now.return_value = datetime(2027, 1, 1, tzinfo=timezone.utc)
            store({**far_future, "body": "older"})
            fake_datetime.now.return_value = datetime(2027, 1, 2, tzinfo=timezone.utc)
            store({**far_future, "body": "newer"})
        first_key = sorted(table.entities)[0]
        self.assertEqual(table.entities[first_key]["body"], "newer")

    def test_cap_skips_the_write_and_logs(self):
        table = FakeTable()
        store = webhook.TableCaptureStore("https://unused.test", "t", 2, 7, table=table)
        store(self.record(7))
        store(self.record(7))
        with self.assertLogs("fb-sentinel", level="INFO") as logs:
            store(self.record(7))
        self.assertEqual(len(table.entities), 2)
        self.assertIn("not storing", "\n".join(logs.output))

    def test_expired_records_are_deleted_and_free_space(self):
        table = FakeTable()
        table.entities["old"] = {"PartitionKey": "capture", "RowKey": "old",
                                 **self.record(-1)}
        table.entities["junk"] = {"PartitionKey": "capture", "RowKey": "junk",
                                  "retain_until_utc": "not-a-date"}
        store = webhook.TableCaptureStore("https://unused.test", "t", 1, 7, table=table)
        store(self.record(7))
        self.assertEqual(sorted(table.deleted), ["junk", "old"])
        self.assertEqual(len(table.entities), 1)


class SettingsTests(unittest.TestCase):
    def test_defaults(self):
        with mock.patch.dict("os.environ", {}, clear=True):
            cfg = webhook.WebhookSettings.from_env()
        self.assertEqual(cfg.auth_mode, "jwt")
        self.assertEqual(cfg.max_body_bytes, 32_768)
        self.assertEqual(cfg.max_envelope_chars, 45_000)
        self.assertEqual(cfg.capture_max, 10)
        self.assertEqual(cfg.capture_retention_days, 7)
        self.assertEqual(cfg.capture_table, "fbcapture")
        self.assertFalse(cfg.secret_configured)

    def test_values_come_from_the_environment(self):
        env = {"WEBHOOK_AUTH_MODE": " JWT ", "WEBHOOK_SECRET": SECRET,
               "WEBHOOK_MAX_BODY_BYTES": "100", "WEBHOOK_CAPTURE_TABLE": "mytable",
               "STATE_ACCOUNT_URL": "https://account.table.test"}
        with mock.patch.dict("os.environ", env, clear=True):
            cfg = webhook.WebhookSettings.from_env()
        self.assertEqual(cfg.auth_mode, "jwt")
        self.assertTrue(cfg.secret_configured)
        self.assertEqual(cfg.max_body_bytes, 100)
        self.assertEqual(cfg.capture_table, "mytable")
        self.assertEqual(cfg.state_account_url, "https://account.table.test")


# An example delivery with example values.
CONSOLE_DELIVERY = {
    "title": "Webhooks Notification - Created, Example Workspace",
    "description": "Created",
    "createdAt": "Thu Nov 19 2026 13:46:05 GMT+0000 (Coordinated Universal Time)",
    "event": "Created",
    "subject": "Webhooks Notification",
    "category": "Administration",
    "categoryId": "1",
    "notificationSubject": "Webhooks Notification Created",
    "userId": "user-test",
    "workspace": "Example Workspace",
    "user": "Example User",
    "new": "Categories: Administration, Wallets",
    "status": "Enabled",
    "groupName": "Example",
}


class ConsoleDeliveryShapeTests(unittest.TestCase):
    def test_javascript_date_text_becomes_epoch_milliseconds(self):
        expected = int(datetime(2026, 11, 19, 13, 46, 5, tzinfo=timezone.utc).timestamp() * 1000)
        self.assertEqual(poller.to_epoch_ms(CONSOLE_DELIVERY["createdAt"]), expected)

    def test_javascript_date_with_an_offset_is_converted_to_utc(self):
        text = "Thu Nov 19 2026 14:46:05 GMT+0100 (Central European Standard Time)"
        expected = int(datetime(2026, 11, 19, 13, 46, 5, tzinfo=timezone.utc).timestamp() * 1000)
        self.assertEqual(poller.to_epoch_ms(text), expected)

    def test_unparseable_text_still_raises(self):
        with self.assertRaises(ValueError):
            poller.to_epoch_ms("not a date")

    def test_console_delivery_parses_as_a_single_event_and_maps_to_a_row(self):
        events = webhook.parse_events(json.dumps(CONSOLE_DELIVERY))
        self.assertEqual(len(events), 1)
        row = poller.to_row(events[0], now_ms=NOW_MS, channel="webhook")
        self.assertEqual(row["TimeGenerated"], "2026-11-19T13:46:05Z")
        self.assertEqual(row["Category"], "Administration")
        self.assertEqual(row["Subject"], "Webhooks Notification")
        self.assertEqual(row["Event"], "Created")
        self.assertEqual(row["UserId"], "user-test")
        self.assertEqual(row["Channel"], "webhook")
        self.assertEqual(row["Raw"]["workspace"], "Example Workspace")

    def test_event_without_id_gets_a_stable_hash(self):
        first = poller.to_row(dict(CONSOLE_DELIVERY), now_ms=NOW_MS, channel="webhook")["EventId"]
        second = poller.to_row(dict(CONSOLE_DELIVERY), now_ms=NOW_MS + 60_000, channel="webhook")["EventId"]
        self.assertTrue(first.startswith("h-"))
        self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main()
