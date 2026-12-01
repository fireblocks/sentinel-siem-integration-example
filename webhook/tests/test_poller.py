import json
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "function"))

import poller  # noqa: E402


class FakeEvent:
    def __init__(self, data):
        self._data = data

    def model_dump(self, **_):
        return dict(self._data)


class FakeClient:
    """Mimics client.audit_logs.get_audit_logs(...).result().data.data."""

    def __init__(self, events, page_size=None):
        self.audit_logs = self
        self._events = events
        self._page_size = page_size
        self.calls = []

    def get_audit_logs(self, **kwargs):
        self.calls.append(kwargs)
        start = int(kwargs.get("page_cursor") or 0)
        size = self._page_size or len(self._events) or 1
        chunk = self._events[start:start + size]
        more = start + size < len(self._events)
        body = type(
            "Body", (),
            {"data": [FakeEvent(e) for e in chunk], "next": str(start + size) if more else None},
        )
        return type("Future", (), {"result": lambda s: type("Resp", (), {"data": body})()})()


class MemoryState:
    def __init__(self):
        self.saved = None

    def load(self):
        return self.saved

    def save(self, state):
        self.saved = state


NOW = 1_800_000_000_000
EVENTS = [
    {"id": "a", "timestamp": NOW - 30_000, "category": "Security", "event": "x"},
    {"id": "b", "timestamp": NOW - 10_000, "category": "Security", "event": "y"},
]


class TimestampTests(unittest.TestCase):
    def test_seconds_milliseconds_and_iso(self):
        self.assertEqual(poller.to_epoch_ms(1_800_000_000), 1_800_000_000_000)
        self.assertEqual(poller.to_epoch_ms(1_800_000_000_000), 1_800_000_000_000)
        self.assertEqual(poller.to_epoch_ms("2027-01-15T08:00:00Z"), 1_800_000_000_000)
        self.assertEqual(poller.to_epoch_ms("1800000000"), 1_800_000_000_000)


class RunOnceTests(unittest.TestCase):
    def test_first_run_uploads_everything_and_saves_watermark(self):
        sent, state = [], MemoryState()
        n = poller.run_once(
            client=FakeClient(EVENTS), uploader=sent.extend, state=state, now_ms=NOW
        )
        self.assertEqual(n, 2)
        self.assertEqual({r["EventId"] for r in sent}, {"a", "b"})
        self.assertEqual(state.saved["next_start_ms"], NOW - poller.OVERLAP_MS)

    def test_uploaded_rows_carry_the_poll_channel(self):
        sent = []
        poller.run_once(
            client=FakeClient(EVENTS), uploader=sent.extend, state=MemoryState(), now_ms=NOW
        )
        self.assertEqual({r["Channel"] for r in sent}, {"poll"})

    def test_page_cap_uploads_progress_and_resumes(self):
        backlog = [{"id": f"e{i}", "timestamp": NOW - 100_000 + i * 1000} for i in range(6)]
        sent, state = [], MemoryState()
        original = poller.MAX_PAGES
        poller.MAX_PAGES = 2
        try:
            with self.assertLogs("fb-sentinel", level="ERROR") as logs:
                poller.run_once(
                    client=FakeClient(backlog, page_size=2), uploader=sent.extend,
                    state=state, now_ms=NOW,
                )
            self.assertIn("AUDIT_POLL_CAP_HIT", logs.output[0])
            self.assertEqual([r["EventId"] for r in sent], ["e0", "e1", "e2", "e3"])
            # Resumes from the newest fetched event minus the overlap margin.
            self.assertEqual(
                state.saved["next_start_ms"], NOW - 100_000 + 3 * 1000 - poller.OVERLAP_MS
            )

            sent.clear()
            poller.run_once(
                client=FakeClient(backlog[1:], page_size=3), uploader=sent.extend,
                state=state, now_ms=NOW + 60_000,
            )
            # e1 to e3 sit in the overlap and are dropped as already seen.
            self.assertEqual([r["EventId"] for r in sent], ["e4", "e5"])
        finally:
            poller.MAX_PAGES = original

    def test_page_cap_without_usable_timestamps_does_not_advance(self):
        backlog = [{"id": f"n{i}"} for i in range(6)]
        state = MemoryState()
        original = poller.MAX_PAGES
        poller.MAX_PAGES = 2
        try:
            with self.assertLogs("fb-sentinel", level="ERROR"):
                poller.run_once(
                    client=FakeClient(backlog, page_size=2), uploader=lambda rows: None,
                    state=state, now_ms=NOW,
                )
            self.assertEqual(
                state.saved["next_start_ms"], NOW - poller.FIRST_RUN_LOOKBACK_MS
            )
        finally:
            poller.MAX_PAGES = original

    def test_unreadable_timestamp_does_not_block_the_run(self):
        sent, state = [], MemoryState()
        events = [{"id": "bad", "timestamp": "not-a-time"}, EVENTS[0]]
        with self.assertLogs("fb-sentinel", level="WARNING"):
            n = poller.run_once(
                client=FakeClient(events), uploader=sent.extend, state=state, now_ms=NOW
            )
        self.assertEqual(n, 2)

    def test_overlap_does_not_upload_duplicates(self):
        sent, state = [], MemoryState()
        poller.run_once(client=FakeClient(EVENTS), uploader=sent.extend, state=state, now_ms=NOW)
        sent.clear()
        client = FakeClient(EVENTS + [{"id": "c", "timestamp": NOW + 5_000}])
        n = poller.run_once(
            client=client, uploader=sent.extend, state=state, now_ms=NOW + 60_000
        )
        self.assertEqual(n, 1)
        self.assertEqual([r["EventId"] for r in sent], ["c"])
        self.assertEqual(client.calls[0]["start_time"], NOW - poller.OVERLAP_MS)

    def test_failed_upload_keeps_the_watermark(self):
        state = MemoryState()

        def boom(_rows):
            raise RuntimeError("ingestion unavailable")

        with self.assertRaises(RuntimeError):
            poller.run_once(client=FakeClient(EVENTS), uploader=boom, state=state, now_ms=NOW)
        self.assertIsNone(state.saved)


class RowTests(unittest.TestCase):
    def test_row_shape_matches_table_columns(self):
        row = poller.to_row(EVENTS[0], now_ms=NOW)
        self.assertEqual(
            set(row),
            {"TimeGenerated", "EventId", "Category", "Subject", "Event",
             "UserName", "UserId", "FbTenantId", "Synthetic", "Channel", "Raw"},
        )
        self.assertTrue(row["TimeGenerated"].endswith("Z"))
        self.assertFalse(row["Synthetic"])
        self.assertEqual(row["Channel"], "poll")

    def test_channel_can_be_overridden(self):
        self.assertEqual(poller.to_row(EVENTS[0], now_ms=NOW, channel="webhook")["Channel"], "webhook")


class EnvPositiveIntTests(unittest.TestCase):
    def read(self, value):
        env = {} if value is None else {"TEST_SETTING": value}
        with mock.patch.dict("os.environ", env, clear=True):
            return poller.env_positive_int("TEST_SETTING", 42)

    def test_bad_values_fall_back_to_the_default(self):
        for value in (None, "", "  ", "garbage", "0", "-5", "1.5"):
            with self.subTest(value=value):
                self.assertEqual(self.read(value), 42)

    def test_a_valid_value_is_used(self):
        self.assertEqual(self.read("7"), 7)
        self.assertEqual(self.read(" 120000 "), 120000)


class OutOfRangeTimestampTests(unittest.TestCase):
    def test_out_of_range_numeric_timestamps_fall_back_to_the_time_of_the_run(self):
        for value in (1e17, 1e15, int("9" * 30), -1e18, -(10 ** 30)):
            with self.subTest(value=value):
                row = poller.to_row({"id": "x", "timestamp": value}, now_ms=NOW)
                self.assertEqual(row["TimeGenerated"], "2027-01-15T08:00:00Z")


class EventTimestampRangeTests(unittest.TestCase):
    def test_timestamps_outside_1970_to_2100_are_unreadable(self):
        for value in (1e15, 1e17, -1e12, 4_102_444_800_001):
            with self.subTest(value=value):
                self.assertIsNone(poller.event_ts({"id": "x", "timestamp": value}))

    def test_timestamps_inside_the_range_are_kept(self):
        self.assertEqual(poller.event_ts({"id": "x", "timestamp": NOW}), NOW)


class SeenListSizeTests(unittest.TestCase):
    def ids(self, count, length):
        return [[f"{i:04d}-" + "x" * length, NOW + i] for i in range(count)]

    def test_serialized_list_stays_under_the_character_limit_and_drops_the_oldest(self):
        seen = self.ids(500, 100)
        text = poller.serialize_seen(seen)
        kept = json.loads(text)
        self.assertLess(len(text), poller.MAX_SEEN_CHARS)
        self.assertLess(len(kept), 500)
        self.assertEqual(kept, seen[-len(kept):])

    def test_short_lists_are_stored_unchanged(self):
        seen = self.ids(10, 20)
        self.assertEqual(json.loads(poller.serialize_seen(seen)), seen)

    def test_save_stores_the_capped_list(self):
        stored = []
        table = type("Table", (), {"upsert_entity": lambda s, entity: stored.append(entity)})()
        state = poller.TableState.__new__(poller.TableState)
        state._table = table
        state.save({"next_start_ms": NOW, "seen": self.ids(500, 100)})
        self.assertLess(len(stored[0]["seen"]), poller.MAX_SEEN_CHARS)
        self.assertEqual(stored[0]["next_start_ms"], str(NOW))


if __name__ == "__main__":
    unittest.main()
