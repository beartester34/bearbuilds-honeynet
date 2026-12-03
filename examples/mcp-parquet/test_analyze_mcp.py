"""Semantic checks for the distinctions used in the accompanying article."""

import json
import sys
import tempfile
import unittest
from datetime import timezone
from pathlib import Path
from unittest.mock import patch

import analyze_mcp as mcp


def row(body=None, *, stamp="2026-11-01T12:00:00Z", method="POST", event=None):
    request = {"method": method} if method else {}
    if body is not None:
        request["body"] = body
    return {"timestamp": stamp, "ip": "192.0.2.1", "event": json.dumps(event or {}),
            "request": json.dumps(request)}


class AnalysisTests(unittest.TestCase):
    def test_nested_text_is_not_a_method(self):
        summary, _ = mcp.analyze_records([row(json.dumps({
            "message": "initialize tools/list tools/call",
            "nested": {"jsonrpc": "2.0", "method": "tools/call"},
        }))])
        self.assertEqual(summary["jsonrpc_message_count"], 0)
        self.assertEqual(summary["body_classification"]["valid_json_without_rpc_method"], 1)

    def test_batch_counts_messages_separately_from_records(self):
        body = [{"jsonrpc": "2.0", "id": i, "method": method}
                for i, method in enumerate(["initialize", "tools/list", "tools/call"])]
        summary, daily = mcp.analyze_records([row(json.dumps(body))])
        self.assertEqual(summary["jsonrpc_request_records"], 1)
        self.assertEqual(summary["jsonrpc_message_count"], 3)
        self.assertEqual(summary["methods"], {"initialize": 1, "tools/list": 1, "tools/call": 1, "other": 0})
        self.assertEqual(daily[0]["http_jsonrpc_records"], 1)

    def test_non_rpc_body_categories_are_explicit(self):
        records = [row(), row(" "), row("{broken"), row("null"),
                   row(json.dumps({"method": "tools/call"}))]
        summary, _ = mcp.analyze_records(records)
        self.assertEqual(summary["body_classification"], {
            "missing": 1, "empty": 1, "invalid_json": 1, "unsupported_type": 0,
            "valid_json_without_rpc_method": 2, "jsonrpc_request_records": 0})

    def test_utc_boundary_and_missing_dates(self):
        summary, daily = mcp.analyze_records([
            row(stamp="2026-11-02T00:30:00+05:30"),
            row(stamp="2026-11-03T23:30:00-02:00"),
        ])
        self.assertEqual(summary["first_record_utc"], "2026-11-01T19:00:00Z")
        self.assertEqual([r["date"] for r in daily], ["2026-11-01", "2026-11-02", "2026-11-03", "2026-11-04"])
        self.assertEqual([r["total_records"] for r in daily], [1, 0, 0, 1])

    def test_method_presence_is_not_valid_http(self):
        summary, daily = mcp.analyze_records([
            row(method="t3"), row(method=None, event={"name": "malformed_request"})])
        self.assertEqual(summary["method_field_present_records"], 1)
        self.assertEqual(summary["method_fields_outside_standard_http_set"], 1)
        self.assertEqual(summary["no_method_event_types"]["malformed_request"], 1)
        self.assertEqual(sum(daily[0][key] for key in (
            "http_jsonrpc_records", "http_other_records", "no_http_method_records")), 2)

    def test_invalid_envelope_and_missing_timestamp_fail(self):
        broken = row()
        broken["request"] = "{broken"
        with self.assertRaises(mcp.AnalysisError):
            mcp.analyze_records([broken])
        broken = row()
        del broken["timestamp"]
        with self.assertRaises(mcp.AnalysisError):
            mcp.analyze_records([broken])

    def test_checksum_mismatch_fails_before_parquet_read(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "mcp.parquet"
            path.write_bytes(b"not the pinned dataset")
            with self.assertRaises(mcp.AnalysisError):
                mcp.load_records(path)

    def test_offline_missing_file_never_uses_network(self):
        with tempfile.TemporaryDirectory() as directory, patch("urllib.request.urlopen") as network:
            with self.assertRaises(mcp.AnalysisError):
                mcp.obtain_input(Path(directory) / "missing.parquet", offline=True)
            network.assert_not_called()

    @unittest.skipUnless((mcp.HERE / ".cache" / "mcp.parquet").is_file(),
                         "Run analyze_mcp.py once to cache the checksum-pinned integration fixture.")
    def test_parquet_timestamps_preserve_utc_microseconds_without_pytz(self):
        with patch.dict(sys.modules, {"pytz": None}):
            records = mcp.load_records(mcp.HERE / ".cache" / "mcp.parquet")
        self.assertTrue(all(record["timestamp"].tzinfo is timezone.utc for record in records))
        summary, _ = mcp.analyze_records(records)
        self.assertEqual(summary["first_record_utc"], "2026-11-01T12:56:11.084909Z")
        self.assertEqual(summary["last_record_utc"], "2026-11-28T17:00:49.127152Z")
        mcp.check_expected(summary)


if __name__ == "__main__":
    unittest.main()
