#!/usr/bin/env python3
"""Reproduce the MCP counts from one checksum-pinned, public Parquet file.

Only the fixed Hugging Face URL below is fetched. Logged URLs, commands,
prompts and headers remain inert data; output contains aggregates only.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
import tempfile
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

DATASET = "firstlightdog/bearbuilds-honeynet"
REVISION = "bbde1f0cec93b9225a752474e2bf54b9e3300abd"
DATA_PATH = "parquet/ai-traps/mcp.parquet"
SHA256 = "dc408d2bcd4827a30d9481a70ba35944cd35e9a3d9e390e04664fc645692f98f"
SIZE_BYTES = 21644
SOURCE_URL = f"https://huggingface.co/datasets/{DATASET}/resolve/{REVISION}/{DATA_PATH}"
HERE = Path(__file__).resolve().parent
INFRAWATCH_UA = "Mozilla/5.0 (compatible; Infrawatch/1.0; +https://infrawat.ch/)"
RPC_METHODS = ("initialize", "tools/list", "tools/call")
HTTP_METHODS = {"GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH"}
DAILY_COLUMNS = (
    "date", "total_records", "http_jsonrpc_records", "http_other_records",
    "no_http_method_records", "initialize_requests", "tools_list_requests",
    "tools_call_requests",
)


class AnalysisError(ValueError):
    """A data or integrity problem that must stop the published example."""


def verify_bytes(data: bytes) -> None:
    """Reject any file other than the exact published MCP snapshot."""
    if len(data) != SIZE_BYTES or hashlib.sha256(data).hexdigest() != SHA256:
        raise AnalysisError("MCP file size or SHA-256 does not match the pinned snapshot.")


def obtain_input(input_path: Path | None, offline: bool) -> Path:
    """Use an explicitly supplied file, verified cache, or the one fixed URL."""
    target = input_path if input_path is not None else HERE / ".cache" / "mcp.parquet"
    if target.exists():
        verify_bytes(target.read_bytes())
        return target
    if input_path is not None or offline:
        raise AnalysisError(f"Input file is missing: {target}. Offline mode never downloads data.")
    request = urllib.request.Request(SOURCE_URL, headers={"User-Agent": "bearbuilds-mcp-example/1.0"})
    with urllib.request.urlopen(request, timeout=30) as response:
        data = response.read(SIZE_BYTES + 1)
    verify_bytes(data)
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as handle:
        temporary = Path(handle.name)
        handle.write(data)
    temporary.replace(target)
    return target


def load_records(path: Path) -> list[dict]:
    """Read the verified Parquet file without evaluating any captured content."""
    verify_bytes(path.read_bytes())
    try:
        import duckdb
    except ImportError as exc:
        raise AnalysisError("DuckDB is missing; install the example's requirements.txt.") from exc
    try:
        with duckdb.connect(":memory:") as connection:
            schema = connection.execute("DESCRIBE SELECT * FROM read_parquet(?)", [str(path)]).fetchall()
            names = {column[0] for column in schema}
            required = {"timestamp", "service", "ip", "event", "request"}
            if not required.issubset(names):
                raise AnalysisError("Parquet file lacks required analysis columns.")
            # Fetch integer microseconds, not TIMESTAMPTZ Python objects: DuckDB's
            # latter conversion needs optional pytz and uses the session timezone.
            # Integer arithmetic preserves all six decimal places without floats.
            cursor = connection.execute(
                'SELECT epoch_us("timestamp"), service, ip, event, request FROM read_parquet(?)',
                [str(path)],
            )
            epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
            records = []
            for index, (microseconds, service, ip, event, request) in enumerate(cursor.fetchall(), start=1):
                if not isinstance(microseconds, int):
                    raise AnalysisError(f"Record {index}: timestamp is missing or not exact microseconds.")
                records.append({"timestamp": epoch + timedelta(microseconds=microseconds),
                                "service": service, "ip": ip, "event": event, "request": request})
            return records
    except duckdb.Error as exc:
        raise AnalysisError("DuckDB could not read the verified Parquet file.") from exc


def _object(value: object, label: str, index: int) -> dict:
    try:
        value = json.loads(value) if isinstance(value, str) else value
    except (ValueError, TypeError) as exc:
        raise AnalysisError(f"Record {index}: invalid JSON in {label}.") from exc
    if not isinstance(value, dict):
        raise AnalysisError(f"Record {index}: {label} must be a JSON object.")
    return value


def _utc(value: object, index: int) -> datetime:
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00")) if isinstance(value, str) else value
        if not isinstance(stamp, datetime) or stamp.tzinfo is None or stamp.utcoffset() is None:
            raise ValueError("Timezone required")
        return stamp.astimezone(timezone.utc)
    except (ValueError, TypeError) as exc:
        raise AnalysisError(f"Record {index}: invalid or timezone-naive timestamp.") from exc


def _body(request: dict) -> tuple[str, list[dict]]:
    """Recognise only top-level JSON-RPC methods, including batch members."""
    if "body" not in request:
        return "missing", []
    value = request["body"]
    if isinstance(value, str):
        if not value.strip():
            return "empty", []
        try:
            value = json.loads(value)
        except (ValueError, TypeError):
            return "invalid_json", []
    if not isinstance(value, (dict, list, str, int, float, bool, type(None))):
        return "unsupported_type", []
    entries = value if isinstance(value, list) else [value]
    messages = [item for item in entries if isinstance(item, dict)
                and item.get("jsonrpc") == "2.0"
                and isinstance(item.get("method"), str) and item["method"]]
    return ("jsonrpc_request_records", messages) if messages else ("valid_json_without_rpc_method", [])


def analyze_records(rows: list[dict]) -> tuple[dict, list[dict]]:
    """Return aggregate metrics and zero-filled UTC daily rows.

    This pure function accepts synthetic records for semantic tests. The CLI
    separately enforces the published file's checksum and expected results.
    A method field's presence does not prove that it is a valid HTTP method.
    JSON-RPC messages in a batch are counted individually; a batch is one record.
    """
    if not rows:
        raise AnalysisError("The input has no records.")
    daily = defaultdict(lambda: {key: 0 for key in DAILY_COLUMNS if key != "date"})
    methods = Counter({key: 0 for key in (*RPC_METHODS, "other")})
    body_classes = Counter({key: 0 for key in (
        "missing", "empty", "invalid_json", "unsupported_type",
        "valid_json_without_rpc_method", "jsonrpc_request_records")})
    no_method_types = Counter({key: 0 for key in ("unexpected_tls_on_http", "malformed_request", "other")})
    init_ips, init_uas, all_ips = set(), set(), set()
    init_days = defaultdict(set)
    stamps = []
    method_present = rpc_records = rpc_messages = rpc_truncated = rpc_no_method = 0
    infrawatch_records = nonstandard_method = 0
    for index, row in enumerate(rows, start=1):
        if not {"timestamp", "ip", "event", "request"}.issubset(row):
            raise AnalysisError(f"Record {index}: required fields are missing.")
        stamp = _utc(row["timestamp"], index)
        stamps.append(stamp)
        day = stamp.date().isoformat()
        bucket = daily[day]
        bucket["total_records"] += 1
        request = _object(row["request"], "request", index)
        event = _object(row["event"], "event", index)
        ip = row["ip"]
        if not isinstance(ip, str) or not ip:
            raise AnalysisError(f"Record {index}: source IP is missing or malformed.")
        all_ips.add(ip)
        field = request.get("method") or event.get("method")
        has_method = isinstance(field, str) and bool(field.strip())
        method_present += int(has_method)
        nonstandard_method += int(has_method and field not in HTTP_METHODS)
        body_class, messages = _body(request)
        body_classes[body_class] += 1
        if not has_method:
            bucket["no_http_method_records"] += 1
            name = event.get("name")
            no_method_types[name if name in ("unexpected_tls_on_http", "malformed_request") else "other"] += 1
        elif messages:
            bucket["http_jsonrpc_records"] += 1
        else:
            bucket["http_other_records"] += 1
        if messages:
            rpc_records += 1
            rpc_messages += len(messages)
            rpc_no_method += int(not has_method)
            rpc_truncated += int(bool(request.get("body_truncated")))
        init_record = False
        for message in messages:
            method = message["method"]
            methods[method if method in RPC_METHODS else "other"] += 1
            daily_key = {"initialize": "initialize_requests", "tools/list": "tools_list_requests",
                         "tools/call": "tools_call_requests"}.get(method)
            if daily_key:
                bucket[daily_key] += 1
            if method == "initialize":
                init_record = True
                init_ips.add(ip)
                init_days[ip].add(day)
        if init_record:
            headers = request.get("headers") if isinstance(request.get("headers"), dict) else {}
            ua = request.get("user_agent") or headers.get("User-Agent")
            init_uas.add(ua if isinstance(ua, str) else "<missing>")
            infrawatch_records += int(ua == INFRAWATCH_UA)
    first, last = min(stamps), max(stamps)
    daily_rows = []
    date = first.date()
    while date <= last.date():
        label = date.isoformat()
        bucket = daily[label]
        if bucket["total_records"] != sum(bucket[key] for key in (
                "http_jsonrpc_records", "http_other_records", "no_http_method_records")):
            raise AnalysisError("Daily record categories do not reconcile.")
        daily_rows.append({"date": label, **bucket})
        date += timedelta(days=1)
    summary = {
        "record_count": len(rows), "method_field_present_records": method_present,
        "no_http_method_records": len(rows) - method_present,
        "method_fields_outside_standard_http_set": nonstandard_method,
        "no_method_event_types": dict(no_method_types),
        "jsonrpc_request_records": rpc_records, "jsonrpc_message_count": rpc_messages,
        "jsonrpc_records_without_method_field": rpc_no_method, "methods": dict(methods),
        "source_ips_all_records": len(all_ips), "initialize_source_ips": len(init_ips),
        "initialize_user_agent_distinct_values": len(init_uas),
        "initialize_infrawatch_user_agent_records": infrawatch_records,
        "initialize_source_ips_on_multiple_utc_days": sum(len(days) > 1 for days in init_days.values()),
        "rpc_body_truncated_records": rpc_truncated, "body_classification": dict(body_classes),
        "first_record_utc": first.isoformat().replace("+00:00", "Z"),
        "last_record_utc": last.isoformat().replace("+00:00", "Z"),
    }
    return summary, daily_rows


def check_expected(summary: dict) -> None:
    """Stop if the verified snapshot no longer reproduces the article's counts."""
    expected = {
        "record_count": 369, "method_field_present_records": 326,
        "no_http_method_records": 43, "method_fields_outside_standard_http_set": 1,
        "no_method_event_types": {"unexpected_tls_on_http": 25, "malformed_request": 18, "other": 0},
        "jsonrpc_request_records": 63, "jsonrpc_message_count": 63,
        "jsonrpc_records_without_method_field": 0,
        "methods": {"initialize": 63, "tools/list": 0, "tools/call": 0, "other": 0},
        "source_ips_all_records": 286, "initialize_source_ips": 61,
        "initialize_user_agent_distinct_values": 1, "initialize_infrawatch_user_agent_records": 63,
        "initialize_source_ips_on_multiple_utc_days": 0, "rpc_body_truncated_records": 0,
        "body_classification": {"missing": 43, "empty": 262, "invalid_json": 1,
                                "unsupported_type": 0, "valid_json_without_rpc_method": 0,
                                "jsonrpc_request_records": 63},
        "first_record_utc": "2026-11-01T12:56:11.084909Z",
        "last_record_utc": "2026-11-28T17:00:49.127152Z",
    }
    mismatches = [key for key, value in expected.items() if summary.get(key) != value]
    if mismatches:
        raise AnalysisError("Expected results differ for: " + ", ".join(mismatches)
                            + ". Do not use the article until the difference is understood.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, help="Use a local copy of the pinned MCP Parquet file.")
    parser.add_argument("--offline", action="store_true", help="Never download; require --input or a verified cache.")
    parser.add_argument("--output-dir", type=Path, default=HERE / "results", help="Directory for aggregate JSON and CSV.")
    args = parser.parse_args(argv)
    try:
        path = obtain_input(args.input, args.offline)
        summary, daily = analyze_records(load_records(path))
        check_expected(summary)
        summary["source"] = {"dataset": DATASET, "revision": REVISION, "path": DATA_PATH,
                             "sha256": SHA256, "size_bytes": SIZE_BYTES, "url": SOURCE_URL}
        summary["notes"] = [
            "A method field is not necessarily a valid HTTP method.",
            "RPC message counts and record counts differ when a body contains a batch.",
            "Zeros mean no matching recorded JSON-RPC methods in this pinned, scrubbed snapshot.",
            "Calendar coverage does not establish uninterrupted sensor uptime.",
            "The Infrawatch user-agent string is self-reported, not verified attribution.",
        ]
        args.output_dir.mkdir(parents=True, exist_ok=True)
        (args.output_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        with (args.output_dir / "daily.csv").open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=DAILY_COLUMNS)
            writer.writeheader()
            writer.writerows(daily)
        print(f"Verified {SIZE_BYTES:,} bytes against SHA-256; revision {REVISION}.")
        print(f"Records: {summary['record_count']}; method field present: {summary['method_field_present_records']}; absent: {summary['no_http_method_records']}.")
        print(f"JSON-RPC request records/messages: {summary['jsonrpc_request_records']}/{summary['jsonrpc_message_count']}.")
        print("Methods: initialize=63, tools/list=0, tools/call=0; initialization source IPs=61.")
        print(f"Wrote aggregate results to {args.output_dir}.")
        return 0
    except (AnalysisError, OSError, urllib.error.URLError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
