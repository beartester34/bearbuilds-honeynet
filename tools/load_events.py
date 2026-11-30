#!/usr/bin/env python3
"""Stream one local gzipped JSONL month and print exact sorted service counts.

Output is one JSON object, sorted lexicographically by the original service
strings. No network, address lookup, or execution of event contents occurs.
"""

import argparse
from collections import Counter
import gzip
import json
from pathlib import Path
import sys
import zlib


class EventFormatError(ValueError):
    """An input record cannot be counted without guessing its service."""


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise EventFormatError("duplicate JSON object key")
        result[key] = value
    return result


def reject_constant(value):
    raise EventFormatError("non-finite JSON number")


def count_services(lines):
    """Consume a text iterator once, retaining counts, not individual events.

    Blank lines are ignored. Each other line must be strict JSON containing
    an object with a nonempty string service. Fail closed on malformed data;
    callers must not print a partial result. Error messages do not echo data.
    """
    counts = Counter()
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            event = json.loads(
                line, object_pairs_hook=unique_object,
                parse_constant=reject_constant,
            )
        except (ValueError, RecursionError) as exc:
            raise EventFormatError(f"line {number}: invalid JSON object") from exc
        if not isinstance(event, dict):
            raise EventFormatError(f"line {number}: expected a JSON object")
        service = event.get("service")
        if not isinstance(service, str) or not service.strip():
            raise EventFormatError(f"line {number}: expected a nonempty string service")
        counts[service] += 1
    return dict(sorted(counts.items()))


def load_counts(month_file):
    with gzip.open(month_file, "rt", encoding="utf-8") as source:
        return count_services(source)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("month_file", type=Path, help="local .jsonl.gz month file")
    args = parser.parse_args(argv)
    try:
        counts = load_counts(args.month_file)
    except (OSError, EOFError, UnicodeError, ValueError, zlib.error) as exc:
        print(f"load_events: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(counts, sort_keys=True, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
