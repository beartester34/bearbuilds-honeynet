#!/usr/bin/env python3
"""Validate a local blocklist, or fetch only the fixed published feed.

Use --input for offline operation. Feed entries are data: they are never
resolved, contacted, executed, or treated as URLs or network ranges.
"""

import argparse
import io
import ipaddress
import os
from pathlib import Path
import sys
import tempfile
import urllib.error
import urllib.request

DEFAULT_URL = "https://raw.githubusercontent.com/beartester34/bearbuilds-honeynet/main/feeds/blocklist-7d.txt"


class NoRedirects(urllib.request.HTTPRedirectHandler):
    """The published feed must never redirect to another destination."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url, code, "Feed redirects are not permitted", headers, fp
        )


def parse_blocklist(lines):
    """Return (canonical IP strings, invalid-line count).

    Accept one literal IPv4 or IPv6 address per non-comment line. Ignore
    blank lines and everything from # onward. Reject hostnames, URLs, CIDR,
    ports, scoped IPv6, and non-ASCII tokens. Deduplicate canonically and
    sort numerically, IPv4 before IPv6. Invalid entries are never echoed.
    """
    addresses = set()
    invalid = 0
    for line in lines:
        token = line.partition("#")[0].strip()
        if not token:
            continue
        if not token.isascii() or "%" in token:
            invalid += 1
            continue
        try:
            addresses.add(ipaddress.ip_address(token))
        except ValueError:
            invalid += 1
    result = [str(ip) for ip in sorted(addresses, key=lambda ip: (ip.version, int(ip)))]
    return result, invalid


def read_blocklist(input_path):
    """A supplied path is always opened locally, never interpreted as a URL."""
    if input_path is not None:
        with Path(input_path).open("r", encoding="utf-8-sig") as source:
            return parse_blocklist(source)
    # This is the sole possible network request. No URL comes from feed data.
    # Ignore proxy environment variables and refuse all HTTP redirects.
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), NoRedirects()
    )
    request = urllib.request.Request(DEFAULT_URL, headers={"Accept": "text/plain"})
    with opener.open(request, timeout=30) as response:
        with io.TextIOWrapper(response, encoding="utf-8-sig") as source:
            return parse_blocklist(source)


def write_atomic(output_path, text):
    """Replace the selected local file only after a complete successful write."""
    output_path = Path(output_path)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n",
            dir=output_path.parent, prefix=".blocklist-", delete=False
        ) as destination:
            temporary = Path(destination.name)
            destination.write(text)
            destination.flush()
            os.fsync(destination.fileno())
        os.replace(temporary, output_path)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--input", type=Path, metavar="PATH",
        help="read a local UTF-8 test fixture or feed; disables all networking",
    )
    parser.add_argument(
        "--output", type=Path, metavar="PATH",
        help="atomically write canonical IPs to a local file (default: stdout)",
    )
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.input is not None and args.output is not None:
            if args.input.resolve() == args.output.resolve():
                raise ValueError("input and output must be different local paths")
            if args.output.exists() and os.path.samefile(args.input, args.output):
                raise ValueError("input and output must not be the same file")
        addresses, invalid = read_blocklist(args.input)
        if invalid and not addresses:
            raise ValueError("no valid IP addresses; refusing an all-invalid blocklist")
        text = "".join(address + "\n" for address in addresses)
        if args.output is None:
            sys.stdout.write(text)
        else:
            write_atomic(args.output, text)
        if invalid:
            print(
                f"warning: ignored {invalid} invalid non-comment line(s)",
                file=sys.stderr,
            )
    except (OSError, UnicodeError, ValueError, urllib.error.URLError) as exc:
        print(f"fetch_blocklist: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
