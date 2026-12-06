from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from io import StringIO
from pathlib import Path
from typing import Any

from . import __version__
from .client import PhishStatsClient, PhishStatsError
from .validation import (
    IndicatorValidationError,
    normalize_domain,
    normalize_ip,
    normalize_url,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phishing-intelligence",
        description="Read-only PhishStats lookups for domains, IPs and URLs.",
    )
    indicators = parser.add_mutually_exclusive_group(required=True)
    indicators.add_argument("--domain", help="Exact domain lookup, e.g. example.com")
    indicators.add_argument("--ip", help="Exact IPv4 or IPv6 lookup")
    indicators.add_argument("--url", help="Exact HTTP/HTTPS URL lookup")
    parser.add_argument("--size", type=int, default=20, help="Maximum records to return (1–100; default: 20).")
    parser.add_argument("--timeout", type=float, default=15.0, help="HTTP timeout in seconds (1–120; default: 15).")
    parser.add_argument("--format", choices=("terminal", "json", "csv"), default="terminal")
    parser.add_argument("--output", type=Path, help="Write output to a file.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def render_terminal(result: dict[str, Any]) -> str:
    lines = [
        f"Phishing Intelligence {__version__}",
        f"Source: {result['source']}",
        f"Query: {result['query']['indicator_type']} = {result['query']['indicator']}",
        f"Status: {result['status']}",
        f"Records: {result['summary']['record_count']}",
    ]
    for index, record in enumerate(result["records"], start=1):
        lines.extend(["", f"[{index}]"])
        for key in ("id", "date", "date_update", "url", "domain", "ip", "score", "countrycode", "title"):
            if record.get(key) is not None:
                lines.append(f"{key}: {record[key]}")
    lines.extend(["", "Note: no_match is not a benign verdict. Validate timestamps, context and corroborating evidence."])
    return "\n".join(lines)


def render_csv(result: dict[str, Any]) -> str:
    output = StringIO()
    records = result["records"]
    preferred = [
        "id", "date", "date_update", "url", "domain", "ip", "score",
        "countrycode", "countryname", "asn", "isp", "title", "tags",
    ]
    extra = sorted({key for record in records for key in record} - set(preferred))
    fields = preferred + extra
    writer = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(records)
    return output.getvalue()


def main() -> int:
    args = build_parser().parse_args()
    if not 1 <= args.size <= 100:
        print("Configuration error: --size must be between 1 and 100.", file=sys.stderr)
        return 2
    if not 1 <= args.timeout <= 120:
        print("Configuration error: --timeout must be between 1 and 120 seconds.", file=sys.stderr)
        return 2

    try:
        if args.domain is not None:
            indicator_type, indicator = "domain", normalize_domain(args.domain)
        elif args.ip is not None:
            indicator_type, indicator = "ip", normalize_ip(args.ip)
        else:
            indicator_type, indicator = "url", normalize_url(args.url)
        result = PhishStatsClient(
            api_key=os.getenv("PHISHSTATS_API_KEY"),
            timeout=args.timeout,
        ).lookup(indicator_type, indicator, size=args.size)
    except IndicatorValidationError as exc:
        print(f"Input error: {exc}", file=sys.stderr)
        return 2
    except PhishStatsError as exc:
        print(f"Lookup {exc.status}: {exc}", file=sys.stderr)
        return 3

    if args.format == "json":
        rendered = json.dumps(result, indent=2, ensure_ascii=False)
    elif args.format == "csv":
        rendered = render_csv(result)
    else:
        rendered = render_terminal(result)

    if args.output:
        args.output.write_text(rendered + ("" if rendered.endswith("\n") else "\n"), encoding="utf-8")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
