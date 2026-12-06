import argparse
import csv
import json
import sys
from io import StringIO
from pathlib import Path

from . import __version__
from .crtsh import CRTShClient, CRTShError
from .validation import DomainValidationError


def build_parser():
    parser = argparse.ArgumentParser(prog="domain-discovery", description="Passive domain discovery from Certificate Transparency.")
    parser.add_argument("domain", help="Root domain to search, e.g. example.com")
    parser.add_argument("--include-expired", action="store_true", help="Include certificates that have expired.")
    parser.add_argument("--format", choices=("terminal", "json", "csv"), default="terminal")
    parser.add_argument("--output", type=Path, help="Write results to a file.")
    parser.add_argument("--timeout", type=float, default=20.0, help="Request timeout in seconds (default: 20).")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def render_terminal(result):
    lines = [
        f"Domain Discovery {__version__}",
        f"Source: {result['source']}",
        f"Query: {result['query']['domain']}",
        f"Certificates: {result['summary']['certificate_count']}",
        f"Unique names: {result['summary']['unique_name_count']}",
        "",
        "Discovered names:",
    ]
    lines.extend(f"- {name}" for name in result["domains"])
    lines += ["", "Note: CT observations do not establish current DNS resolution, ownership or maliciousness."]
    return "\n".join(lines)


def render_csv(result):
    output = StringIO()
    writer = csv.DictWriter(output, fieldnames=["queried_domain", "domain", "certificate_count"])
    writer.writeheader()
    cert_counts = {}
    for cert in result["certificates"]:
        for name in cert["names"]:
            cert_counts[name] = cert_counts.get(name, 0) + 1
    for name in result["domains"]:
        writer.writerow({"queried_domain": result["query"]["domain"], "domain": name, "certificate_count": cert_counts.get(name, 0)})
    return output.getvalue()


def main():
    args = build_parser().parse_args()
    if not 1 <= args.timeout <= 120:
        print("Configuration error: --timeout must be between 1 and 120 seconds.", file=sys.stderr)
        return 2
    try:
        result = CRTShClient(timeout=args.timeout).search(args.domain, include_expired=args.include_expired)
    except (DomainValidationError, CRTShError) as exc:
        print(f"Lookup error: {exc}", file=sys.stderr)
        return 2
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
