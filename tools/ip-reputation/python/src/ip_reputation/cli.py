import argparse
import csv
import json
import sys
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path

from . import __version__
from .config import Settings
from .models import ProviderResult, ScanResult
from .providers.abuseipdb import AbuseIPDBProvider
from .providers.otx import OTXProvider
from .providers.threatfox import ThreatFoxProvider
from .validation import validate_ip


def build_parser():
    parser = argparse.ArgumentParser(prog="ip-reputation", description="Read-only public IP enrichment.")
    parser.add_argument("ip", help="Public IPv4 or IPv6 address.")
    parser.add_argument("--format", choices=("terminal", "json", "csv"), default="terminal")
    parser.add_argument("--output", type=Path, help="Write output to a file.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def run_lookup(ip: str, settings: Settings):
    address = validate_ip(ip)
    started = datetime.now(timezone.utc).isoformat()
    if settings.mode != "personal_lab":
        raise ValueError("This initial release is restricted to personal_lab mode. Corporate/SOC provider enablement requires a separate policy review.")
    providers = [
        AbuseIPDBProvider(settings.timeout, settings.abuseipdb_api_key, settings.max_age_days).lookup(str(address)),
        ThreatFoxProvider(settings.timeout, settings.threatfox_auth_key).lookup(str(address)),
        OTXProvider(settings.timeout, settings.otx_api_key).lookup(str(address), address.version),
    ]
    return ScanResult(
        indicator={"value": str(address), "type": "ipv4" if address.version == 4 else "ipv6", "is_public": True},
        started_at=started,
        completed_at=datetime.now(timezone.utc).isoformat(),
        providers=providers,
    ).to_dict()


def render_terminal(result):
    indicator = result["indicator"]
    lines = [f"IP Reputation Analyzer {__version__}", f"Indicator: {indicator['value']} ({indicator['type']})", "", "Provider results:"]
    for provider in result["providers"]:
        lines.append(f"- {provider['name']}: {provider['status']}")
        data = provider.get("data")
        if provider["status"] == "success" and isinstance(data, dict):
            if provider["name"] == "abuseipdb":
                lines.append(f"  Abuse confidence: {data.get('abuse_confidence_score')} | Reports: {data.get('total_reports')}")
            elif provider["name"] == "otx":
                lines.append(f"  Pulse count: {data.get('pulse_count')}")
        elif provider["status"] == "success" and isinstance(data, list):
            lines.append(f"  IOC records: {len(data)}")
        if provider.get("error"):
            lines.append(f"  Detail: {provider['error']['message']}")
    lines += ["", "Assessment: insufficient_evidence", "No cross-provider score or automatic verdict is produced."]
    return "\n".join(lines)


def render_csv(result):
    output = StringIO()
    writer = csv.DictWriter(output, fieldnames=["indicator", "provider", "status", "queried_at", "data_json", "error_code"])
    writer.writeheader()
    for provider in result["providers"]:
        writer.writerow({
            "indicator": result["indicator"]["value"], "provider": provider["name"],
            "status": provider["status"], "queried_at": provider.get("queried_at"),
            "data_json": json.dumps(provider.get("data"), ensure_ascii=False),
            "error_code": (provider.get("error") or {}).get("code"),
        })
    return output.getvalue()


def main():
    args = build_parser().parse_args()
    try:
        settings = Settings.from_env()
        settings.validate()
        result = run_lookup(args.ip, settings)
    except (ValueError, OSError) as exc:
        print(f"Input/configuration error: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        rendered = json.dumps(result, indent=2, ensure_ascii=False)
    elif args.format == "csv":
        rendered = render_csv(result)
    else:
        rendered = render_terminal(result)
    if args.output:
        try:
            args.output.write_text(rendered + ("" if rendered.endswith("\n") else "\n"), encoding="utf-8")
        except OSError as exc:
            print(f"Output error: {exc}", file=sys.stderr)
            return 2
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
