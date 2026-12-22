"""SOC IOC Triage Bot CLI.

Enriches an IPv4 Indicator of Compromise (IOC) using VirusTotal (v3) and
AbuseIPDB (v2), computes a standardized verdict (CLEAN, SUSPICIOUS, or
MALICIOUS), and outputs a Markdown report to stdout and optionally to disk.
"""

import argparse
import os
import sys
from datetime import datetime, timezone
import requests
from dotenv import load_dotenv

# Load API credentials from a local .env file (ignored by Git) into the environment.
load_dotenv()

VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
ABUSE_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "").strip()


def query_virustotal_ip(ip: str) -> dict:
    """Query VirusTotal API v3 for IPv4 reputation and ownership metadata.

    Args:
        ip: Target IPv4 address to look up.

    Returns:
        A dictionary containing detection counts, country, and ASN owner, or an
        ``error`` key if the API key is missing or the request fails.
    """
    if not VT_API_KEY:
        return {"error": "Missing VIRUSTOTAL_API_KEY"}

    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {"x-apikey": VT_API_KEY}
    resp = requests.get(url, headers=headers, timeout=15)

    if resp.status_code != 200:
        return {"error": f"HTTP {resp.status_code}: {resp.text[:160]}"}

    attrs = resp.json().get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    return {
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "country": attrs.get("country", "N/A"),
        "as_owner": attrs.get("as_owner", "N/A"),
    }


def query_abuseipdb(ip: str) -> dict:
    """Query AbuseIPDB API v2 for 90-day abuse history and ISP metadata.

    Args:
        ip: Target IPv4 address to look up.

    Returns:
        A dictionary containing the abuse confidence score, report count, country
        code, and ISP, or an ``error`` key if unavailable.
    """
    if not ABUSE_API_KEY:
        return {"error": "Missing ABUSEIPDB_API_KEY"}

    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Key": ABUSE_API_KEY, "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": "90"}
    resp = requests.get(url, headers=headers, params=params, timeout=15)

    if resp.status_code != 200:
        return {"error": f"HTTP {resp.status_code}: {resp.text[:160]}"}

    data = resp.json().get("data", {})
    return {
        "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
        "total_reports": data.get("totalReports", 0),
        "country_code": data.get("countryCode", "N/A"),
        "isp": data.get("isp", "N/A"),
    }


def score_verdict(vt: dict, abuse: dict) -> str:
    """Classify an IP into a triage verdict based on enrichment thresholds.

    Errored sources default their numeric indicators to 0 so a single feed
    outage does not crash the CLI, though analysts should still inspect the
    report for error notes.

    Args:
        vt: Result dictionary from ``query_virustotal_ip``.
        abuse: Result dictionary from ``query_abuseipdb``.

    Returns:
        One of ``"MALICIOUS"``, ``"SUSPICIOUS"``, or ``"CLEAN"``.
    """
    vt_mal = vt.get("malicious", 0) if "error" not in vt else 0
    vt_sus = vt.get("suspicious", 0) if "error" not in vt else 0
    abuse_score = abuse.get("abuse_confidence_score", 0) if "error" not in abuse else 0

    if vt_mal >= 3 or abuse_score >= 75:
        return "MALICIOUS"
    if vt_mal >= 1 or vt_sus >= 2 or abuse_score >= 25:
        return "SUSPICIOUS"
    return "CLEAN"


def build_report(ip: str, vt: dict, abuse: dict, verdict: str) -> str:
    """Render a ticket-ready Markdown triage report for an IP lookup.

    Args:
        ip: Target IPv4 address that was triaged.
        vt: Result dictionary from ``query_virustotal_ip``.
        abuse: Result dictionary from ``query_abuseipdb``.
        verdict: Final risk verdict from ``score_verdict``.

    Returns:
        A Markdown-formatted report string ending with a trailing newline.
    """
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines = [
        "# SOC IOC Triage Report",
        f"- **Target IP:** `{ip}`",
        f"- **Generated:** {ts}",
        f"- **Overall Verdict:** **{verdict}**",
        "",
        "## VirusTotal",
    ]
    if "error" in vt:
        lines.append(f"- Error: {vt['error']}")
    else:
        lines.extend([
            f"- Malicious detections: {vt['malicious']}",
            f"- Suspicious detections: {vt['suspicious']}",
            f"- Harmless detections: {vt['harmless']}",
            f"- Country / ASN Owner: {vt['country']} / {vt['as_owner']}",
        ])

    lines.append("\n## AbuseIPDB")
    if "error" in abuse:
        lines.append(f"- Error: {abuse['error']}")
    else:
        lines.extend([
            f"- Abuse Confidence Score: {abuse['abuse_confidence_score']}%",
            f"- Total Reports (90d): {abuse['total_reports']}",
            f"- Country / ISP: {abuse['country_code']} / {abuse['isp']}",
        ])
    return "\n".join(lines) + "\n"


def main() -> int:
    """Parse CLI arguments, run enrichment, and print/save the report."""
    parser = argparse.ArgumentParser(description="Enrich an IP IOC using VirusTotal and AbuseIPDB.")
    parser.add_argument("--ip", required=True, help="IPv4 address to triage")
    parser.add_argument("--out", help="Optional path to save Markdown report")
    args = parser.parse_args()

    vt = query_virustotal_ip(args.ip)
    abuse = query_abuseipdb(args.ip)
    verdict = score_verdict(vt, abuse)
    report = build_report(args.ip, vt, abuse, verdict)

    # Always display the report in the terminal; optionally persist to disk.
    print(report)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(report)
        print(f"Saved report to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
