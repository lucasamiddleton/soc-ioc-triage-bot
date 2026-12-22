# SOC IOC Triage Bot

An automated Python CLI tool built for Tier 1/Tier 2 Security Operations Center (SOC) analysts to rapidly enrich suspicious IPv4 Indicators of Compromise (IOCs) across multiple threat intelligence feeds and generate structured incident triage reports.

## Why I Built This
During manual alert triage, analysts spend repetitive minutes pivoting across browser tabs to check IP reputation, ASN ownership, and historical abuse reports. This tool automates multi-source enrichment into a single terminal command, calculates a standardized risk verdict (`CLEAN`, `SUSPICIOUS`, or `MALICIOUS`), and outputs a clean Markdown report ready to attach to a SIEM case or incident ticket.

## Features
- **Multi-Source Threat Intelligence:** Queries **VirusTotal API v3** (vendor detection counts, ASN owner) and **AbuseIPDB API v2** (abuse confidence score, 90-day report volume, ISP/country) simultaneously.
- **Automated Risk Scoring:** Normalizes telemetry across sources into actionable triage tiers (`CLEAN`, `SUSPICIOUS`, `MALICIOUS`).
- **Ticket-Ready Reporting:** Prints formatted Markdown to stdout and optionally exports a timestamped report file (`--out`).
- **Credential Hygiene:** Loads API keys securely from a local `.env` file excluded via `.gitignore`.

## Project Structure
```text
soc-ioc-triage-bot/
├── triage.py            # Main CLI enrichment and verdict scoring script
├── requirements.txt     # Python dependencies (requests, python-dotenv)
├── .env.example         # Template for required environment variables
├── .gitignore           # Excludes local .env credentials and cache files
├── sample_output.md     # Example Markdown triage report (1.1.1.1)
└── README.md            # Project documentation
