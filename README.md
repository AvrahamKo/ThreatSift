# ThreatSift - Automated Log Parser & Threat Intelligence Enricher

A lightweight SOC-style detection pipeline in pure Python (no dependencies).
It parses web server access logs, detects brute-force and SQL injection
activity with regex-based analysis, enriches flagged IPs via the VirusTotal
API, and produces a structured JSON alert report - simulating how a SIEM
detection rule + SOAR enrichment playbook works.

## Features

- Regex parsing of Apache/Nginx combined-format logs
- Brute-force detection (>5 failed logins per source IP)
- SQL injection detection via URL signature matching (handles URL encoding)
- Threat intel enrichment via VirusTotal v3, with an offline mock fallback
- Console summary + `security_alerts.json` structured output

## Quick start

```bash
# 1. Generate a sample log with embedded attacks
python mock_generator.py

# 2. Analyze it
python log_parser.py
```

That's it - works offline with mock threat intel out of the box.

## Live demo mode

Simulates a real-time SOC monitoring scenario. In two terminals:

```bash
# Terminal 1 - stream fake traffic (attacks start ~15s in)
python mock_generator.py --stream

# Terminal 2 - watch the log and alert in real time
python log_parser.py --tail
```

Alerts fire the moment a threshold is crossed. Ctrl+C in terminal 2
writes the final `security_alerts.json`.

## Optional: real VirusTotal lookups

Get a free API key at virustotal.com, then either:

```bash
export VT_API_KEY="your-key-here"   # Windows: set VT_API_KEY=your-key-here
python log_parser.py
```

or edit `API_KEY` at the top of `log_parser.py`.

## Output

- Console: human-readable incident summary with severity, trigger reason, and reputation score
- `security_alerts.json`: full structured report for downstream tooling
