#!/usr/bin/env python3
"""
log_parser.py
-------------
ThreatSift: lightweight log analysis & threat-intel enrichment engine.

Pipeline (mirrors a basic SOC automation playbook):
  1. PARSE   - read server_access.log, extract fields via regex.
  2. DETECT  - flag brute-force (>5 failed logins per IP) and SQLi signatures.
  3. ENRICH  - query VirusTotal for each flagged IP (mock fallback if no key).
  4. REPORT  - write security_alerts.json + print a console summary.

Usage:
  python log_parser.py [logfile]          # batch mode (default: server_access.log)
  python log_parser.py --tail [logfile]   # live mode: watch the file and alert
                                          # in real time (Ctrl+C to stop and
                                          # write the report)

API key: set the VT_API_KEY environment variable, or edit API_KEY below.
Without a key the script uses deterministic mock TI responses, so it is
fully demonstrable offline.
"""

import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict

# --- Configuration -----------------------------------------------------------

API_KEY = os.environ.get("VT_API_KEY", "YOUR_VT_API_KEY")  # <-- put your key here
VT_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"

LOG_FILE = "server_access.log"
REPORT_FILE = "security_alerts.json"

BRUTE_FORCE_THRESHOLD = 5  # flag an IP after more than this many failed logins

# Regex for Apache/Nginx combined log format.
# Named groups keep downstream code readable.
LOG_PATTERN = re.compile(
    r'^(?P<ip>\d{1,3}(?:\.\d{1,3}){3})'      # source IP
    r'\s+\S+\s+\S+\s+'                        # identd / userid (unused)
    r'\[(?P<timestamp>[^\]]+)\]\s+'           # [dd/Mon/yyyy:HH:MM:SS +0000]
    r'"(?P<method>[A-Z]+)\s+'                 # HTTP method
    r'(?P<url>\S+)\s+'                        # request URL
    r'HTTP/[\d.]+"\s+'                        # protocol
    r'(?P<status>\d{3})'                      # status code
)

# Common SQL injection signatures (checked case-insensitively, URL-decoded).
SQLI_SIGNATURES = [
    r"union\s+select",
    r"or\s+1\s*=\s*1",
    r"drop\s+table",
    r";--",
    r"'\s*or\s*'",
    r"sleep\s*\(",
]
SQLI_REGEX = re.compile("|".join(SQLI_SIGNATURES), re.IGNORECASE)


# --- 1. Parsing ---------------------------------------------------------------

def parse_log(path: str) -> list[dict]:
    """Parse the access log into a list of field dicts. Skips malformed lines."""
    entries, skipped = [], 0
    with open(path) as f:
        for line in f:
            match = LOG_PATTERN.match(line.strip())
            if not match:
                skipped += 1
                continue
            entry = match.groupdict()
            entry["status"] = int(entry["status"])
            entries.append(entry)
    if skipped:
        print(f"[!] Skipped {skipped} malformed line(s)")
    return entries


# --- 2. Detection -------------------------------------------------------------

def url_decode(url: str) -> str:
    """Minimal URL decoding so encoded payloads (%20 etc.) match signatures."""
    from urllib.parse import unquote
    return unquote(url)


def detect_brute_force(entries: list[dict]) -> list[dict]:
    """Flag IPs with more than BRUTE_FORCE_THRESHOLD failed login attempts (401 on /login)."""
    failures = Counter(
        e["ip"] for e in entries
        if e["status"] == 401 and "/login" in e["url"] and e["method"] == "POST"
    )
    alerts = []
    for ip, count in failures.items():
        if count > BRUTE_FORCE_THRESHOLD:
            alerts.append({
                "type": "BRUTE_FORCE",
                "severity": "HIGH",
                "ip": ip,
                "reason": f"{count} failed login attempts (POST /login -> 401), "
                          f"threshold is {BRUTE_FORCE_THRESHOLD}",
                "event_count": count,
            })
    return alerts


def detect_sqli(entries: list[dict]) -> list[dict]:
    """Flag requests whose URL matches known SQL injection signatures."""
    hits = defaultdict(list)  # ip -> list of offending URLs
    for e in entries:
        if SQLI_REGEX.search(url_decode(e["url"])):
            hits[e["ip"]].append(e["url"])
    alerts = []
    for ip, urls in hits.items():
        alerts.append({
            "type": "SQL_INJECTION",
            "severity": "CRITICAL",
            "ip": ip,
            "reason": f"{len(urls)} request(s) matching SQLi signatures "
                      f"(e.g. {urls[0][:80]})",
            "event_count": len(urls),
            "sample_urls": urls[:3],
        })
    return alerts


# --- 3. Threat intelligence enrichment -----------------------------------------

def mock_ti_response(ip: str) -> dict:
    """
    Deterministic mock TI verdict used when no API key is configured.
    Public/hostile-looking IPs score worse than RFC1918 addresses,
    so demo output stays realistic.
    """
    private = ip.startswith(("10.", "192.168.", "172.16."))
    # Deterministic pseudo-score derived from the IP itself
    seed = sum(int(o) for o in ip.split("."))
    malicious = 0 if private else 20 + seed % 40
    return {
        "source": "MOCK (no API key configured)",
        "malicious_votes": malicious,
        "total_engines": 94,
        "reputation": "MALICIOUS" if malicious > 10 else "CLEAN",
        "country": "N/A",
    }


def query_virustotal(ip: str) -> dict:
    """
    Query the VirusTotal v3 API for an IP's reputation.
    Falls back to mock_ti_response() if no key is set or the request fails.
    """
    if API_KEY == "YOUR_VT_API_KEY" or not API_KEY:
        return mock_ti_response(ip)

    req = urllib.request.Request(
        VT_URL.format(ip=ip), headers={"x-apikey": API_KEY}
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.load(resp)
        attrs = data["data"]["attributes"]
        stats = attrs["last_analysis_stats"]
        malicious = stats.get("malicious", 0)
        total = sum(stats.values())
        return {
            "source": "VirusTotal",
            "malicious_votes": malicious,
            "total_engines": total,
            "reputation": "MALICIOUS" if malicious > 0 else "CLEAN",
            "country": attrs.get("country", "N/A"),
        }
    except (urllib.error.URLError, KeyError, json.JSONDecodeError) as exc:
        print(f"[!] VT lookup failed for {ip} ({exc}); using mock response")
        return mock_ti_response(ip)


# --- Live monitoring (--tail) ---------------------------------------------------

def follow(path: str):
    """
    Generator that yields new lines appended to a file, like `tail -f`.
    Handles log rotation/truncation by reopening from the start.
    """
    with open(path) as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if line:
                yield line
                continue
            # Detect truncation (file shrank -> rotated), else wait for data
            if os.path.getsize(path) < f.tell():
                f.seek(0)
            else:
                time.sleep(0.5)


class LiveMonitor:
    """
    Stateful, streaming version of the batch detection logic.
    Tracks failed logins per IP and alerts the moment a threshold is crossed —
    each incident fires once per offending IP, then keeps counting.
    """

    def __init__(self):
        self.failed_logins = Counter()   # ip -> failed login count
        self.sqli_hits = defaultdict(list)  # ip -> offending URLs
        self.alerted = set()             # (type, ip) pairs already alerted
        self.alerts = []                 # full alert dicts, for the final report
        self.ti_cache = {}
        self.lines_seen = 0

    def _fire(self, alert: dict) -> None:
        """Enrich, record, and print a new alert in real time."""
        ip = alert["ip"]
        if ip not in self.ti_cache:
            self.ti_cache[ip] = query_virustotal(ip)
        alert["threat_intel"] = self.ti_cache[ip]
        self.alerts.append(alert)
        ti = alert["threat_intel"]
        stamp = time.strftime("%H:%M:%S")
        print(f"\n  \033[91m[ALERT {stamp}] {alert['type']} "
              f"(severity: {alert['severity']})\033[0m")
        print(f"    Offender IP : {ip}")
        print(f"    Trigger     : {alert['reason']}")
        print(f"    Reputation  : {ti['reputation']} "
              f"({ti['malicious_votes']}/{ti['total_engines']} engines) "
              f"via {ti['source']}\n")

    def process(self, line: str) -> None:
        """Parse one line and run streaming detection on it."""
        match = LOG_PATTERN.match(line.strip())
        if not match:
            return
        self.lines_seen += 1
        e = match.groupdict()
        e["status"] = int(e["status"])
        ip = e["ip"]

        # Brute force: count failures, alert once when threshold is crossed
        if e["status"] == 401 and "/login" in e["url"] and e["method"] == "POST":
            self.failed_logins[ip] += 1
            count = self.failed_logins[ip]
            if count > BRUTE_FORCE_THRESHOLD and ("BRUTE_FORCE", ip) not in self.alerted:
                self.alerted.add(("BRUTE_FORCE", ip))
                self._fire({
                    "type": "BRUTE_FORCE",
                    "severity": "HIGH",
                    "ip": ip,
                    "reason": f"{count} failed login attempts (POST /login -> 401), "
                              f"threshold is {BRUTE_FORCE_THRESHOLD}",
                    "event_count": count,
                })

        # SQLi: alert on first signature match per IP
        if SQLI_REGEX.search(url_decode(e["url"])):
            self.sqli_hits[ip].append(e["url"])
            if ("SQL_INJECTION", ip) not in self.alerted:
                self.alerted.add(("SQL_INJECTION", ip))
                self._fire({
                    "type": "SQL_INJECTION",
                    "severity": "CRITICAL",
                    "ip": ip,
                    "reason": f"Request matching SQLi signatures: {e['url'][:80]}",
                    "event_count": 1,
                    "sample_urls": [e["url"]],
                })


def tail_mode(log_path: str) -> None:
    """Watch the log file live and alert on incidents as they appear."""
    print(f"[+] Live monitoring {log_path} (Ctrl+C to stop) ...")
    monitor = LiveMonitor()
    try:
        for line in follow(log_path):
            monitor.process(line)
    except KeyboardInterrupt:
        pass

    # Update final counts on alerts before writing the report
    for alert in monitor.alerts:
        if alert["type"] == "BRUTE_FORCE":
            alert["event_count"] = monitor.failed_logins[alert["ip"]]
        elif alert["type"] == "SQL_INJECTION":
            urls = monitor.sqli_hits[alert["ip"]]
            alert["event_count"] = len(urls)
            alert["sample_urls"] = urls[:3]

    report = {
        "generated_by": "ThreatSift (live mode)",
        "log_file": log_path,
        "entries_analyzed": monitor.lines_seen,
        "incident_count": len(monitor.alerts),
        "incidents": monitor.alerts,
    }
    with open(REPORT_FILE, "w") as f:
        json.dump(report, f, indent=2)
    print(f"\n[+] Stopped. {monitor.lines_seen} entries seen, "
          f"{len(monitor.alerts)} incident(s). Report written to {REPORT_FILE}")


# --- 4. Reporting --------------------------------------------------------------

def print_report(alerts: list[dict], total_entries: int) -> None:
    """Pretty console summary of all alerts."""
    print("\n" + "=" * 62)
    print(" THREATSIFT SECURITY REPORT")
    print("=" * 62)
    print(f" Log entries analyzed : {total_entries}")
    print(f" Incidents detected   : {len(alerts)}")
    print("-" * 62)
    for i, a in enumerate(alerts, 1):
        ti = a["threat_intel"]
        print(f"\n [{i}] {a['type']}  (severity: {a['severity']})")
        print(f"     Offender IP : {a['ip']}")
        print(f"     Trigger     : {a['reason']}")
        print(f"     Reputation  : {ti['reputation']} "
              f"({ti['malicious_votes']}/{ti['total_engines']} engines) "
              f"via {ti['source']}")
    print("\n" + "=" * 62)


def main() -> None:
    args = sys.argv[1:]
    live = "--tail" in args
    if live:
        args.remove("--tail")
    log_path = args[0] if args else LOG_FILE
    if not os.path.exists(log_path):
        sys.exit(f"[x] Log file '{log_path}' not found. Run mock_generator.py first.")

    if live:
        tail_mode(log_path)
        return

    print(f"[+] Parsing {log_path} ...")
    entries = parse_log(log_path)
    print(f"[+] Parsed {len(entries)} entries")

    # Detection
    alerts = detect_brute_force(entries) + detect_sqli(entries)
    print(f"[+] Detection complete: {len(alerts)} incident(s) flagged")

    # Enrichment — one TI lookup per unique flagged IP
    ti_cache = {}
    for alert in alerts:
        ip = alert["ip"]
        if ip not in ti_cache:
            print(f"[+] Enriching {ip} via threat intel ...")
            ti_cache[ip] = query_virustotal(ip)
        alert["threat_intel"] = ti_cache[ip]

    # Output
    report = {
        "generated_by": "ThreatSift",
        "log_file": log_path,
        "entries_analyzed": len(entries),
        "incident_count": len(alerts),
        "incidents": alerts,
    }
    with open(REPORT_FILE, "w") as f:
        json.dump(report, f, indent=2)

    print_report(alerts, len(entries))
    print(f"[+] Full report written to {REPORT_FILE}")


if __name__ == "__main__":
    main()
