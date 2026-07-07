#!/usr/bin/env python3
"""
mock_generator.py
-----------------
Generates a realistic Nginx/Apache-style access log ("server_access.log")
seeded with three scenarios for the analysis engine to detect:

  1. Brute force  - 12 failed POST /login attempts (HTTP 401) from one
                    external IP, packed into a ~3 minute window.
  2. SQL injection - request URLs containing classic SQLi payloads
                     (UNION SELECT, OR 1=1, etc.).
  3. Normal traffic - benign GET requests from a pool of ordinary IPs.

Log format (Apache/Nginx "combined"):
  <ip> - - [<timestamp>] "<method> <url> HTTP/1.1" <status> <bytes> "-" "<user-agent>"

Usage:
  python mock_generator.py            # write a full log file at once
  python mock_generator.py --stream   # append lines live (~1/sec) for demoing
                                      # against `log_parser.py --tail`
"""

import random
import sys
import time
from datetime import datetime, timedelta

OUTPUT_FILE = "server_access.log"
TOTAL_LINES = 80  # total log lines to generate

# --- Actors -----------------------------------------------------------------

BRUTE_FORCE_IP = "185.220.101.45"   # simulated hostile IP (brute force)
SQLI_IP = "45.155.205.99"           # simulated hostile IP (SQL injection)

NORMAL_IPS = [
    "192.168.1.10", "192.168.1.24", "10.0.0.5",
    "203.0.113.42", "198.51.100.17", "172.16.4.30",
]

NORMAL_PATHS = [
    ("GET", "/index.html", 200),
    ("GET", "/about.html", 200),
    ("GET", "/products", 200),
    ("GET", "/static/css/main.css", 200),
    ("GET", "/static/js/app.js", 200),
    ("GET", "/images/logo.png", 200),
    ("GET", "/contact", 200),
    ("GET", "/favicon.ico", 200),
    ("POST", "/api/search", 200),
    ("GET", "/blog/post-1", 200),
    ("GET", "/missing-page", 404),  # the occasional benign 404
]

SQLI_PAYLOADS = [
    "/products?id=1%20UNION%20SELECT%20username,password%20FROM%20users--",
    "/login?user=admin'%20OR%201=1--",
    "/search?q=test';%20DROP%20TABLE%20users;--",
]

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_2) AppleWebKit/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15",
]

ATTACK_AGENT = "python-requests/2.31.0"  # attackers rarely bother with real UAs


def fmt_line(ip: str, ts: datetime, method: str, url: str, status: int, agent: str) -> str:
    """Render one log line in Apache/Nginx combined format."""
    timestamp = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")
    size = random.randint(200, 5000)
    return f'{ip} - - [{timestamp}] "{method} {url} HTTP/1.1" {status} {size} "-" "{agent}"'


def main() -> None:
    events = []  # list of (datetime, line)
    base = datetime.now().replace(microsecond=0) - timedelta(hours=1)

    # 1) Normal background traffic spread over ~1 hour
    n_attack = 12 + len(SQLI_PAYLOADS)
    for _ in range(TOTAL_LINES - n_attack):
        ts = base + timedelta(seconds=random.randint(0, 3600))
        ip = random.choice(NORMAL_IPS)
        method, path, status = random.choice(NORMAL_PATHS)
        events.append((ts, fmt_line(ip, ts, method, path, status, random.choice(USER_AGENTS))))

    # 2) Brute force burst: 12 failed logins in ~3 minutes from one IP
    bf_start = base + timedelta(minutes=20)
    for i in range(12):
        ts = bf_start + timedelta(seconds=i * 15)
        events.append((ts, fmt_line(BRUTE_FORCE_IP, ts, "POST", "/login", 401, ATTACK_AGENT)))

    # 3) SQL injection probes
    sqli_start = base + timedelta(minutes=40)
    for i, payload in enumerate(SQLI_PAYLOADS):
        ts = sqli_start + timedelta(seconds=i * 45)
        events.append((ts, fmt_line(SQLI_IP, ts, "GET", payload, 403, ATTACK_AGENT)))

    # Sort chronologically so the file reads like a real access log
    events.sort(key=lambda e: e[0])

    with open(OUTPUT_FILE, "w") as f:
        f.write("\n".join(line for _, line in events) + "\n")

    print(f"[+] Wrote {len(events)} log lines to {OUTPUT_FILE}")
    print(f"    - Brute force source : {BRUTE_FORCE_IP} (12x failed POST /login)")
    print(f"    - SQLi source        : {SQLI_IP} ({len(SQLI_PAYLOADS)} malicious URLs)")


def stream() -> None:
    """
    Live demo mode: append log lines to the file about once per second.
    Mixes benign traffic with a brute-force burst (~15s in) and SQLi probes
    (~30s in), so `log_parser.py --tail` fires visible real-time alerts.
    Runs until Ctrl+C.
    """
    print(f"[+] Streaming live log lines to {OUTPUT_FILE} (Ctrl+C to stop) ...")
    open(OUTPUT_FILE, "w").close()  # start fresh
    tick = 0
    try:
        with open(OUTPUT_FILE, "a") as f:
            while True:
                ts = datetime.now()
                if 15 <= tick < 27:  # brute-force burst: 12 failures
                    line = fmt_line(BRUTE_FORCE_IP, ts, "POST", "/login", 401, ATTACK_AGENT)
                elif tick in (30, 33, 36):  # SQLi probes
                    payload = SQLI_PAYLOADS[(tick - 30) // 3]
                    line = fmt_line(SQLI_IP, ts, "GET", payload, 403, ATTACK_AGENT)
                else:  # benign background traffic
                    method, path, status = random.choice(NORMAL_PATHS)
                    line = fmt_line(random.choice(NORMAL_IPS), ts, method, path,
                                    status, random.choice(USER_AGENTS))
                f.write(line + "\n")
                f.flush()  # make lines visible to the tailing parser immediately
                print(f"    {line[:100]}")
                tick += 1
                time.sleep(random.uniform(0.5, 1.2))
    except KeyboardInterrupt:
        print(f"\n[+] Stopped after {tick} lines")


if __name__ == "__main__":
    if "--stream" in sys.argv:
        stream()
    else:
        main()
