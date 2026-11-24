#!/usr/bin/env python3
"""benign_latency_benchmark.py — 正規リクエストの応答時間を測定する"""

import requests, time, csv, sys, re, argparse
from datetime import datetime

DVWA_BASE = "http://localhost:4280"

ENDPOINTS = [
    ("/index.php", "Home"),
    ("/vulnerabilities/sqli/", "SQLi page"),
    ("/vulnerabilities/sqli/?id=1&Submit=Submit", "SQLi legitimate query"),
]

def login(session):
    r = session.get(f"{DVWA_BASE}/login.php")
    match = re.search(r"user_token.*?value=['\"]([a-f0-9]+)['\"]", r.text)
    if not match:
        print("ERROR: Cannot find user_token", file=sys.stderr)
        sys.exit(1)
    session.post(f"{DVWA_BASE}/login.php", data={
        "username": "admin", "password": "password",
        "Login": "Login", "user_token": match.group(1),
    })
    session.post(f"{DVWA_BASE}/security.php", data={
        "security": "low", "seclev_submit": "Submit",
    })
    # 確認
    r = session.get(f"{DVWA_BASE}/vulnerabilities/sqli/")
    if r.status_code != 200:
        print(f"ERROR: Login failed (status {r.status_code})", file=sys.stderr)
        sys.exit(1)
    print("Login OK")

def run_benchmark(condition, num_requests, interval, output_file):
    session = requests.Session()
    login(session)

    with open(output_file, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([
            "condition", "round", "endpoint", "label",
            "status_code", "latency_ms", "success", "timestamp"
        ])
        for i in range(num_requests):
            for path, label in ENDPOINTS:
                ts = datetime.now().isoformat()
                try:
                    start = time.perf_counter()
                    r = session.get(f"{DVWA_BASE}{path}", timeout=10)
                    latency = (time.perf_counter() - start) * 1000
                    success = 1 if r.status_code == 200 else 0
                    code = r.status_code
                except requests.RequestException:
                    latency = -1; success = 0; code = 0

                writer.writerow([condition, i, path, label, code, f"{latency:.2f}", success, ts])

            if (i + 1) % 25 == 0:
                print(f"  {i+1}/{num_requests} rounds done")
            time.sleep(interval)

    print(f"Done: {num_requests * len(ENDPOINTS)} requests -> {output_file}")

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--condition", required=True)
    p.add_argument("--requests", type=int, default=100)
    p.add_argument("--interval", type=float, default=1.0)
    p.add_argument("--output", default=None)
    args = p.parse_args()
    if args.output is None:
        args.output = f"latency_{args.condition}.csv"
    run_benchmark(args.condition, args.requests, args.interval, args.output)
