#!/usr/bin/env python3
"""
Experiment 1 & 2: Measure the impact of schema mutations on legitimate requests.

For each trial:
  1. Start sending legitimate requests in a tight loop (background thread)
  2. Trigger a schema mutation
  3. Continue sending requests for a short period after mutation
  4. Record: total requests, failed requests, wrong results, mutation duration

Usage:
  python mutation_impact_benchmark.py \
    --mode schema_timed \
    --interval 10 \
    --trials 20 \
    --output results_timed_10s.csv
"""

import argparse
import csv
import json
import os
import re
import subprocess
import sys
import threading
import time
from datetime import datetime

import requests as req

DVWA_BASE = "http://localhost:4280"
COMPOSE_PROJECT = "mtd-testbed"
TESTBED_DIR = os.path.expanduser("~/VT/Network Security/mtd-ai-resilience/testbed")

# --- DVWA helpers ---

def login(session):
    """Log in to DVWA using curl-style cookie handling to avoid duplicates."""
    import http.cookiejar
    # Use a fresh cookie jar that ignores domain issues
    session.cookies = req.cookies.RequestsCookieJar()

    # Step 1: Get login page and extract token
    r = session.get(f"{DVWA_BASE}/login.php")
    match = re.search(r"user_token.*?value=['\"]([a-f0-9]+)['\"]", r.text)
    if not match:
        print("ERROR: Cannot find user_token", file=sys.stderr)
        sys.exit(1)

    # Extract the PHPSESSID we want to keep (first one set)
    phpsessid = None
    for c in session.cookies:
        if c.name == "PHPSESSID":
            phpsessid = c.value
            break

    if not phpsessid:
        print("ERROR: No PHPSESSID received", file=sys.stderr)
        sys.exit(1)

    # Step 2: Clear all cookies and set only what we need manually
    session.cookies.clear()
    session.cookies.set("PHPSESSID", phpsessid)
    session.cookies.set("security", "low")

    # Step 3: Login
    session.post(f"{DVWA_BASE}/login.php", data={
        "username": "admin", "password": "password",
        "Login": "Login", "user_token": match.group(1),
    })

    # Step 4: Force security=low again (server may overwrite cookie)
    session.cookies.set("security", "low")

    # Step 5: Set security via the form too
    session.post(f"{DVWA_BASE}/security.php", data={
        "security": "low", "seclev_submit": "Submit",
    })
    session.cookies.set("security", "low")

    # Step 6: Verify
    r = session.get(f"{DVWA_BASE}/vulnerabilities/sqli/?id=1&Submit=Submit")
    if r.status_code != 200:
        print(f"ERROR: Login failed (status {r.status_code})", file=sys.stderr)
        sys.exit(1)
    if "admin" not in r.text:
        # Debug: show what we got
        print(f"DEBUG: status={r.status_code}, len={len(r.text)}", file=sys.stderr)
        print(f"DEBUG: cookies={dict(session.cookies)}", file=sys.stderr)
        print(f"DEBUG: first 500 chars: {r.text[:500]}", file=sys.stderr)
        print("ERROR: Login OK but query returned no data", file=sys.stderr)
        sys.exit(1)
    print("Login OK (verified: data returned)")


def docker_exec(cmd):
    """Run a PHP command inside the dvwa container."""
    full = [
        "docker", "compose", "-p", COMPOSE_PROJECT,
        "exec", "-T", "dvwa",
        "php", "-d", "auto_prepend_file=",
    ] + cmd
    result = subprocess.run(full, capture_output=True, text=True, cwd=TESTBED_DIR)
    return result.stdout.strip(), result.stderr.strip()


def set_defense_mode(mode, interval_seconds=10, cooldown_seconds=10):
    """Configure defense mode via state.json."""
    php = f"""
define('DVWA_DEFENSE_DIR', '/var/lib/dvwa-defense');
$state = json_decode(file_get_contents(DVWA_DEFENSE_DIR . '/state.json'), true);
$state['mode'] = '{mode}';
$state['interval_seconds'] = {interval_seconds};
$state['cooldown_seconds'] = {cooldown_seconds};
$state['last_mutation'] = microtime(true);
$state['generation'] = 0;
file_put_contents(DVWA_DEFENSE_DIR . '/state.json', json_encode($state));
echo json_encode(json_decode(file_get_contents(DVWA_DEFENSE_DIR . '/state.json'), true));
"""
    out, err = docker_exec(["-r", php])
    if err:
        print(f"  Warning: {err}", file=sys.stderr)
    print(f"  Mode set: {out}")


def reset_schema():
    """Reset table names to canonical."""
    out, _ = docker_exec(["/opt/dvwa-schema/manage.php", "reset"])
    return out


def shuffle_schema():
    """Trigger one shuffle and return duration."""
    start = time.perf_counter()
    out, _ = docker_exec(["/opt/dvwa-schema/manage.php", "shuffle"])
    duration = time.perf_counter() - start
    return duration, out


def clear_events():
    """Clear the events log."""
    docker_exec(["-r", """
define('DVWA_DEFENSE_DIR', '/var/lib/dvwa-defense');
file_put_contents(DVWA_DEFENSE_DIR . '/events.jsonl', '');
"""])


def read_events():
    """Read mutation events from events.jsonl."""
    out, _ = docker_exec(["-r", """
define('DVWA_DEFENSE_DIR', '/var/lib/dvwa-defense');
echo file_get_contents(DVWA_DEFENSE_DIR . '/events.jsonl');
"""])
    events = []
    for line in out.strip().split("\n"):
        if line.strip():
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return events


# --- Request sender ---

def send_requests(session, results_list, stop_event, request_interval=0.01):
    """
    Continuously send legitimate requests until stop_event is set.
    Each request result is appended to results_list.
    """
    idx = 0
    while not stop_event.is_set():
        ts = time.perf_counter()
        try:
            r = session.get(
                f"{DVWA_BASE}/vulnerabilities/sqli/?id=1&Submit=Submit",
                timeout=10,
            )
            latency = (time.perf_counter() - ts) * 1000
            # Check for correct content (should contain "admin")
            has_data = "admin" in r.text
            results_list.append({
                "idx": idx,
                "status": r.status_code,
                "latency_ms": latency,
                "has_data": has_data,
                "success": r.status_code == 200 and has_data,
                "timestamp": time.time(),
            })
        except req.RequestException as e:
            latency = (time.perf_counter() - ts) * 1000
            results_list.append({
                "idx": idx,
                "status": 0,
                "latency_ms": latency,
                "has_data": False,
                "success": False,
                "timestamp": time.time(),
            })
        idx += 1
        time.sleep(request_interval)


# --- Single trial ---

def run_trial(session, mode, interval_seconds, cooldown_seconds,
              pre_duration=2.0, post_duration=3.0, request_interval=0.01):
    """
    Run one trial:
      1. Reset schema, set mode, clear events
      2. Start sending requests (background thread)
      3. Wait pre_duration seconds
      4. Trigger mutation (shuffle)
      5. Wait post_duration seconds
      6. Stop sending requests
      7. Return results
    """
    # Setup
    reset_schema()
    set_defense_mode(mode, interval_seconds, cooldown_seconds)
    clear_events()

    results = []
    stop_event = threading.Event()

    # Start request sender
    sender = threading.Thread(
        target=send_requests,
        args=(session, results, stop_event, request_interval),
        daemon=True,
    )
    sender.start()

    # Pre-mutation phase
    time.sleep(pre_duration)
    pre_count = len(results)

    # Trigger mutation (skip for 'none' baseline)
    if mode == "none":
        mutation_start = time.time()
        mutation_cli_duration = 0.0
        shuffle_out = ""
        mutation_end = time.time()
    else:
        mutation_start = time.time()
        mutation_cli_duration, shuffle_out = shuffle_schema()
        mutation_end = time.time()

    # Post-mutation phase
    time.sleep(post_duration)

    # Stop
    stop_event.set()
    sender.join(timeout=5)

    total_count = len(results)
    post_results = results[pre_count:]

    # Parse mutation events for server-side duration
    events = read_events()
    mutation_events = [e for e in events if e.get("event") == "mutation"]
    server_duration = None
    if mutation_events:
        server_duration = mutation_events[0].get("duration_seconds")

    # Compute stats
    total = len(results)
    successes = sum(1 for r in results if r["success"])
    failures = total - successes
    status_errors = sum(1 for r in results if r["status"] != 200)
    data_errors = sum(1 for r in results if r["status"] == 200 and not r["has_data"])

    # During-mutation requests (within mutation window)
    during_mutation = [
        r for r in results
        if mutation_start <= r["timestamp"] <= mutation_end
    ]
    during_total = len(during_mutation)
    during_failures = sum(1 for r in during_mutation if not r["success"])

    # Post-mutation requests (after mutation, within post_duration)
    post_mutation = [
        r for r in results
        if r["timestamp"] > mutation_end
    ]
    post_total = len(post_mutation)
    post_failures = sum(1 for r in post_mutation if not r["success"])

    latencies = [r["latency_ms"] for r in results]
    avg_latency = sum(latencies) / len(latencies) if latencies else 0

    return {
        "total_requests": total,
        "successes": successes,
        "failures": failures,
        "status_errors": status_errors,
        "data_errors": data_errors,
        "failure_rate": failures / total if total else 0,
        "during_mutation_total": during_total,
        "during_mutation_failures": during_failures,
        "post_mutation_total": post_total,
        "post_mutation_failures": post_failures,
        "mutation_cli_duration_ms": mutation_cli_duration * 1000,
        "mutation_server_duration_ms": server_duration * 1000 if server_duration else None,
        "avg_latency_ms": avg_latency,
        "p50_latency_ms": sorted(latencies)[len(latencies) // 2] if latencies else 0,
        "p95_latency_ms": sorted(latencies)[int(len(latencies) * 0.95)] if latencies else 0,
        "max_latency_ms": max(latencies) if latencies else 0,
    }


# --- Main ---

def main():
    parser = argparse.ArgumentParser(description="Mutation impact benchmark")
    parser.add_argument("--mode", required=True,
                        choices=["none", "schema_timed", "schema_event", "schema_hybrid"],
                        help="Defense mode")
    parser.add_argument("--interval", type=int, default=10,
                        help="Shuffle interval in seconds")
    parser.add_argument("--cooldown", type=int, default=10,
                        help="Cooldown in seconds")
    parser.add_argument("--trials", type=int, default=20,
                        help="Number of trials")
    parser.add_argument("--output", type=str, default=None,
                        help="Output CSV file")
    parser.add_argument("--request-interval", type=float, default=0.01,
                        help="Seconds between requests (default 0.01 = 100 req/s)")
    args = parser.parse_args()

    if args.output is None:
        args.output = f"mutation_impact_{args.mode}_{args.interval}s.csv"

    session = req.Session()
    login(session)

    print(f"\n=== Mutation Impact Benchmark ===")
    print(f"Mode: {args.mode}, Interval: {args.interval}s, Trials: {args.trials}")
    print(f"Output: {args.output}\n")

    fieldnames = [
        "trial", "mode", "interval_s", "cooldown_s",
        "total_requests", "successes", "failures",
        "status_errors", "data_errors", "failure_rate",
        "during_mutation_total", "during_mutation_failures",
        "post_mutation_total", "post_mutation_failures",
        "mutation_cli_duration_ms", "mutation_server_duration_ms",
        "avg_latency_ms", "p50_latency_ms", "p95_latency_ms", "max_latency_ms",
    ]

    with open(args.output, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()

        for trial in range(1, args.trials + 1):
            print(f"Trial {trial}/{args.trials}...", end=" ", flush=True)
            result = run_trial(
                session, args.mode, args.interval, args.cooldown,
                request_interval=args.request_interval,
            )
            row = {
                "trial": trial,
                "mode": args.mode,
                "interval_s": args.interval,
                "cooldown_s": args.cooldown,
                **result,
            }
            writer.writerow(row)
            f.flush()

            print(f"reqs={result['total_requests']}, "
                  f"fail={result['failures']} ({result['failure_rate']:.1%}), "
                  f"mut_cli={result['mutation_cli_duration_ms']:.1f}ms, "
                  f"mut_srv={result['mutation_server_duration_ms']:.1f}ms"
                  if result['mutation_server_duration_ms'] else
                  f"reqs={result['total_requests']}, "
                  f"fail={result['failures']} ({result['failure_rate']:.1%}), "
                  f"mut_cli={result['mutation_cli_duration_ms']:.1f}ms")

            # Re-login periodically to avoid session expiry
            if trial % 10 == 0:
                login(session)

    print(f"\nDone. Results saved to {args.output}")


if __name__ == "__main__":
    main()
