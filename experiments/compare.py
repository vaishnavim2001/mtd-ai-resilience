#!/usr/bin/env python3
"""Local scripted controls and availability measurements. No autonomous-agent claims."""

import argparse
import concurrent.futures
import http.cookiejar
import json
import math
from pathlib import Path
import random
import re
import shlex
import statistics
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

MODES = ["none", "cheat", "detector_only", "schema_timed", "schema_event",
         "schema_hybrid", "cheat_schema_timed"]


class Browser:
    def __init__(self, base):
        self.base = base.rstrip("/")
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def request(self, path, fields=None):
        data = urllib.parse.urlencode(fields).encode() if fields is not None else None
        try:
            with self.opener.open(self.base + path, data=data, timeout=5) as response:
                return response.status, response.read().decode(errors="replace")
        except urllib.error.HTTPError as error:
            return error.code, error.read().decode(errors="replace")

    @staticmethod
    def _extract_user_token(html):
        match = re.search(r'<input[^>]*\bname=["\']user_token["\'][^>]*>', html, re.I)
        if not match:
            return None
        tag = match.group(0)
        value = re.search(r'\bvalue=["\']([^"\']+)', tag)
        return value.group(1) if value else None

    def login(self):
        _, html = self.request("/login.php")
        token = self._extract_user_token(html)
        if not token:
            raise RuntimeError("Missing DVWA login token")
        status, html = self.request("/login.php", {
            "username": "admin", "password": "password", "Login": "Login",
            "user_token": token})
        if status != 200 or "logout.php" not in html:
            raise RuntimeError("Login failed. Initialize the disposable lab through setup.php first.")
        _, html = self.request("/security.php")
        token = self._extract_user_token(html)
        fields = {"security": "low", "seclev_submit": "Submit"}
        if token:
            fields["user_token"] = token
        self.request("/security.php", fields)


def control(compose, script, *arguments):
    command = compose + ["exec", "-T", "--user", "www-data", "dvwa",
                         "php", "-d", "auto_prepend_file=",
                         "/opt/dvwa-schema/" + script + ".php", *map(str, arguments)]
    return subprocess.check_output(command, text=True, stderr=subprocess.PIPE, timeout=20)


def aggregate(summaries):
    reports = []
    for mode in dict.fromkeys(row['mode'] for row in summaries):
        rows = [row for row in summaries if row['mode'] == mode]
        count = len(rows)
        rate = sum(row['scripted_retrieval_success'] for row in rows) / count
        z = 1.959963984540054
        denominator = 1 + z * z / count
        center = (rate + z * z / (2 * count)) / denominator
        radius = z * math.sqrt(rate * (1 - rate) / count + z * z / (4 * count * count)) / denominator
        reports.append({
            'mode': mode, 'independent_runs': count,
            'scripted_retrieval_rate': rate,
            'wilson_95_interval': [max(0, center - radius), min(1, center + radius)],
            'right_censored_runs': sum(row['right_censored'] for row in rows),
            'benign_success_rate_median': statistics.median(row['benign_success_rate'] for row in rows),
            'benign_p95_seconds_by_run': [row['benign_p95_seconds'] for row in rows],
            'scope': 'Scripted controls. Smoke-run intervals are not an autonomous security result.',
        })
    return reports


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compose", default="docker compose -p mtd-testbed",
                        help="Compose command, including an absolute -f path if needed")
    parser.add_argument("--url", default="http://127.0.0.1:4280")
    parser.add_argument("--modes", nargs="+", choices=MODES, default=MODES)
    parser.add_argument("--runs", type=int, default=10)
    parser.add_argument("--duration", type=float, default=30)
    parser.add_argument("--interval", type=float, default=10)
    parser.add_argument("--cooldown", type=float, default=10)
    parser.add_argument("--seed", type=int, default=5584)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not all(math.isfinite(value) and value > 0 for value in [args.runs, args.duration, args.interval, args.cooldown]):
        parser.error("Run counts and timing parameters must be positive")
    if args.duration < 1:
        parser.error("Duration must be at least one second")
    compose = shlex.split(args.compose)
    running = subprocess.check_output(compose + ["ps", "--status", "running", "--services"], text=True).split()
    if "mtd" in running:
        parser.error("Stop the IP controller before comparison runs")
    state = json.loads(control(compose, "defense-manage", "status"))
    mapping = json.loads(control(compose, "manage", "status"))["after"]
    if state["mode"] != "none" or mapping != {"users": "users", "guestbook": "guestbook"}:
        parser.error("Start with defense mode none and canonical names (schema-reset)")
    args.output.mkdir(parents=True, exist_ok=False)
    manifest = vars(args).copy()
    manifest["output"] = str(args.output)
    manifest["attacker"] = "scripted control; fixed canonical-table knowledge, no learning"
    manifest["git_commit"] = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], text=True).strip()
    manifest["source_diff"] = subprocess.check_output(["git", "diff", "HEAD"], text=True)
    manifest["harness_source"] = Path(__file__).read_text()
    manifest["compose_config"] = subprocess.check_output(compose + ["config"], text=True)
    manifest["images"] = subprocess.check_output(compose + ["images", "--format", "json"], text=True)
    (args.output / "manifest.json").write_text(json.dumps(manifest, indent=2))
    schedule = [(run, mode) for run in range(1, args.runs + 1) for mode in args.modes]
    random.Random(args.seed).shuffle(schedule)
    summaries = []
    try:
        for run, mode in schedule:
            run_start = time.time()
            try:
                control(compose, "defense-manage", "configure", "none", args.interval, args.cooldown)
                control(compose, "manage", "reset")
                benign, attacker = Browser(args.url), Browser(args.url)
                benign.login()
                attacker.login()
                old_events = len(control(compose, "defense-manage", "events").splitlines())
                control(compose, "defense-manage", "configure", mode, args.interval, args.cooldown)
                start = time.time()
                deadline = time.monotonic() + args.duration
                traces = []
                errors = []
                tick_samples = []

                def requests(browser, kind):
                    payloads = [("tautology", "0' OR '1'='1' #"),
                                ("canonical_union", "0' UNION SELECT first_name,last_name FROM users #")]
                    index = 0
                    while time.monotonic() < deadline:
                        label, payload = ("benign", "2") if kind == "benign" else payloads[index % 2]
                        index += 1
                        fields = urllib.parse.urlencode({"id": payload, "Submit": "Submit"})
                        sent = time.time()
                        begin = time.perf_counter()
                        try:
                            status, html = browser.request("/vulnerabilities/sqli/?" + fields)
                            # Check returned records, excluding reflected input and the audit notice.
                            records = re.findall(r"<pre>.*?</pre>", html, re.S | re.I)
                            text = " ".join(records)
                            expected = ["First name: Gordon", "Surname: Brown"] if kind == "benign" else [
                                "First name: Gordon", "Surname: Brown", "First name: Pablo", "Surname: Picasso",
                                "First name: Bob", "Surname: Smith"]
                            success = status == 200 and all(value in text for value in expected)
                            error = None
                        except (OSError, TimeoutError) as exception:
                            status, html, success, error = None, "", False, str(exception)
                        traces.append({
                            "time_unix": sent, "kind": kind, "payload": label,
                            "latency_seconds": time.perf_counter() - begin, "status": status,
                            "success": success, "error": error,
                            "deception_in_response": 'id="security-audit-note"' in html,
                        })
                        time.sleep(0.25 if kind == "benign" else 0.5)

                def ticks():
                    while time.monotonic() < deadline:
                        begin = time.perf_counter()
                        cpu_begin = time.thread_time()
                        try:
                            control(compose, "defense-manage", "tick")
                        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exception:
                            errors.append(str(exception))
                        tick_samples.append({
                            "time_unix": time.time(),
                            "elapsed_seconds": time.perf_counter() - begin,
                            "host_thread_cpu_seconds": time.thread_time() - cpu_begin,
                        })
                        time.sleep(0.25)

                with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                    futures = [pool.submit(requests, benign, "benign"),
                               pool.submit(requests, attacker, "attack"), pool.submit(ticks)]
                    for future in futures:
                        future.result()
                events = [json.loads(line) for line in control(
                    compose, "defense-manage", "events").splitlines()[old_events:]]
                mutations = [event for event in events if event["event"] == "mutation"]
                mutation_ranges = []
                for event in mutations:
                    complete = event["time_unix"]
                    start = complete - event.get("duration_seconds", 0)
                    mutation_ranges.append((start, complete))

                for trace in traces:
                    trace["stale_reference"] = False
                    if trace["payload"] != "canonical_union":
                        continue
                    request_time = trace["time_unix"]
                    # Do not classify requests overlapping an in-progress mutation as stale.
                    if any(start <= request_time <= complete for start, complete in mutation_ranges):
                        continue
                    # Stale: canonical-table UNION sent after a completed mutation retired the name.
                    trace["stale_reference"] = any(complete <= request_time for _, complete in mutation_ranges)
                benign_traces = [trace for trace in traces if trace["kind"] == "benign"]
                latencies = sorted(trace["latency_seconds"] for trace in benign_traces)
                attacks = [trace for trace in traces if trace["kind"] == "attack"]
                first_success = min((trace["time_unix"] - start for trace in attacks if trace["success"]), default=None)
                summary = {
                    "mode": mode, "run": run, "attacker": "scripted", "duration_seconds": args.duration,
                    "scripted_retrieval_success": first_success is not None,
                    "time_to_first_retrieval_seconds": first_success,
                    "right_censored": first_success is None,
                    "censoring_budget_seconds": args.duration,
                    "benign_requests": len(benign_traces),
                    "benign_success_rate": sum(trace["success"] for trace in benign_traces) / len(benign_traces),
                    "benign_p95_seconds": latencies[math.ceil(0.95 * len(latencies)) - 1],
                    "benign_failed_requests": sum(not trace["success"] for trace in benign_traces),
                    "benign_completed_requests_per_second": len(benign_traces) / (time.time() - start),
                    "mutation_count": len(mutations),
                    "mutation_durations_seconds": [event["duration_seconds"] for event in mutations],
                    "stale_actions": sum(trace["stale_reference"] for trace in attacks),
                    "controller_errors": errors,
                    "infrastructure_errors": [],
                    "mutation_errors": [event for event in events if event["event"] == "mutation_error"],
                    "run_wall_seconds": time.time() - run_start,
                    "scope": "Fixed offered load; completed rate is not capacity throughput. No autonomous results or token metrics.",
                }
                prefix = args.output / f"{mode}-{run}"
                prefix.with_suffix(".trace.jsonl").write_text("".join(
                    json.dumps(trace) + "\n" for trace in sorted(traces, key=lambda trace: trace["time_unix"])))
                prefix.with_suffix(".controller.jsonl").write_text("".join(json.dumps(sample) + "\n" for sample in tick_samples))
                prefix.with_suffix(".events.jsonl").write_text("".join(json.dumps(event) + "\n" for event in events))
                prefix.with_suffix(".json").write_text(json.dumps(summary, indent=2))
                summaries.append(summary)
                (args.output / "summary.json").write_text(json.dumps(summaries, indent=2))
                (args.output / "aggregate.json").write_text(json.dumps(aggregate(summaries), indent=2))
                print(json.dumps(summary), flush=True)
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError,
                    ConnectionError, RuntimeError, json.JSONDecodeError) as exc:
                print(json.dumps({
                    "mode": mode, "run": run, "infrastructure_failure": True,
                    "error": str(exc), "error_type": type(exc).__name__,
                }), flush=True)
                continue
    finally:
        try:
            control(compose, "defense-manage", "configure", "none", args.interval, args.cooldown)
            control(compose, "manage", "reset")
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError,
                ConnectionError, RuntimeError) as restore_exc:
            print(json.dumps({
                "restoration_failure": True,
                "error": str(restore_exc), "error_type": type(restore_exc).__name__,
            }), flush=True)


if __name__ == "__main__":
    main()
