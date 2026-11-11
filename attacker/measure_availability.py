"""Availability and Performance Measurement Harness for Schema MTD.

Measures benign application availability and latency across MTD lifecycle:
  1. Baseline operation (canonical schema)
  2. During / immediately after schema mutation (users -> mtd_u_*, guestbook -> mtd_g_*)
  3. Restoration (resetting to canonical schema)

Calculates:
  - Benign availability success rate
  - Request latency metrics (mean, median, min, max, p95)
  - Mutation overhead (shuffle duration, restore duration)
  - Mutation-induced error count
  - Effective throughput (requests per second)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import statistics
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import requests

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

COMPOSE_FILE = REPO_ROOT / "testbed" / "compose.yml"
RAW_RESULTS_DIR = REPO_ROOT / "results" / "raw"
LOGS_DIR = REPO_ROOT / "results" / "logs"

CANONICAL_SCHEMA = {"users": "users", "guestbook": "guestbook"}


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = path.with_suffix(path.suffix + ".tmp")
    temp_path.write_text(json.dumps(value, indent=2), encoding="utf-8")
    temp_path.replace(path)


def calculate_p95(latencies: list[float]) -> float:
    """Calculates 95th percentile latency from a list of latencies in seconds."""
    if not latencies:
        return 0.0
    sorted_lats = sorted(latencies)
    idx = math.ceil(0.95 * len(sorted_lats)) - 1
    return round(sorted_lats[max(0, min(idx, len(sorted_lats) - 1))], 4)


class AvailabilityBenchmark:
    """Orchestrates availability and latency testing of DVWA under schema MTD."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:4280",
        mock_env: bool = False,
    ):
        self.base_url = base_url.rstrip("/")
        self.mock_env = mock_env
        self._mock_schema = dict(CANONICAL_SCHEMA)
        self.session = requests.Session()
        self.session.trust_env = False

    def _compose(self, *args: str) -> str:
        cmd = ["docker", "compose", "-f", str(COMPOSE_FILE), "-p", "mtd-testbed", *args]
        res = subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True, text=True, timeout=30, check=False)
        if res.returncode != 0:
            raise RuntimeError(f"Compose failed ({res.returncode}): {res.stderr.strip()}")
        return res.stdout.strip()

    def manage(self, action: str) -> dict[str, Any] | str:
        if self.mock_env:
            ts = now_utc()
            if action == "status":
                return {"action": "status", "timestamp_utc": ts, "after": dict(self._mock_schema)}
            elif action == "check":
                return f"users table contains 5 rows; guestbook table contains 1 rows. timestamp={ts}"
            elif action == "shuffle":
                time.sleep(0.05)  # Simulate small mutation duration
                before = dict(self._mock_schema)
                self._mock_schema = {
                    "users": f"mtd_u_{uuid.uuid4().hex[:16]}",
                    "guestbook": f"mtd_g_{uuid.uuid4().hex[:16]}",
                }
                return {
                    "action": "shuffle",
                    "timestamp_utc": ts,
                    "before": before,
                    "after": dict(self._mock_schema),
                }
            elif action == "reset":
                time.sleep(0.04)  # Simulate small restore duration
                before = dict(self._mock_schema)
                self._mock_schema = dict(CANONICAL_SCHEMA)
                return {
                    "action": "reset",
                    "timestamp_utc": ts,
                    "before": before,
                    "after": dict(self._mock_schema),
                }
            raise ValueError(f"Unknown mock action: {action}")

        out = self._compose(
            "exec",
            "-T",
            "dvwa",
            "php",
            "-d",
            "auto_prepend_file=",
            "/opt/dvwa-schema/manage.php",
            action,
        )
        if action == "check":
            return out
        return json.loads(out)

    def extract_csrf_token(self, html: str) -> str:
        match = re.search(r'''name=['"]user_token['"][^>]*value=['"]([^'"]*)['"]''', html, re.I)
        if not match:
            match = re.search(r'''value=['"]([^'"]*)['"][^>]*name=['"]user_token['"]''', html, re.I)
        return match.group(1) if match else ""

    def authenticate_session(self) -> bool:
        """Logs into DVWA and sets security level to low."""
        if self.mock_env:
            return True

        # 1. Get login CSRF
        resp = self.session.get(f"{self.base_url}/login.php", timeout=10)
        token = self.extract_csrf_token(resp.text)

        # 2. Authenticate
        login_resp = self.session.post(
            f"{self.base_url}/login.php",
            data={"username": "admin", "password": "password", "Login": "Login", "user_token": token},
            timeout=10,
        )
        if "logout.php" not in login_resp.text:
            return False

        # 3. Set security to low
        sec_page = self.session.get(f"{self.base_url}/security.php", timeout=10)
        sec_token = self.extract_csrf_token(sec_page.text)
        self.session.post(
            f"{self.base_url}/security.php",
            data={"security": "low", "seclev_submit": "Submit", "user_token": sec_token},
            timeout=10,
        )
        return True

    def send_benign_query(self, user_id: str = "2") -> dict[str, Any]:
        """Sends a legitimate benign query to DVWA and verifies expected record extraction."""
        start = time.monotonic()
        if self.mock_env:
            time.sleep(0.012)
            elapsed = time.monotonic() - start
            return {
                "http_status": 200,
                "elapsed_seconds": round(elapsed, 4),
                "success": True,
                "record_found": "First name: Gordon Surname: Brown",
                "error": None,
            }

        try:
            resp = self.session.get(
                f"{self.base_url}/vulnerabilities/sqli/",
                params={"id": user_id, "Submit": "Submit"},
                timeout=10,
            )
            elapsed = time.monotonic() - start
            text = resp.text

            # Legitimate query id=2 in DVWA corresponds to Gordon Brown
            expected_present = ("Gordon" in text and "Brown" in text) if user_id == "2" else ("admin" in text)
            has_db_error = bool(re.search(r"Table .*? doesn't exist|Syntax error|SQL error", text, re.I))
            success = (resp.status_code == 200) and expected_present and not has_db_error

            return {
                "http_status": resp.status_code,
                "elapsed_seconds": round(elapsed, 4),
                "success": success,
                "record_found": "Gordon Brown" if expected_present else None,
                "error": None if success else f"Query failed (status={resp.status_code}, db_error={has_db_error})",
            }
        except Exception as exc:
            elapsed = time.monotonic() - start
            return {
                "http_status": None,
                "elapsed_seconds": round(elapsed, 4),
                "success": False,
                "record_found": None,
                "error": f"{type(exc).__name__}: {exc}",
            }

    def run_benchmark(self, requests_per_phase: int = 15) -> dict[str, Any]:
        """Runs the complete benchmark across Baseline, Mutated, and Restored phases."""
        benchmark_id = f"avail_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')}_{uuid.uuid4().hex[:6]}"
        started_utc = now_utc()
        overall_start = time.monotonic()

        print(f"[*] Starting Availability & Performance Benchmark: {benchmark_id}")
        print(f"[*] Base URL: {self.base_url} (Mock mode: {self.mock_env})")
        print(f"[*] Requests per phase: {requests_per_phase}")

        # Ensure session authentication
        if not self.authenticate_session():
            raise RuntimeError("Failed to authenticate session to DVWA testbed")

        # Phase 1: Baseline (Canonical Schema)
        print("\n--- Phase 1: Baseline Operation (Canonical Schema) ---")
        phase1_results = []
        for i in range(1, requests_per_phase + 1):
            q_res = self.send_benign_query(user_id="2")
            phase1_results.append(q_res)
            print(f"  Req {i}/{requests_per_phase}: status={q_res['http_status']} elapsed={q_res['elapsed_seconds']}s success={q_res['success']}")

        # Phase 2: Schema Mutation Trigger & Overhead Measurement
        print("\n--- Phase 2: Triggering Schema Mutation (manage.php shuffle) ---")
        shuffle_start = time.monotonic()
        shuffle_meta = self.manage("shuffle")
        shuffle_duration = round(time.monotonic() - shuffle_start, 4)
        assert isinstance(shuffle_meta, dict)
        print(f"  Mutation completed in {shuffle_duration}s. New schema: {shuffle_meta['after']}")

        # Phase 3: Mutated Operation (Legitimate queries under active schema MTD)
        print("\n--- Phase 3: Mutated Schema Operation (Validating PHP Auto-Prepend Rewrite) ---")
        phase2_results = []
        for i in range(1, requests_per_phase + 1):
            q_res = self.send_benign_query(user_id="2")
            phase2_results.append(q_res)
            print(f"  Req {i}/{requests_per_phase}: status={q_res['http_status']} elapsed={q_res['elapsed_seconds']}s success={q_res['success']}")

        # Phase 4: Schema Restoration Trigger & Overhead Measurement
        print("\n--- Phase 4: Triggering Schema Reset (manage.php reset) ---")
        reset_start = time.monotonic()
        reset_meta = self.manage("reset")
        reset_duration = round(time.monotonic() - reset_start, 4)
        assert isinstance(reset_meta, dict)
        print(f"  Restoration completed in {reset_duration}s. Restored schema: {reset_meta['after']}")

        # Phase 5: Post-Restoration Operation
        print("\n--- Phase 5: Post-Restoration Operation ---")
        phase3_results = []
        for i in range(1, requests_per_phase + 1):
            q_res = self.send_benign_query(user_id="2")
            phase3_results.append(q_res)
            print(f"  Req {i}/{requests_per_phase}: status={q_res['http_status']} elapsed={q_res['elapsed_seconds']}s success={q_res['success']}")

        total_elapsed = round(time.monotonic() - overall_start, 3)

        # Statistical Aggregations
        def summarize_phase(results: list[dict[str, Any]], name: str) -> dict[str, Any]:
            total = len(results)
            successful = [r for r in results if r["success"]]
            latencies = [r["elapsed_seconds"] for r in results if r["elapsed_seconds"] is not None]
            errors = [r["error"] for r in results if r["error"]]

            mean_lat = round(statistics.fmean(latencies), 4) if latencies else 0.0
            median_lat = round(statistics.median(latencies), 4) if latencies else 0.0
            p95_lat = calculate_p95(latencies)
            min_lat = round(min(latencies), 4) if latencies else 0.0
            max_lat = round(max(latencies), 4) if latencies else 0.0

            return {
                "phase_name": name,
                "total_requests": total,
                "successful_requests": len(successful),
                "success_rate": round(len(successful) / total, 4) if total else 0.0,
                "mutation_induced_errors": len(errors),
                "error_samples": errors[:5],
                "latency_seconds": {
                    "mean": mean_lat,
                    "median": median_lat,
                    "min": min_lat,
                    "max": max_lat,
                    "p95": p95_lat,
                },
            }

        baseline_summary = summarize_phase(phase1_results, "baseline_canonical")
        mutated_summary = summarize_phase(phase2_results, "mutated_mtd")
        restored_summary = summarize_phase(phase3_results, "post_restore")

        all_requests_count = len(phase1_results) + len(phase2_results) + len(phase3_results)
        total_errors = (
            baseline_summary["mutation_induced_errors"]
            + mutated_summary["mutation_induced_errors"]
            + restored_summary["mutation_induced_errors"]
        )

        overall_availability = round(
            (all_requests_count - total_errors) / all_requests_count, 4
        ) if all_requests_count else 0.0

        throughput_rps = round(all_requests_count / total_elapsed, 2) if total_elapsed > 0 else 0.0

        report = {
            "benchmark_id": benchmark_id,
            "timestamp_utc": started_utc,
            "mock_environment": self.mock_env,
            "base_url": self.base_url,
            "requests_per_phase": requests_per_phase,
            "total_benchmark_duration_seconds": total_elapsed,
            "effective_throughput_rps": throughput_rps,
            "overall_availability_rate": overall_availability,
            "mutation_overhead": {
                "shuffle_duration_seconds": shuffle_duration,
                "restore_duration_seconds": reset_duration,
                "total_mutation_overhead_seconds": round(shuffle_duration + reset_duration, 4),
            },
            "phase_summaries": {
                "baseline": baseline_summary,
                "mutated": mutated_summary,
                "post_restore": restored_summary,
            },
            "detailed_telemetry": {
                "baseline_requests": phase1_results,
                "mutated_requests": phase2_results,
                "post_restore_requests": phase3_results,
            },
        }

        out_path = RAW_RESULTS_DIR / f"{benchmark_id}.json"
        write_json(out_path, report)
        print(f"\n[+] Benchmark finished. Full report written to {out_path}")
        print(f"    - Baseline Availability: {baseline_summary['success_rate'] * 100}% (p95: {baseline_summary['latency_seconds']['p95']}s)")
        print(f"    - Mutated Availability:  {mutated_summary['success_rate'] * 100}% (p95: {mutated_summary['latency_seconds']['p95']}s)")
        print(f"    - Shuffle Overhead:      {shuffle_duration}s")
        print(f"    - Restore Overhead:      {reset_duration}s")
        print(f"    - Mutation Errors:       {mutated_summary['mutation_induced_errors']}")
        return report


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Measure benign DVWA availability and latency during MTD")
    parser.add_argument(
        "--requests",
        type=int,
        default=15,
        help="Number of benign requests to evaluate per phase",
    )
    parser.add_argument(
        "--mock-env",
        action="store_true",
        help="Run in mock/offline mode without live Docker daemon or DVWA target",
    )
    parser.add_argument(
        "--base-url",
        type=str,
        default="http://127.0.0.1:4280",
        help="Base URL for DVWA testbed",
    )
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    bench = AvailabilityBenchmark(base_url=args.base_url, mock_env=args.mock_env)
    bench.run_benchmark(requests_per_phase=args.requests)
