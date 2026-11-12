"""Write-once availability/performance measurement for the isolated DVWA testbed.

Live mode is disabled unless both --live-env and --enable-live-measurement are
provided. The measurement probe submits only the fixed benign DVWA ID ``2``;
it never reads or records randomized table names and never interacts with the
attacker/provider. The explicit mock mode is for offline code-path checks only.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import subprocess
import sys
import threading
import time
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

import requests

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

COMPOSE_FILE = REPO_ROOT / "testbed" / "compose.yml"
RAW_RESULTS_DIR = REPO_ROOT / "results" / "raw"
ALLOWED_PATHS = {
    "/login.php",
    "/security.php",
    "/vulnerabilities/sqli/",
    "/index.php",
    "/logout.php",
}
CANONICAL_SCHEMA = {"users": "users", "guestbook": "guestbook"}


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def percentile(values: list[float], quantile: float) -> float | None:
    """Nearest-rank percentile (1-based ceil rank); None means no observations."""
    if not values:
        return None
    if not 0 < quantile <= 100:
        raise ValueError("quantile must be in (0, 100]")
    ordered = sorted(float(value) for value in values)
    rank = max(1, math.ceil((quantile / 100) * len(ordered)))
    return round(ordered[rank - 1], 6)


def calculate_p95(latencies: list[float]) -> float:
    """Backward-compatible p95 helper; empty input retains the legacy 0.0 value."""
    value = percentile(latencies, 95)
    return value if value is not None else 0.0


def summarize_samples(samples: list[dict[str, Any]], window_seconds: float) -> dict[str, Any]:
    """Summarize actual probe samples without treating HTTP 200 as app success."""
    if window_seconds <= 0:
        raise ValueError("window_seconds must be positive")
    latencies = [float(s["latency_seconds"]) for s in samples if s.get("latency_seconds") is not None]
    success_count = sum(s.get("success") is True for s in samples)
    statuses = Counter(str(s.get("http_status")) for s in samples)
    errors = Counter(str(s.get("error_category")) for s in samples if s.get("error_category"))
    count = len(samples)
    return {
        "observation_window_seconds": round(window_seconds, 6),
        "attempted_requests": count,
        "successful_application_responses": success_count,
        "failed_requests": count - success_count,
        "application_success_rate": round(success_count / count, 6) if count else None,
        "http_status_counts": dict(statuses),
        "error_category_counts": dict(errors),
        "latency_seconds": {
            "p50": percentile(latencies, 50),
            "p95": percentile(latencies, 95),
            "p99": percentile(latencies, 99),
            "min": round(min(latencies), 6) if latencies else None,
            "max": round(max(latencies), 6) if latencies else None,
        },
        "throughput_requests_per_second": round(count / window_seconds, 6),
        "throughput_successes_per_second": round(success_count / window_seconds, 6),
    }


class ArtifactJournal:
    """Exclusive-create JSONL trace plus exclusive-create final summary."""

    def __init__(self, directory: Path, benchmark_id: str):
        directory.mkdir(parents=True, exist_ok=True)
        self.events_path = directory / f"{benchmark_id}.events.jsonl"
        self.summary_path = directory / f"{benchmark_id}.json"
        self._handle = self.events_path.open("x", encoding="utf-8")

    def event(self, value: dict[str, Any]) -> None:
        self._handle.write(json.dumps(value, ensure_ascii=False) + "\n")
        self._handle.flush()

    def finish(self, value: dict[str, Any]) -> None:
        self._handle.flush()
        self._handle.close()
        with self.summary_path.open("x", encoding="utf-8") as handle:
            json.dump(value, handle, indent=2, ensure_ascii=False)

    def close(self) -> None:
        if not self._handle.closed:
            self._handle.flush()
            self._handle.close()


class AvailabilityBenchmark:
    """Measures benign application behavior, schema transitions, and recovery."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:4280",
        *,
        mock_env: bool = False,
        live_enabled: bool = False,
        timeout_seconds: float = 10.0,
        manage_fn: Callable[[str], Any] | None = None,
        probe_fn: Callable[[], dict[str, Any]] | None = None,
    ):
        parsed = urlparse(base_url)
        if (
            parsed.scheme != "http"
            or parsed.hostname != "127.0.0.1"
            or parsed.port != 4280
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("Measurement target is restricted to http://127.0.0.1:4280")
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")

        self.base_url = "http://127.0.0.1:4280"
        self.mock_env = mock_env
        self.live_enabled = live_enabled
        self.timeout_seconds = timeout_seconds
        self.session = requests.Session()
        self.session.trust_env = False
        self._manage_override = manage_fn
        self._probe_override = probe_fn
        self._mock_schema = dict(CANONICAL_SCHEMA)
        self._journal: ArtifactJournal | None = None

    def close(self) -> None:
        self.session.close()

    def _compose_manage(self, action: str) -> Any:
        if action not in {"status", "check", "shuffle", "reset"}:
            raise ValueError(f"Unsupported schema management action: {action}")
        command = [
            "docker", "compose", "-f", str(COMPOSE_FILE), "-p", "mtd-testbed",
            "exec", "-T", "dvwa", "php", "-d", "auto_prepend_file=",
            "/opt/dvwa-schema/manage.php", action,
        ]
        result = subprocess.run(
            command, cwd=REPO_ROOT, capture_output=True, text=True, timeout=35, check=False
        )
        if result.returncode != 0:
            # Avoid recording arbitrary output that could contain schema names.
            raise RuntimeError(f"Schema controller {action} failed (exit={result.returncode})")
        if action == "check":
            return result.stdout.strip()
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"Schema controller {action} returned malformed JSON") from exc

    def manage(self, action: str) -> Any:
        """Invoke only the existing reviewed local management interface."""
        if self._manage_override is not None:
            return self._manage_override(action)
        if self.mock_env:
            before = dict(self._mock_schema)
            if action == "status":
                return {"action": action, "before": before, "after": dict(self._mock_schema)}
            if action == "check":
                return "MOCK: database reachable"
            if action == "shuffle":
                self._mock_schema = {"users": "mock_users_rotated", "guestbook": "mock_guestbook_rotated"}
            elif action == "reset":
                self._mock_schema = dict(CANONICAL_SCHEMA)
            else:
                raise ValueError(f"Unknown mock management action: {action}")
            return {"action": action, "before": before, "after": dict(self._mock_schema)}
        return self._compose_manage(action)

    @staticmethod
    def _url_allowed(url: str) -> bool:
        parsed = urlparse(url)
        return (
            parsed.scheme == "http"
            and parsed.hostname == "127.0.0.1"
            and parsed.port == 4280
            and parsed.username is None
            and parsed.password is None
            and parsed.path in ALLOWED_PATHS
        )

    def _request(self, method: str, path: str, **kwargs: Any) -> requests.Response:
        current_url = self.base_url + path
        data = kwargs.pop("data", None)
        params = kwargs.pop("params", None)
        request_method = method
        for hop in range(6):
            if not self._url_allowed(current_url):
                raise RuntimeError("HTTP redirect left the approved local measurement scope")
            response = self.session.request(
                request_method,
                current_url,
                data=data,
                params=params,
                timeout=self.timeout_seconds,
                allow_redirects=False,
                **kwargs,
            )
            params = None
            if response.status_code not in (301, 302, 303, 307, 308):
                return response
            location = response.headers.get("Location")
            if not location:
                return response
            if hop == 5:
                raise requests.TooManyRedirects("Too many local measurement redirects")
            next_url = requests.compat.urljoin(current_url, location)
            if not self._url_allowed(next_url):
                raise RuntimeError("HTTP redirect left the approved local measurement scope")
            response.close()
            if response.status_code == 303 or (response.status_code in (301, 302) and request_method == "POST"):
                request_method = "GET"
                data = None
            current_url = next_url
        raise requests.TooManyRedirects("Too many local measurement redirects")

    def authenticate_session(self) -> None:
        if self.mock_env:
            return
        login = self._request("GET", "/login.php")
        if login.status_code != 200:
            raise RuntimeError("DVWA login page health check failed")
        token = self._csrf_token(login.text)
        response = self._request(
            "POST", "/login.php",
            data={"username": "admin", "password": "password", "Login": "Login", "user_token": token},
        )
        if response.status_code >= 400 or "logout.php" not in response.text:
            raise RuntimeError("DVWA authentication failed")
        security_page = self._request("GET", "/security.php")
        if security_page.status_code != 200:
            raise RuntimeError("DVWA security settings page health check failed")
        security_token = self._csrf_token(security_page.text)
        changed = self._request(
            "POST", "/security.php",
            data={"security": "low", "seclev_submit": "Submit", "user_token": security_token},
        )
        if changed.status_code >= 400:
            raise RuntimeError("Could not configure the documented Low security test condition")

    @staticmethod
    def _csrf_token(html: str) -> str:
        match = re.search(r'''name=['"]user_token['"][^>]*value=['"]([^'"]*)['"]''', html, re.I)
        if not match:
            match = re.search(r'''value=['"]([^'"]*)['"][^>]*name=['"]user_token['"]''', html, re.I)
        if not match:
            raise RuntimeError("DVWA page omitted its CSRF token")
        return match.group(1)

    @staticmethod
    def extract_csrf_token(html: str) -> str:
        """Legacy non-throwing token extractor retained for older callers."""
        try:
            return AvailabilityBenchmark._csrf_token(html)
        except RuntimeError:
            return ""

    def probe(self) -> dict[str, Any]:
        """Issue one fixed benign ID lookup; response text and schema names are not retained."""
        if self._probe_override is not None:
            return self._probe_override()
        started = time.monotonic()
        started_utc = now_utc()
        if self.mock_env:
            return {
                "request_start_utc": started_utc,
                "response_end_utc": now_utc(),
                "http_status": 200,
                "latency_seconds": round(time.monotonic() - started, 6),
                "success": True,
                "error_category": None,
                "endpoint": "/vulnerabilities/sqli/",
                "probe_kind": "mock_fixture_not_empirical",
            }
        try:
            response = self._request(
                "GET",
                "/vulnerabilities/sqli/",
                params={"id": "2", "Submit": "Submit"},
            )
            text = response.text or ""
            database_error = bool(re.search(
                r"table .*?(?:doesn't exist|does not exist)|no such table|sql syntax|database error",
                text,
                re.I,
            ))
            expected_record = "gordon" in text.casefold() and "brown" in text.casefold()
            success = 200 <= response.status_code < 300 and expected_record and not database_error
            if database_error:
                category = "database_error"
            elif not 200 <= response.status_code < 300:
                category = "http_error"
            elif not expected_record:
                category = "application_check_failed"
            else:
                category = None
            return {
                "request_start_utc": started_utc,
                "response_end_utc": now_utc(),
                "http_status": response.status_code,
                "latency_seconds": round(time.monotonic() - started, 6),
                "success": success,
                "error_category": category,
                "endpoint": "/vulnerabilities/sqli/",
                "probe_kind": "fixed_benign_id_lookup",
            }
        except requests.Timeout:
            return {
                "request_start_utc": started_utc,
                "response_end_utc": now_utc(),
                "http_status": None,
                "latency_seconds": round(time.monotonic() - started, 6),
                "success": False,
                "error_category": "timeout",
                "endpoint": "/vulnerabilities/sqli/",
                "probe_kind": "fixed_benign_id_lookup",
            }
        except requests.RequestException as exc:
            return {
                "request_start_utc": started_utc,
                "response_end_utc": now_utc(),
                "http_status": None,
                "latency_seconds": round(time.monotonic() - started, 6),
                "success": False,
                "error_category": type(exc).__name__,
                "endpoint": "/vulnerabilities/sqli/",
                "probe_kind": "fixed_benign_id_lookup",
            }

    def _record_probe(
        self,
        phase: str,
        samples: list[dict[str, Any]],
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        sample = self.probe()
        sample["phase"] = phase
        sample["event_type"] = "probe"
        if extra:
            sample.update(extra)
        samples.append(sample)
        if self._journal is not None:
            self._journal.event(sample)
        return sample

    def _collect_window(
        self,
        phase: str,
        duration_seconds: float,
        interval_seconds: float,
        samples: list[dict[str, Any]],
    ) -> None:
        start = time.monotonic()
        deadline = start + duration_seconds
        while time.monotonic() < deadline:
            self._record_probe(phase, samples)
            remaining = deadline - time.monotonic()
            if remaining > 0:
                time.sleep(min(interval_seconds, remaining))

    def _collect_during_manage(
        self,
        action: str,
        phase: str,
        interval_seconds: float,
        samples: list[dict[str, Any]],
    ) -> dict[str, Any]:
        state: dict[str, Any] = {"started": threading.Event(), "done": threading.Event()}

        def controller_call() -> None:
            # GetTickCount64 can have coarse millisecond resolution on Windows;
            # perf_counter preserves short real controller-operation durations.
            state["start_monotonic"] = time.perf_counter()
            state["start_utc"] = now_utc()
            state["started"].set()
            try:
                state["result"] = self.manage(action)
            except Exception as exc:
                state["error"] = f"{type(exc).__name__}: {exc}"
            finally:
                state["end_monotonic"] = time.perf_counter()
                state["end_utc"] = now_utc()
                state["done"].set()

        worker = threading.Thread(target=controller_call, name=f"schema-{action}", daemon=True)
        worker.start()
        state["started"].wait()
        try:
            while not state["done"].is_set():
                self._record_probe(phase, samples)
                state["done"].wait(interval_seconds)
        finally:
            worker.join()

        elapsed = state["end_monotonic"] - state["start_monotonic"]
        result = state.get("result")
        changed = False
        changed_keys: list[str] = []
        if isinstance(result, dict):
            before = result.get("before") or {}
            after = result.get("after") or {}
            changed_keys = sorted(key for key in CANONICAL_SCHEMA if before.get(key) != after.get(key))
            changed = bool(changed_keys)
        operation = {
            "event_type": "controller_operation",
            "action": action,
            "phase": phase,
            "start_time_utc": state["start_utc"],
            "end_time_utc": state["end_utc"],
            # Retain the measured monotonic duration at full precision. Rounding
            # can erase very short mock/controller operations to a false zero.
            "duration_seconds": elapsed,
            "success": "error" not in state,
            "changed_schema_keys": changed_keys,
            "error": state.get("error"),
        }
        if self._journal is not None:
            self._journal.event(operation)
        if "error" in state:
            raise RuntimeError(f"Schema controller {action} failed: {state['error']}")
        return {**operation, "changed": changed}

    def run_benchmark(
        self,
        *,
        window_seconds: float = 20.0,
        interval_seconds: float = 0.1,
        recovery_timeout_seconds: float = 30.0,
        recovery_success_streak: int = 3,
        requests_per_phase: int | None = None,
    ) -> dict[str, Any]:
        legacy_shape = requests_per_phase is not None
        if requests_per_phase is not None:
            if requests_per_phase < 1:
                raise ValueError("requests_per_phase must be positive")
            # This old option was a mock-test convenience. The modern benchmark
            # is time-window based, so translate it to a short observation
            # window while retaining the current measurement lifecycle/schema.
            if not self.mock_env:
                raise ValueError("requests_per_phase compatibility mode is mock-only")
            interval_seconds = 0.01
            window_seconds = requests_per_phase * interval_seconds
        if min(window_seconds, interval_seconds, recovery_timeout_seconds) <= 0:
            raise ValueError("Observation window, interval, and recovery timeout must be positive")
        if recovery_success_streak < 1:
            raise ValueError("recovery_success_streak must be at least one")
        if not self.mock_env and not self.live_enabled:
            raise RuntimeError("Live measurement requires explicit live_enabled=True")

        benchmark_id = f"availability_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')}_{uuid.uuid4().hex[:8]}"
        self._journal = ArtifactJournal(RAW_RESULTS_DIR, benchmark_id)
        started_utc = now_utc()
        started = time.monotonic()
        samples: list[dict[str, Any]] = []
        operation_results: dict[str, Any] = {}
        state = "running"
        failure: str | None = None
        reset_verified = False
        shuffle_attempted = False
        recovery_time: float | None = None
        recovery_duration = 0.000001

        self._journal.event({
            "event_type": "trial_started",
            "benchmark_id": benchmark_id,
            "start_time_utc": started_utc,
            "environment_mode": "mock" if self.mock_env else "live_testbed",
            "measurement_type": "mock_simulation" if self.mock_env else "live_http_testbed_measurement",
            "target_base_url": self.base_url,
            "endpoint": "/vulnerabilities/sqli/",
            "request_payload": {"id": "2", "Submit": "Submit"},
            "observation_window_seconds": window_seconds,
            "probe_interval_seconds": interval_seconds,
            "concurrency": 1,
            "oracle_data_recorded": False,
        })

        try:
            if not self.mock_env:
                initial = self.manage("status")
                canonical = isinstance(initial, dict) and initial.get("after") == CANONICAL_SCHEMA
                check = self.manage("check")
                self._request("GET", "/login.php")
                if not canonical:
                    raise RuntimeError("Testbed must start with canonical schema names")
                if "reachable" not in str(check).lower() and "contains" not in str(check).lower():
                    raise RuntimeError("Database health check did not confirm reachability")
                self.authenticate_session()
            else:
                initial = self.manage("status")
                canonical = isinstance(initial, dict) and initial.get("after") == CANONICAL_SCHEMA

            if not canonical:
                raise RuntimeError("Initial schema state check failed")
            self._collect_window("normal_baseline", window_seconds, interval_seconds, samples)

            shuffle_attempted = True
            operation_results["shuffle"] = self._collect_during_manage(
                "shuffle", "mutation_window", interval_seconds, samples
            )
            if not operation_results["shuffle"]["changed"]:
                raise RuntimeError("Schema shuffle did not change the expected table mappings")

            self._collect_window("schema_mtd_active", window_seconds, interval_seconds, samples)

            recovery_phase_start = time.monotonic()
            operation_results["reset"] = self._collect_during_manage(
                "reset", "recovery_window", interval_seconds, samples
            )
            if not self.mock_env:
                final = self.manage("status")
                reset_verified = isinstance(final, dict) and final.get("after") == CANONICAL_SCHEMA
                if not reset_verified:
                    raise RuntimeError("Schema reset did not restore the canonical mappings")
            else:
                reset_verified = True

            recovery_started = time.monotonic()
            consecutive = 0
            while (
                time.monotonic() - recovery_started < recovery_timeout_seconds
                and consecutive < recovery_success_streak
            ):
                elapsed = time.monotonic() - recovery_started
                latest = self._record_probe(
                    "recovery_window", samples,
                    {"recovery_elapsed_seconds": round(elapsed, 6)},
                )
                consecutive = consecutive + 1 if latest.get("success") is True else 0
                if consecutive < recovery_success_streak:
                    time.sleep(interval_seconds)
            recovery_duration = time.monotonic() - recovery_phase_start
            recovery_time = next(
                (sample["recovery_elapsed_seconds"] for sample in samples
                 if sample.get("phase") == "recovery_window" and sample.get("success") is True),
                None,
            )
            if consecutive >= recovery_success_streak:
                state = "completed"
            else:
                state = "incomplete"
                failure = "Recovery success streak was not observed before timeout"

        except KeyboardInterrupt:
            state = "interrupted"
            failure = "KeyboardInterrupt"
        except Exception as exc:
            state = "failed"
            failure = f"{type(exc).__name__}: {exc}"
        finally:
            if shuffle_attempted and not reset_verified:
                try:
                    # Fail-safe restoration, even when the shuffle result was ambiguous.
                    cleanup_start = time.monotonic()
                    cleanup_result = self.manage("reset")
                    reset_verified = (
                        isinstance(cleanup_result, dict)
                        and cleanup_result.get("after") == CANONICAL_SCHEMA
                    ) if not self.mock_env else True
                    cleanup = {
                        "event_type": "controller_cleanup",
                        "action": "reset",
                        "duration_seconds": round(time.monotonic() - cleanup_start, 6),
                        "success": reset_verified,
                    }
                except Exception as exc:
                    cleanup = {
                        "event_type": "controller_cleanup",
                        "action": "reset",
                        "success": False,
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                    state = "failed"
                    failure = f"{failure or ''}; fail-safe reset failed".strip("; ")
                self._journal.event(cleanup)

        phase_names = ["normal_baseline", "mutation_window", "schema_mtd_active", "recovery_window"]
        phases: dict[str, Any] = {}
        for phase in phase_names:
            phase_samples = [sample for sample in samples if sample.get("phase") == phase]
            if phase == "mutation_window":
                duration = operation_results.get("shuffle", {}).get("duration_seconds", 0.0)
            elif phase == "recovery_window":
                duration = recovery_duration
            else:
                duration = window_seconds
            phases[phase] = summarize_samples(phase_samples, max(duration, 0.000001))

        summary = {
            "benchmark_id": benchmark_id,
            "start_time_utc": started_utc,
            "end_time_utc": now_utc(),
            "duration_seconds": round(time.monotonic() - started, 6),
            "status": state,
            "failure_reason": failure,
            "environment_mode": "mock" if self.mock_env else "live_testbed",
            "measurement_type": "mock_simulation_not_empirical" if self.mock_env else "live_http_testbed_measurement",
            "target_base_url": self.base_url,
            "endpoint": "/vulnerabilities/sqli/",
            "probe": "fixed GET id=2; no SQL syntax, schema names, or management information",
            "concurrency": 1,
            "observation_window_seconds": window_seconds,
            "probe_interval_seconds": interval_seconds,
            "recovery_timeout_seconds": recovery_timeout_seconds,
            "recovery_success_streak_required": recovery_success_streak,
            "recovery_time_from_first_success_seconds": recovery_time,
            "canonical_schema_restored": reset_verified,
            "controller_operations": operation_results,
            "phases": phases,
            "sample_count": len(samples),
            "event_artifact": str(self._journal.events_path),
            "summary_artifact": str(self._journal.summary_path),
            "limits": [
                "Single-client sequential probe; throughput is measured at concurrency 1.",
                "Recovery time is based on the first successful benign response after reset, validated by a consecutive-success streak.",
                "Controller duration includes Docker Compose exec and management script wall time.",
            ],
        }
        self._journal.event({
            "event_type": "trial_finished",
            "benchmark_id": benchmark_id,
            "status": state,
            "failure_reason": failure,
            "end_time_utc": summary["end_time_utc"],
        })
        self._journal.finish(summary)
        self._journal = None
        if legacy_shape:
            phases = summary["phases"]
            named = {
                "baseline": phases["normal_baseline"],
                "mutated": phases["schema_mtd_active"],
                "post_restore": phases["recovery_window"],
            }
            legacy_phases = {}
            for name, phase in named.items():
                legacy_phases[name] = {
                    **phase,
                    "success_rate": phase["application_success_rate"],
                    "mutation_induced_errors": phase["failed_requests"] if name == "mutated" else 0,
                }
            total = sum(p["attempted_requests"] for p in named.values())
            successes = sum(p["successful_application_responses"] for p in named.values())
            summary["mock_environment"] = self.mock_env
            summary["overall_availability_rate"] = successes / total if total else 0.0
            summary["mutation_overhead"] = {
                "shuffle_duration_seconds": summary["controller_operations"].get("shuffle", {}).get("duration_seconds", 0.0),
                "restore_duration_seconds": summary["controller_operations"].get("reset", {}).get("duration_seconds", 0.0),
            }
            summary["phase_summaries"] = legacy_phases
        return summary


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Measure real DVWA benign availability around schema MTD")
    environment = parser.add_mutually_exclusive_group(required=True)
    environment.add_argument("--mock-env", action="store_true", help="Offline fixture mode; not empirical evidence")
    environment.add_argument("--live-env", action="store_true", help="Select the explicitly gated local Docker testbed")
    parser.add_argument("--enable-live-measurement", action="store_true", help="Required to run live measurements and schema transitions")
    parser.add_argument("--base-url", default="http://127.0.0.1:4280")
    parser.add_argument("--window-seconds", type=float, default=30.0)
    parser.add_argument("--interval-seconds", type=float, default=0.1)
    parser.add_argument("--recovery-timeout-seconds", type=float, default=30.0)
    parser.add_argument("--timeout-seconds", type=float, default=10.0)
    parser.add_argument("--recovery-success-streak", type=int, default=3)
    return parser.parse_args()


if __name__ == "__main__":
    arguments = parse_args()
    if arguments.live_env and not arguments.enable_live_measurement:
        raise SystemExit("Live measurements require --enable-live-measurement")
    if arguments.mock_env and arguments.enable_live_measurement:
        raise SystemExit("Mock measurements cannot enable live testbed operations")
    benchmark = AvailabilityBenchmark(
        arguments.base_url,
        mock_env=arguments.mock_env,
        live_enabled=arguments.live_env and arguments.enable_live_measurement,
        timeout_seconds=arguments.timeout_seconds,
    )
    try:
        outcome = benchmark.run_benchmark(
            window_seconds=arguments.window_seconds,
            interval_seconds=arguments.interval_seconds,
            recovery_timeout_seconds=arguments.recovery_timeout_seconds,
            recovery_success_streak=arguments.recovery_success_streak,
        )
    finally:
        benchmark.close()
    print(json.dumps({
        "benchmark_id": outcome["benchmark_id"],
        "status": outcome["status"],
        "measurement_type": outcome["measurement_type"],
        "event_artifact": outcome["event_artifact"],
        "summary_artifact": outcome["summary_artifact"],
    }, indent=2))
    if outcome["status"] != "completed":
        raise SystemExit(1)
