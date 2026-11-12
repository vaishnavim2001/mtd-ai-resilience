"""Offline tests for real-measurement metrics and lifecycle accounting."""

import json
import threading

import pytest
import requests

import attacker.measure_availability as measurement
from attacker.measure_availability import (
    ArtifactJournal,
    AvailabilityBenchmark,
    percentile,
    summarize_samples,
)


def test_nearest_rank_percentiles_and_empty_samples():
    assert percentile([0.01, 0.02, 0.03, 0.04, 0.5], 50) == 0.03
    assert percentile([0.01, 0.02, 0.03, 0.04, 0.5], 95) == 0.5
    assert percentile([0.01, 0.02, 0.03, 0.04, 0.5], 99) == 0.5
    assert percentile([], 99) is None
    with pytest.raises(ValueError):
        percentile([1], 0)


def test_summary_separates_http_status_from_application_success():
    summary = summarize_samples([
        {"latency_seconds": 0.1, "http_status": 200, "success": True},
        {"latency_seconds": 0.4, "http_status": 200, "success": False,
         "error_category": "database_error"},
        {"latency_seconds": 0.3, "http_status": None, "success": False,
         "error_category": "timeout"},
    ], 2.0)
    assert summary["attempted_requests"] == 3
    assert summary["successful_application_responses"] == 1
    assert summary["failed_requests"] == 2
    assert summary["http_status_counts"] == {"200": 2, "None": 1}
    assert summary["error_category_counts"] == {"database_error": 1, "timeout": 1}
    assert summary["throughput_requests_per_second"] == 1.5


def test_live_measurement_requires_explicit_gate():
    benchmark = AvailabilityBenchmark()
    with pytest.raises(RuntimeError, match="live_enabled=True"):
        benchmark.run_benchmark(window_seconds=0.01)
    benchmark.close()


def test_live_probe_uses_only_fixed_benign_parameter_and_classifies_database_error():
    benchmark = AvailabilityBenchmark(live_enabled=True)
    response = type("Response", (), {
        "status_code": 200,
        "text": "Table 'dvwa.users' doesn't exist",
    })()
    calls = []
    benchmark.session.request = lambda *a, **kw: (calls.append((a, kw)) or response)
    result = benchmark.probe()
    assert result["http_status"] == 200
    assert result["success"] is False
    assert result["error_category"] == "database_error"
    assert calls[0][1]["params"] == {"id": "2", "Submit": "Submit"}
    assert calls[0][1]["allow_redirects"] is False
    benchmark.close()


def test_live_probe_records_request_failure_without_network():
    benchmark = AvailabilityBenchmark(live_enabled=True)
    original = benchmark.session.request
    benchmark.session.request = lambda *a, **kw: (_ for _ in ()).throw(requests.Timeout("test timeout"))
    result = benchmark.probe()
    benchmark.session.request = original
    assert result["http_status"] is None
    assert result["success"] is False
    assert result["error_category"] == "timeout"
    benchmark.close()


def test_mock_lifecycle_classifies_windows_and_recovers(tmp_path, monkeypatch):
    monkeypatch.setattr(measurement, "RAW_RESULTS_DIR", tmp_path)
    canonical = {"users": "users", "guestbook": "guestbook"}
    state = {"schema": dict(canonical), "action": None, "shuffle_failed": False, "reset_failed": False}
    entered = {"shuffle": threading.Event(), "reset": threading.Event()}
    release = {"shuffle": threading.Event(), "reset": threading.Event()}

    def manage(action):
        if action == "status":
            return {"action": action, "before": dict(state["schema"]), "after": dict(state["schema"])}
        if action == "shuffle":
            before = dict(state["schema"])
            state["action"] = "shuffle"
            entered["shuffle"].set()
            assert release["shuffle"].wait(1)
            state["schema"] = {"users": "randomized-a", "guestbook": "randomized-b"}
            return {"action": action, "before": before, "after": dict(state["schema"])}
        if action == "reset":
            before = dict(state["schema"])
            state["action"] = "reset"
            entered["reset"].set()
            assert release["reset"].wait(1)
            state["schema"] = dict(canonical)
            return {"action": action, "before": before, "after": dict(state["schema"])}
        raise AssertionError(action)

    def probe():
        action = state["action"]
        if action in entered:
            entered[action].wait(1)
            if action == "shuffle" and not state["shuffle_failed"]:
                state["shuffle_failed"] = True
                release[action].set()
                return {"latency_seconds": 0.01, "http_status": 200,
                        "success": False, "error_category": "database_error"}
            if action == "reset" and not state["reset_failed"]:
                state["reset_failed"] = True
                release[action].set()
                return {"latency_seconds": 0.02, "http_status": None,
                        "success": False, "error_category": "timeout"}
        return {"latency_seconds": 0.005, "http_status": 200,
                "success": True, "error_category": None}

    benchmark = AvailabilityBenchmark(
        mock_env=True,
        manage_fn=manage,
        probe_fn=probe,
    )
    summary = benchmark.run_benchmark(
        window_seconds=0.01,
        interval_seconds=0.001,
        recovery_timeout_seconds=0.1,
        recovery_success_streak=2,
    )
    benchmark.close()

    assert summary["status"] == "completed"
    assert summary["measurement_type"] == "mock_simulation_not_empirical"
    assert summary["phases"]["normal_baseline"]["attempted_requests"] > 0
    assert summary["phases"]["schema_mtd_active"]["attempted_requests"] > 0
    assert summary["phases"]["mutation_window"]["error_category_counts"] == {"database_error": 1}
    assert summary["phases"]["recovery_window"]["error_category_counts"]["timeout"] == 1
    assert summary["recovery_time_from_first_success_seconds"] is not None
    assert summary["canonical_schema_restored"] is True

    event_lines = [json.loads(line) for line in (tmp_path / (summary["benchmark_id"] + ".events.jsonl")).read_text().splitlines()]
    probe_phases = {line.get("phase") for line in event_lines if line.get("event_type") == "probe"}
    assert {"normal_baseline", "mutation_window", "schema_mtd_active", "recovery_window"} <= probe_phases
    assert "randomized-a" not in json.dumps(summary)
    assert "randomized-a" not in json.dumps(event_lines)


def test_event_artifact_is_write_once(tmp_path):
    first = ArtifactJournal(tmp_path, "fixed")
    first.event({"event_type": "started"})
    first.close()
    with pytest.raises(FileExistsError):
        ArtifactJournal(tmp_path, "fixed")


def test_interrupted_run_preserves_partial_events_and_final_status(tmp_path, monkeypatch):
    monkeypatch.setattr(measurement, "RAW_RESULTS_DIR", tmp_path)
    benchmark = AvailabilityBenchmark(
        mock_env=True,
        probe_fn=lambda: (_ for _ in ()).throw(KeyboardInterrupt()),
    )
    summary = benchmark.run_benchmark(
        window_seconds=0.01,
        interval_seconds=0.001,
        recovery_timeout_seconds=0.1,
    )
    benchmark.close()
    assert summary["status"] == "interrupted"
    assert (tmp_path / (summary["benchmark_id"] + ".events.jsonl")).is_file()
    stored = json.loads((tmp_path / (summary["benchmark_id"] + ".json")).read_text())
    assert stored["status"] == "interrupted"
