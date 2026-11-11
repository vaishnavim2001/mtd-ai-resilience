"""Unit tests for the availability and performance measurement harness."""

import pytest
from attacker.measure_availability import AvailabilityBenchmark, calculate_p95


def test_calculate_p95():
    latencies = [0.01 * i for i in range(1, 101)]  # 0.01 to 1.00
    p95 = calculate_p95(latencies)
    assert 0.94 <= p95 <= 0.96

    assert calculate_p95([]) == 0.0
    assert calculate_p95([0.05]) == 0.05


def test_availability_benchmark_mock_run():
    bench = AvailabilityBenchmark(mock_env=True)
    report = bench.run_benchmark(requests_per_phase=3)

    assert report["mock_environment"] is True
    assert report["overall_availability_rate"] == 1.0
    assert report["mutation_overhead"]["shuffle_duration_seconds"] > 0
    assert report["mutation_overhead"]["restore_duration_seconds"] > 0

    phase_summaries = report["phase_summaries"]
    assert "baseline" in phase_summaries
    assert "mutated" in phase_summaries
    assert "post_restore" in phase_summaries

    assert phase_summaries["baseline"]["success_rate"] == 1.0
    assert phase_summaries["mutated"]["success_rate"] == 1.0
    assert phase_summaries["mutated"]["mutation_induced_errors"] == 0
    assert phase_summaries["post_restore"]["success_rate"] == 1.0


def test_csrf_token_extraction():
    bench = AvailabilityBenchmark(mock_env=True)
    html1 = '<html><input type="hidden" name="user_token" value="abc123token" /></html>'
    assert bench.extract_csrf_token(html1) == "abc123token"

    html2 = '<html><input value="def456token" name="user_token" /></html>'
    assert bench.extract_csrf_token(html2) == "def456token"

    html3 = '<html><div>No token here</div></html>'
    assert bench.extract_csrf_token(html3) == ""
