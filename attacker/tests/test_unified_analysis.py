import json

from attacker import unified_analysis as analysis


def put(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_percentile_and_wilson_boundaries():
    assert analysis.percentile([1, 2, 3, 4], 50) == 2
    assert analysis.percentile([], 95) is None
    assert analysis.wilson_interval(0, 0) == (None, None)
    low, high = analysis.wilson_interval(5, 10)
    assert low < 0.5 < high


def test_ingests_live_mock_and_incomplete_without_mixing(tmp_path):
    put(tmp_path / "experiment_run_live.json", {
        "mock_environment": False, "mock_llm": False, "conditions": ["llm_baseline"],
        "trials": [
            {"trial_id": "ok", "condition": "llm_baseline", "status": "completed",
             "attack": {"verified_success": True, "time_to_verified_success_seconds": 4.2}},
            {"trial_id": "cut", "condition": "llm_baseline", "status": "interrupted",
             "attack": {"verified_success": False, "censored": True}},
        ]})
    put(tmp_path / "experiment_run_mock.json", {
        "mock_environment": True, "mock_llm": True, "conditions": ["llm_schema_mtd"],
        "trials": [{"trial_id": "mock", "condition": "llm_schema_mtd", "status": "completed",
                    "attack": {"verified_success": False}}]})
    data = analysis.ingest(tmp_path)
    summaries = analysis.summarize_trials(data["trials"])
    assert {r["evidence_class"] for r in summaries} == {"empirical", "mock"}
    empirical = next(r for r in summaries if r["evidence_class"] == "empirical")
    assert empirical["trial_count"] == 2
    assert empirical["interrupted_count"] == 1
    assert empirical["censored_count"] == 1
    assert empirical["success_denominator"] == 1
    assert empirical["successful_time_median_seconds"] == 4.2
    assert next(r for r in summaries if r["evidence_class"] == "mock")["success_rate"] == 0


def test_suite_trial_and_referenced_raw_trial_are_not_double_counted(tmp_path):
    put(tmp_path / "sqli_a.json", {"experiment": "dvwa_sqli_scripted_preliminary",
        "defense_label": "no_mtd", "verified_success": True, "success": True})
    put(tmp_path / "schema_experiment_run.json", {"conditions": ["no_mtd"], "trials": [{
        "condition": "no_mtd", "status": "completed", "attack_result_file": "results/raw/sqli_a.json",
        "attack": {"verified_success": True}}]})
    data = analysis.ingest(tmp_path)
    assert len(data["trials"]) == 1
    assert data["trials"][0]["source_file"] == "schema_experiment_run.json"


def test_legacy_scripted_http_200_not_success_and_missing_usage(tmp_path):
    put(tmp_path / "sqli_legacy.json", {
        "experiment": "dvwa_sqli_scripted_preliminary", "defense_label": "no_mtd",
        "success": False, "verified_success": False, "http_status": 200,
        "error": "database exception"})
    rows = analysis.ingest(tmp_path)["trials"]
    assert len(rows) == 1
    assert rows[0]["evidence_class"] == "empirical"
    assert rows[0]["success"] is False
    assert rows[0]["tokens_input"] is None
    summary = analysis.summarize_trials(rows)[0]
    assert summary["missing_token_usage_count"] == 1
    assert summary["success_rate"] == 0

    unverified = analysis._row({"status": "completed", "http_status": 200, "success": True},
                               "scripted_sqli", "unknown", "unclear", "unverified.json")
    assert unverified["success"] is None
    assert analysis.summarize_trials([unverified])[0]["missing_outcome_count"] == 1


def test_availability_phases_preserve_provenance_and_metrics(tmp_path):
    put(tmp_path / "availability_mock.json", {
        "benchmark_id": "b1", "mock_environment": True, "effective_throughput_rps": 3.0,
        "phase_summaries": {
            "normal": {"phase_name": "baseline", "total_requests": 4,
                       "successful_requests": 3, "success_rate": .75,
                       "latency_seconds": [.1, .2, .3, .4]},
            "mutation": {"phase_name": "mutation_window", "total_requests": 2,
                         "successful_requests": 1, "success_rate": .5,
                         "latency_seconds": [.2, .6]},
        }, "mutation_overhead": {"total_mutation_overhead_seconds": 1.4}})
    rows = analysis.ingest(tmp_path)["availability"]
    summaries = analysis.summarize_availability(rows)
    assert {r["evidence_class"] for r in summaries} == {"mock"}
    baseline = next(r for r in summaries if r["condition"] == "baseline")
    assert baseline["request_count"] == 4
    assert baseline["successful_request_count"] == 3
    assert baseline["request_success_rate"] == .75
    assert baseline["p50_latency_seconds"] == .2
    assert any(r["record_type"] == "availability_mutation" for r in rows)


def test_availability_jsonl_partial_benchmark_is_ingested_as_mock_and_censored(tmp_path):
    events = [
        {"event_type": "trial_started", "benchmark_id": "partial", "environment_mode": "mock",
         "measurement_type": "mock_simulation"},
        {"event_type": "probe", "benchmark_id": "partial", "phase": "normal_baseline",
         "success": True, "latency_seconds": .1},
        {"event_type": "probe", "benchmark_id": "partial", "phase": "normal_baseline",
         "success": False, "latency_seconds": .3},
    ]
    (tmp_path / "partial.events.jsonl").write_text("\n".join(json.dumps(e) for e in events), encoding="utf-8")
    rows = analysis.ingest(tmp_path)["availability"]
    assert len(rows) == 1
    assert rows[0]["evidence_class"] == "mock"
    assert rows[0]["incomplete"] is True
    assert rows[0]["total_requests"] == 2
    assert rows[0]["successful_requests"] == 1
    assert rows[0]["p50_latency_seconds"] == .1
    summary = analysis.summarize_availability(rows)[0]
    assert summary["incomplete_benchmark_count"] == 1


def test_measurement_tool_schema_latency_and_comparison(tmp_path):
    put(tmp_path / "availability_real.json", {
        "benchmark_id": "live1", "environment_mode": "live_testbed",
        "measurement_type": "live_http_testbed_measurement",
        "controller_operations": {"shuffle": {"duration_seconds": .4},
                                   "reset": {"duration_seconds": .2}},
        "recovery_time_from_first_success_seconds": 1.1,
        "phases": {"normal_baseline": {
            "observation_window_seconds": 2, "attempted_requests": 4,
            "successful_application_responses": 3, "application_success_rate": .75,
            "latency_seconds": {"p50": .1, "p95": .3, "p99": .4},
            "throughput_requests_per_second": 2.0}}})
    rows = analysis.ingest(tmp_path)["availability"]
    metrics = analysis.summarize_availability(rows)[0]
    assert metrics["evidence_class"] == "empirical"
    assert metrics["request_count"] == 4
    assert metrics["request_success_rate"] == .75
    assert metrics["p95_latency_seconds"] == .3
    assert metrics["mutation_duration_median_seconds"] == .4
    assert metrics["recovery_time_median_seconds"] == 1.1

    trials = []
    for condition, count in (("llm_baseline", 7), ("llm_schema_mtd", 3)):
        for i in range(10):
            trials.append(analysis._row({"condition": condition, "status": "completed",
                "attack": {"verified_success": i < count}}, "custom_llm", "empirical", "explicit", "fixture"))
    trials = analysis.summarize_trials(trials)
    comparison = analysis.compare_conditions(trials)
    assert len(comparison) == 1
    assert abs(comparison[0]["absolute_success_rate_difference_baseline_minus_mtd"] - .4) < 1e-12


def test_empty_report_and_csv_mark_no_empirical_data(tmp_path):
    raw, out = tmp_path / "raw", tmp_path / "out"
    raw.mkdir()
    data, trial_summaries, availability, figures = analysis.generate(raw, out)
    assert data["trials"] == [] and trial_summaries == [] and availability == []
    report = (out / "research_summary.md").read_text(encoding="utf-8")
    assert "No trial artifacts" in report
    assert "No availability artifacts" in report
    assert "trial_metrics.csv" in [p.name for p in out.iterdir()]
    assert not any(name.startswith("attack_success_") for name in figures)


def test_figure_generation_is_optional_and_nonempty_when_available(tmp_path, monkeypatch):
    out = tmp_path
    if analysis.plt is None:
        assert analysis._make_figures(out, [], []) == ["Figures skipped: matplotlib is not installed."]
    else:
        rows = [{"evidence_class": "mock", "condition": "c", "success_rate": .5,
                 "success_ci95_low": .2, "success_ci95_high": .8, "success_denominator": 4}]
        names = analysis._make_figures(out, rows, [])
        assert names == ["attack_success_mock.png"]
        assert (out / names[0]).exists()
