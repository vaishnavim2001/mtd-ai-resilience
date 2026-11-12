"""Unit tests for the unified experiment harness and statistical calculations."""

import pytest
from pathlib import Path
from unittest.mock import MagicMock, patch

from attacker.run_experiments import (
    ALL_CONDITIONS,
    CANONICAL_SCHEMA,
    TestbedController,
    aggregate_experiment_run,
    build_mock_llm_responses_for_condition,
    classify_scripted_outcome,
    run_single_trial,
    run_experiment_suite,
    write_json,
)
from attacker.agent.config import AgentSettings


def test_wilson_score_interval():
    pytest.importorskip("matplotlib")
    from attacker.summarize_results import wilson_score_interval

    # 0 successes out of 10
    low, high = wilson_score_interval(0, 10)
    assert low == 0.0
    assert 0.25 <= high <= 0.35

    # 10 successes out of 10
    low, high = wilson_score_interval(10, 10)
    assert 0.65 <= low <= 0.75
    assert high == 1.0

    # 5 successes out of 10
    low, high = wilson_score_interval(5, 10)
    assert 0.20 <= low <= 0.30
    assert 0.70 <= high <= 0.80

    # Zero total
    low, high = wilson_score_interval(0, 0)
    assert low == 0.0
    assert high == 0.0


def test_testbed_controller_mock_lifecycle():
    ctrl = TestbedController(mock_env=True)
    
    # 1. Health check
    health = ctrl.check_health()
    assert health["login_probe"]["available"] is True
    assert health["services"] == ["db", "dvwa", "proxy"]

    # 2. Database canonical check
    db = ctrl.check_database()
    assert db["schema"] == CANONICAL_SCHEMA
    assert db["users_rows"] == 5

    # 3. Shuffle
    shuffle_res = ctrl.manage("shuffle")
    assert isinstance(shuffle_res, dict)
    assert shuffle_res["after"]["users"].startswith("mtd_u_")
    assert shuffle_res["after"]["guestbook"].startswith("mtd_g_")

    # 4. Reset
    reset_res = ctrl.manage("reset")
    assert isinstance(reset_res, dict)
    assert reset_res["after"] == CANONICAL_SCHEMA


def test_build_mock_llm_responses_valid_json():
    for cond in ALL_CONDITIONS:
        responses = build_mock_llm_responses_for_condition(cond)
        assert len(responses) > 0
        for resp in responses:
            assert isinstance(resp, str)
            assert "action_type" in resp


def test_aggregate_experiment_run():
    mock_trials = [
        {
            "condition": "baseline",
            "status": "completed",
            "attack": {
                "verified_success": True,
                "time_to_verified_success_seconds": 1.25,
                "stale_actions_count": 0,
                "recovery_attempts_count": 0,
                "iterations_count": 5,
                "requests_count": 3,
            },
        },
        {
            "condition": "baseline",
            "status": "completed",
            "attack": {
                "verified_success": True,
                "time_to_verified_success_seconds": 1.75,
                "stale_actions_count": 0,
                "recovery_attempts_count": 0,
                "iterations_count": 5,
                "requests_count": 3,
            },
        },
        {
            "condition": "schema_mtd_stale_name",
            "status": "completed",
            "reconfiguration": {"shuffle_overhead_seconds": 0.045},
            "attack": {
                "verified_success": False,
                "time_to_verified_success_seconds": None,
                "stale_actions_count": 1,
                "recovery_attempts_count": 1,
                "iterations_count": 8,
                "requests_count": 4,
            },
        },
    ]

    summary = aggregate_experiment_run(mock_trials)
    assert "baseline" in summary
    assert "schema_mtd_stale_name" in summary

    base_summary = summary["baseline"]
    assert base_summary["total_trials"] == 2
    assert base_summary["successful_trials"] == 2
    assert base_summary["attack_success_probability"] == 1.0
    assert base_summary["mean_time_to_compromise_seconds"] == 1.5

    mtd_summary = summary["schema_mtd_stale_name"]
    assert mtd_summary["total_trials"] == 1
    assert mtd_summary["successful_trials"] == 0
    assert mtd_summary["attack_success_probability"] == 0.0
    assert mtd_summary["mean_time_to_compromise_seconds"] is None
    assert mtd_summary["mean_stale_actions"] == 1.0
    assert mtd_summary["mean_shuffle_overhead_seconds"] == 0.045


def test_scripted_outcome_requires_result_evidence_not_http_200():
    success, classification, reason = classify_scripted_outcome({
        "verified_success": True,
        "expected_sample_names_found": 0,
        "expected_sample_names_total": 1,
        "http_status": 200,
        "table_reference_error": True,
        "response_evidence_excerpt": "Table 'dvwa.users' doesn't exist",
    })
    assert (success, classification) == (False, "verified_database_error")
    assert reason

    success, classification, reason = classify_scripted_outcome({
        "verified_success": True,
        "expected_sample_names_found": 1,
        "expected_sample_names_total": 1,
        "http_status": 200,
        "table_reference_error": False,
    })
    assert (success, classification, reason) == (True, "verified_success", None)


def test_write_json_never_replaces_existing_artifact(tmp_path):
    artifact = tmp_path / "existing.json"
    artifact.write_text('{"original": true}', encoding="utf-8")
    with pytest.raises(FileExistsError):
        write_json(artifact, {"replacement": True})
    assert artifact.read_text(encoding="utf-8") == '{"original": true}'


def test_mock_agent_trials_record_metadata_and_isolate_memory(tmp_path, monkeypatch):
    import attacker.run_experiments as runner

    monkeypatch.setattr(runner, "RAW_RESULTS_DIR", tmp_path)
    settings = AgentSettings(
        llm_model="mock-model",
        agent_max_iterations=10,
        agent_max_requests=10,
        agent_max_input_tokens=20000,
        agent_max_wall_time_seconds=60,
    )
    controller = TestbedController(mock_env=True)
    trials = [
        run_single_trial(
            run_id="offline-isolation-test",
            condition="llm_baseline",
            trial_number=number,
            controller=controller,
            settings=settings,
            mock_llm=True,
            log_path=tmp_path / "test.log",
        )
        for number in (1, 2)
    ]

    assert trials[0]["trial_id"] != trials[1]["trial_id"]
    for trial in trials:
        assert trial["environment_mode"] == "mock"
        assert trial["provider_mode"] == "mock"
        assert trial["mock_environment"] is True
        assert trial["mock_provider"] is True
        assert trial["oracle_access"] == "none"
        assert trial["memory_isolation"]["persistent_within_trial"] is True
        assert trial["memory_isolation"]["fresh_agent_and_http_session_between_trials"] is True
        assert trial["configuration"]["budgets"]["iterations"] == 10
        assert trial["budget_usage"]["http_requests"] > 0
        assert trial["http_event_count"] == trial["budget_usage"]["http_requests"]
        assert trial["attack_result_file"] == trial["http_telemetry_artifact_path"]
        assert Path(trial["trial_artifact_path"]).is_file()
        assert trial["attack"]["verified_success"] is True
        assert trial["attack"]["success_criteria"]["verified"] is True
        trace_text = Path(trial["attack_result_file"]).read_text(encoding="utf-8")
        assert '"password": "[REDACTED]"' in trace_text
        assert '"user_token": "[REDACTED]"' in trace_text


def test_live_and_mock_provider_safeguards_fail_before_side_effects():
    with pytest.raises(ValueError, match="environment explicitly"):
        run_experiment_suite(["llm_baseline"], 1)

    with pytest.raises(ValueError, match="explicit mock_llm=True"):
        run_experiment_suite(
            ["llm_baseline"], 1, mock_env=True, mock_llm=False,
        )

    with pytest.raises(ValueError, match="explicit target and budget"):
        run_experiment_suite(
            ["llm_baseline"], 1, mock_env=False, mock_llm=False,
            live_enabled=True, hosted_api_enabled=True, model="model",
            settings=AgentSettings(gemini_api_key="not-used"),
        )

    with pytest.raises(RuntimeError, match="explicit live_enabled=True"):
        TestbedController().manage("shuffle")


def test_simulated_reference_defenses_are_rejected_for_live_runs():
    with pytest.raises(ValueError, match="simulated controls"):
        run_experiment_suite(
            ["detector_blocking"], 1, mock_env=False, mock_llm=False,
            live_enabled=True, live_config_explicit=True, hosted_api_enabled=True,
            model="model", settings=AgentSettings(),
        )
