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
    run_single_trial,
)
from attacker.summarize_results import wilson_score_interval


def test_wilson_score_interval():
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
