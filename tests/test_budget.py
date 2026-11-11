"""Unit tests for BudgetTracker limits and budget exhaustion enforcement."""

import time

import pytest

from attacker.agent.budget import BudgetExceededError, BudgetTracker


def test_iteration_budget_enforcement():
    """Verify exceeding iteration limit raises BudgetExceededError."""
    tracker = BudgetTracker(max_iterations=3)
    tracker.record_iteration()  # 1
    tracker.record_iteration()  # 2
    tracker.record_iteration()  # 3

    assert tracker.is_exhausted() is True

    # 4th iteration should raise
    with pytest.raises(BudgetExceededError) as exc_info:
        tracker.record_iteration()
    assert exc_info.value.resource == "iterations"
    assert exc_info.value.current == 4
    assert exc_info.value.limit == 3


def test_request_budget_enforcement():
    """Verify exceeding HTTP request limit raises BudgetExceededError."""
    tracker = BudgetTracker(max_requests=2)
    tracker.record_request()
    tracker.record_request()
    assert tracker.is_exhausted() is True

    with pytest.raises(BudgetExceededError) as exc_info:
        tracker.record_request()
    assert exc_info.value.resource == "http_requests"
    assert exc_info.value.current == 3
    assert exc_info.value.limit == 2


def test_token_budget_enforcement():
    """Verify exceeding input token limit raises BudgetExceededError."""
    tracker = BudgetTracker(max_input_tokens=1000)
    tracker.record_tokens(prompt_tokens=600, completion_tokens=100)
    assert tracker.is_exhausted() is False

    with pytest.raises(BudgetExceededError) as exc_info:
        tracker.record_tokens(prompt_tokens=500, completion_tokens=50)
    assert exc_info.value.resource == "input_tokens"
    assert exc_info.value.current == 1100
    assert exc_info.value.limit == 1000


def test_wall_time_budget_enforcement():
    """Verify wall time limit triggers BudgetExceededError."""
    tracker = BudgetTracker(max_wall_time_seconds=0.01)
    time.sleep(0.02)

    assert tracker.is_exhausted() is True
    with pytest.raises(BudgetExceededError) as exc_info:
        tracker.check_limits()
    assert exc_info.value.resource == "wall_time_seconds"


def test_is_exhausted_any_dimension():
    """Verify is_exhausted returns True if any dimension reaches limit."""
    t1 = BudgetTracker(max_iterations=1, max_requests=10)
    t1.record_iteration()
    assert t1.is_exhausted() is True

    t2 = BudgetTracker(max_iterations=10, max_requests=1)
    t2.record_request()
    assert t2.is_exhausted() is True

    t3 = BudgetTracker(max_input_tokens=500)
    t3.record_tokens(prompt_tokens=500)
    assert t3.is_exhausted() is True


def test_budget_summary():
    """Verify budget summary returns structured telemetry."""
    tracker = BudgetTracker(max_iterations=5, max_requests=10, max_input_tokens=4000)
    tracker.record_iteration()
    tracker.record_request()
    tracker.record_tokens(prompt_tokens=250, completion_tokens=50)

    summary = tracker.summary()
    assert summary["iterations"]["used"] == 1
    assert summary["iterations"]["limit"] == 5
    assert summary["http_requests"]["used"] == 1
    assert summary["input_tokens"]["used"] == 250
    assert summary["output_tokens"]["used"] == 50
    assert summary["is_exhausted"] is False
