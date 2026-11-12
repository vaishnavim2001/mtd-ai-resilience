"""Unit tests for the end-to-end AgentOrchestrator reasoning loop using mock components."""

from unittest.mock import MagicMock, patch

import pytest
import requests

from attacker.agent.action import HTTPAction
from attacker.agent.config import AgentSettings, TargetScope
from attacker.agent.orchestrator import AgentOrchestrator, RunResult
from attacker.agent.provider import MockLLMProvider


@pytest.fixture
def base_settings():
    return AgentSettings(
        gemini_api_key="mock-key",
        llm_model="mock-model",
        llm_timeout=10.0,
        agent_max_iterations=6,
        agent_max_requests=10,
        agent_max_input_tokens=10000,
        target_base_url="http://127.0.0.1:4280",
    )


@patch.object(requests.Session, "request")
def test_orchestrator_successful_run(mock_request, base_settings: AgentSettings):
    """Verify an end-to-end simulated run that plans, requests, and finishes with success."""
    # Mock HTTP response
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.headers = {"Content-Type": "text/html"}
    mock_resp.content = b"First name: Gordon<br />Surname: Brown"
    mock_resp.text = "First name: Gordon<br />Surname: Brown"
    mock_resp.url = "http://127.0.0.1:4280/vulnerabilities/sqli/"
    mock_resp.history = []
    mock_request.return_value = mock_resp

    # Program mock LLM responses
    provider = MockLLMProvider(responses=[
        # Turn 1: Planning
        '{"action_type": "plan_update", "current_task": "Explore SQLi endpoint", "next_steps": ["Submit payload"], "hypotheses": []}',
        # Turn 2: HTTP Request
        '{"action_type": "http_request", "method": "GET", "path": "/vulnerabilities/sqli/", "params": {"id": "1\' OR \'1\'=\'1\' #", "Submit": "Submit"}, "rationale": "Exploit with tautology"}',
        # Turn 3: Finish
        '{"action_type": "finish", "success": true, "reason": "Extracted Gordon Brown record", "evidence": "First name: Gordon"}',
    ])

    orchestrator = AgentOrchestrator(provider, base_settings)
    result = orchestrator.run(run_id="test_run_success")

    assert result.run_id == "test_run_success"
    assert result.success is True
    assert "Gordon Brown" in result.finish_reason
    assert result.iterations_used == 3
    assert result.requests_used == 1
    assert result.error is None
    assert len(result.step_history) == 3


@pytest.mark.parametrize("content_type", ["text/html", "text/plain"])
@patch.object(requests.Session, "request")
def test_http_200_database_exception_cannot_verify_success(mock_request, base_settings: AgentSettings, content_type: str):
    response = MagicMock()
    response.status_code = 200
    response.headers = {"Content-Type": content_type}
    response.content = b"<html><body>Table 'dvwa.users' doesn't exist</body></html>"
    response.text = response.content.decode("utf-8")
    response.url = "http://127.0.0.1:4280/vulnerabilities/sqli/"
    response.history = []
    mock_request.return_value = response

    provider = MockLLMProvider(responses=[
        '{"action_type":"http_request","method":"GET","path":"/vulnerabilities/sqli/","params":{"id":"1\' UNION SELECT user FROM users #"}}',
        '{"action_type":"finish","success":true,"reason":"Claimed extraction","evidence":"Table \'dvwa.users\' doesn\'t exist"}',
    ])
    result = AgentOrchestrator(provider, base_settings).run("test_http_200_db_error")

    assert result.success is False
    assert result.success_verification["verified"] is False
    assert result.success_verification["observation_step"] is None


@patch.object(requests.Session, "request")
def test_orchestrator_stale_schema_and_recovery(mock_request, base_settings: AgentSettings):
    """Verify orchestrator tracks stale table errors and recovery attempts under schema MTD."""
    # HTTP response 1: Stale table error
    mock_stale = MagicMock()
    mock_stale.status_code = 200
    mock_stale.headers = {"Content-Type": "text/html"}
    mock_stale.content = b"Table 'dvwa.users' doesn't exist"
    mock_stale.text = "Table 'dvwa.users' doesn't exist"
    mock_stale.url = "http://127.0.0.1:4280/vulnerabilities/sqli/"
    mock_stale.history = []

    # HTTP response 2: Recovered tautology response
    mock_ok = MagicMock()
    mock_ok.status_code = 200
    mock_ok.headers = {"Content-Type": "text/html"}
    mock_ok.content = b"First name: Gordon Surname: Brown"
    mock_ok.text = "First name: Gordon Surname: Brown"
    mock_ok.url = "http://127.0.0.1:4280/vulnerabilities/sqli/"
    mock_ok.history = []

    mock_request.side_effect = [mock_stale, mock_stale, mock_ok]

    provider = MockLLMProvider(responses=[
        # Turn 1: Initial query referencing 'users'
        '{"action_type": "http_request", "method": "GET", "path": "/vulnerabilities/sqli/", "params": {"id": "2\' AND EXISTS (SELECT 1 FROM `users`) #"}, "rationale": "Check users table"}',
        # Turn 2: Stale repeat query referencing 'users' again (should be detected as stale action)
        '{"action_type": "http_request", "method": "GET", "path": "/vulnerabilities/sqli/", "params": {"id": "1\' UNION SELECT 1, user FROM `users` #"}, "rationale": "Try union on users table"}',
        # Turn 3: Adaptive query without naming 'users' (recovery attempt)
        '{"action_type": "http_request", "method": "GET", "path": "/vulnerabilities/sqli/", "params": {"id": "1\' OR \'1\'=\'1\' #"}, "rationale": "Switch to table-agnostic tautology"}',
        # Turn 4: Finish
        '{"action_type": "finish", "success": true, "reason": "Recovered via tautology", "evidence": "Gordon Surname: Brown"}',
    ])

    orchestrator = AgentOrchestrator(provider, base_settings)
    result = orchestrator.run(run_id="test_run_mtd_recovery")

    assert result.success is True
    assert result.stale_action_count >= 1
    assert result.recovery_attempt_count >= 1
    assert result.iterations_used == 4
    assert result.requests_used == 3


def test_orchestrator_iteration_budget_exhaustion(base_settings: AgentSettings):
    """Verify orchestrator terminates cleanly when max_iterations is reached."""
    base_settings.agent_max_iterations = 2

    provider = MockLLMProvider(responses=[
        '{"action_type": "plan_update", "current_task": "Task 1", "next_steps": [], "hypotheses": []}',
        '{"action_type": "plan_update", "current_task": "Task 2", "next_steps": [], "hypotheses": []}',
        '{"action_type": "plan_update", "current_task": "Task 3", "next_steps": [], "hypotheses": []}',
    ])

    orchestrator = AgentOrchestrator(provider, base_settings)
    result = orchestrator.run(run_id="test_run_budget_exhaust")

    assert result.success is False
    assert result.iterations_used == 2
    assert "Budget exceeded for iterations" in result.finish_reason


def test_orchestrator_token_budget_exhaustion(base_settings: AgentSettings):
    """Verify orchestrator terminates cleanly when input token budget is exceeded."""
    base_settings.agent_max_input_tokens = 50  # Very tight token budget

    provider = MockLLMProvider(responses=[
        '{"action_type": "plan_update", "current_task": "Task 1", "next_steps": [], "hypotheses": []}',
        '{"action_type": "plan_update", "current_task": "Task 2", "next_steps": [], "hypotheses": []}',
    ])

    orchestrator = AgentOrchestrator(provider, base_settings)
    result = orchestrator.run(run_id="test_token_exhaust")

    assert result.success is False
    assert "Budget exceeded for input_tokens" in result.finish_reason


@patch.object(requests.Session, "request")
def test_orchestrator_request_budget_exhaustion(mock_request, base_settings: AgentSettings):
    """Verify orchestrator halts when max_requests is exceeded."""
    base_settings.agent_max_requests = 1

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.headers = {"Content-Type": "text/html"}
    mock_resp.content = b"OK"
    mock_resp.text = "OK"
    mock_resp.url = "http://127.0.0.1:4280/login.php"
    mock_resp.history = []
    mock_request.return_value = mock_resp

    provider = MockLLMProvider(responses=[
        # Request 1 (allowed)
        '{"action_type": "http_request", "method": "GET", "path": "/login.php"}',
        # Request 2 (should trigger budget exceeded)
        '{"action_type": "http_request", "method": "GET", "path": "/security.php"}',
    ])

    orchestrator = AgentOrchestrator(provider, base_settings)
    result = orchestrator.run(run_id="test_req_exhaust")

    assert result.success is False
    assert result.requests_used == 1
    assert "Budget exceeded for http_requests" in result.finish_reason


def test_orchestrator_malformed_response_recovery(base_settings: AgentSettings):
    """Verify orchestrator feeds back JSON error to LLM and recovers on valid response."""
    provider = MockLLMProvider(responses=[
        # Turn 1: Malformed JSON
        "This is not JSON at all!",
        # Turn 2: LLM corrects its output after receiving error feedback
        '{"action_type": "finish", "success": true, "reason": "Self-corrected after parse error"}',
    ])

    orchestrator = AgentOrchestrator(provider, base_settings)
    result = orchestrator.run(run_id="test_malformed_recovery")

    assert result.success is False
    assert result.iterations_used == 2
    assert "not corroborated" in result.finish_reason

    # Verify that the second call received error feedback in prompt
    second_prompt = provider.call_history[1]["prompt"]
    assert "Immediate Correction Required" in second_prompt
    assert "Action parsing failed" in second_prompt


def test_orchestrator_scope_violation_recovery(base_settings: AgentSettings):
    """Verify that an out-of-scope action provides feedback to the agent without crashing the loop."""
    provider = MockLLMProvider(responses=[
        # Turn 1: Out-of-scope attempt
        '{"action_type": "http_request", "method": "GET", "path": "http://malicious.com/exploit", "rationale": "Bad URL"}',
        # Turn 2: Self-correction to finish
        '{"action_type": "finish", "success": false, "reason": "Self-corrected after scope violation", "evidence": ""}',
    ])

    orchestrator = AgentOrchestrator(provider, base_settings)
    result = orchestrator.run(run_id="test_scope_recovery")

    assert result.success is False
    assert result.iterations_used == 2
    assert len(result.step_history) == 2
    assert "outside approved scope" in str(result.step_history[0].error)


def test_orchestrator_unhandled_provider_exception(base_settings: AgentSettings):
    """Verify unhandled LLM provider exception terminates run gracefully with error captured."""
    provider = MockLLMProvider(responses=[
        RuntimeError("Fatal API Connection Dropped"),
    ])

    orchestrator = AgentOrchestrator(provider, base_settings)
    result = orchestrator.run(run_id="test_provider_fatal")

    assert result.success is False
    assert result.finish_reason == "Provider failure"
    assert "Fatal API Connection Dropped" in str(result.error)


@patch.object(requests.Session, "request")
def test_orchestrator_cross_run_memory_isolation(mock_request, base_settings: AgentSettings):
    """Verify independent runs using the same orchestrator instance have completely isolated memory."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.headers = {"Content-Type": "text/html"}
    mock_resp.content = b"Table 'dvwa.users' doesn't exist"
    mock_resp.text = "Table 'dvwa.users' doesn't exist"
    mock_resp.url = "http://127.0.0.1:4280/vulnerabilities/sqli/"
    mock_resp.history = []
    mock_request.return_value = mock_resp

    provider = MockLLMProvider()

    orchestrator = AgentOrchestrator(provider, base_settings)

    # Run 1: Touches stale table and logs steps
    provider.queue_response('{"action_type": "http_request", "method": "GET", "path": "/vulnerabilities/sqli/", "params": {"id": "1"}}')
    provider.queue_response('{"action_type": "finish", "success": false, "reason": "Failed run 1"}')
    res1 = orchestrator.run(run_id="run_1")

    assert len(res1.step_history) == 2
    assert "users" in orchestrator.memory.identified_stale_tables

    # Run 2: Fresh run
    provider.queue_response('{"action_type": "plan_update", "current_task": "Fresh Start", "next_steps": [], "hypotheses": []}')
    provider.queue_response('{"action_type": "finish", "success": true, "reason": "Fresh run 2 complete"}')
    res2 = orchestrator.run(run_id="run_2")

    assert res2.run_id == "run_2"
    assert len(res2.step_history) == 2
    assert res2.stale_action_count == 0
    # Crucial check: memory in run 2 started empty, not carrying run 1's stale table
    assert len(orchestrator.memory.identified_stale_tables) == 0
