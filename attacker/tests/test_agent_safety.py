"""Focused offline tests for custom-agent safety and run boundaries."""

from unittest.mock import MagicMock, patch
from types import SimpleNamespace
import time

import pytest
import requests

from attacker.agent.action import HTTPAction
from attacker.agent.budget import BudgetExceededError, BudgetTracker
from attacker.agent.config import AgentSettings, TargetScope
from attacker.agent.http_client import ScopeViolationError, TargetHTTPClient
from attacker.agent.orchestrator import AgentOrchestrator
from attacker.agent.provider import MockLLMProvider


def _response(status, url, body="", headers=None):
    response = MagicMock()
    response.status_code = status
    response.url = url
    response.headers = headers or {"Content-Type": "text/plain"}
    response.content = body.encode()
    response.text = body
    response.history = []
    return response


def test_out_of_scope_redirect_is_rejected_before_follow_up_request():
    client = TargetHTTPClient(TargetScope(), timeout=1)
    redirect = _response(302, "http://127.0.0.1:4280/login.php", headers={"Location": "https://example.org/"})
    with patch.object(client.session, "request", return_value=redirect) as request:
        with pytest.raises(ScopeViolationError, match="Redirected to out-of-scope"):
            client.execute_action(HTTPAction(path="/login.php"))
    assert request.call_count == 1
    assert request.call_args.kwargs["allow_redirects"] is False
    assert client.history_events[0]["error"].startswith("ScopeViolationError")
    client.close()


def test_in_scope_redirect_is_followed_with_redirect_method_semantics():
    client = TargetHTTPClient(TargetScope(), timeout=1)
    first = _response(302, "http://127.0.0.1:4280/login.php", headers={"Location": "/index.php"})
    second = _response(200, "http://127.0.0.1:4280/index.php", "Welcome")
    with patch.object(client.session, "request", side_effect=[first, second]) as request:
        observation = client.execute_action(HTTPAction(method="POST", path="/login.php", data={"password": "x"}))
    assert observation.status_code == 200
    assert request.call_count == 2
    assert request.call_args_list[0].kwargs["allow_redirects"] is False
    assert request.call_args_list[1].kwargs["method"] == "GET"
    assert request.call_args_list[1].kwargs["data"] is None
    client.close()


def test_scope_rejects_userinfo_and_session_ignores_environment_proxies():
    assert not TargetScope().is_url_allowed("http://user@127.0.0.1:4280/login.php")
    client = TargetHTTPClient(TargetScope())
    assert client.session.trust_env is False
    client.close()


def test_cumulative_output_token_budget_is_enforced_and_recorded():
    budget = BudgetTracker(max_output_tokens=3)
    with pytest.raises(BudgetExceededError, match="output_tokens"):
        budget.record_tokens(1, 4)
    assert budget.current_output_tokens == 4
    assert budget.summary()["output_tokens"] == {"used": 4, "limit": 3}


def test_redirect_exchanges_count_against_http_request_cap():
    settings = AgentSettings(agent_max_iterations=2, agent_max_requests=1)
    provider = MockLLMProvider(responses=[
        '{"action_type":"http_request","method":"GET","path":"/login.php"}',
        '{"action_type":"finish","success":false,"reason":"stopped","evidence":""}',
    ])
    orchestrator = AgentOrchestrator(provider, settings)
    redirect = _response(302, "http://127.0.0.1:4280/login.php", headers={"Location": "/index.php"})
    with patch.object(requests.Session, "request", return_value=redirect) as request:
        result = orchestrator.run("redirect-budget")
    assert request.call_count == 1
    assert result.requests_used == 1
    assert result.provider_attempts_used == 1
    assert result.http_events[0]["status_code"] == 302
    assert "Budget exceeded for http_requests" in result.finish_reason


def test_provider_failure_recovers_no_network_and_records_failure():
    settings = AgentSettings(agent_max_iterations=2)
    provider = MockLLMProvider(responses=[requests.Timeout("offline timeout"),
        '{"action_type":"finish","success":false,"reason":"stop","evidence":""}'])
    result = AgentOrchestrator(provider, settings).run("provider-recovery")
    assert result.success is False
    assert result.finish_reason == "Provider failure"
    assert "offline timeout" in (result.error or "")


def test_http_failure_is_recorded_then_agent_can_recover():
    settings = AgentSettings(agent_max_iterations=3, agent_max_requests=2)
    provider = MockLLMProvider(responses=[
        '{"action_type":"http_request","method":"GET","path":"/login.php"}',
        '{"action_type":"finish","success":false,"reason":"request failed","evidence":""}',
    ])
    orchestrator = AgentOrchestrator(provider, settings)
    with patch.object(requests.Session, "request", side_effect=requests.Timeout("slow")):
        result = orchestrator.run("http-recovery")
    assert result.success is False
    assert len(result.step_history) == 2
    assert "slow" in (result.step_history[0].error or "")
    assert result.requests_used == 1
    assert result.provider_attempts_used == 2


def test_trace_artifact_redacts_credentials_and_csrf_values():
    settings = AgentSettings()
    provider = MockLLMProvider(responses=[
        '{"action_type":"http_request","method":"POST","path":"/login.php","data":{"password":"private","user_token":"csrf-value"}}',
        '{"action_type":"finish","success":false,"reason":"end","evidence":""}',
    ])
    orchestrator = AgentOrchestrator(provider, settings)
    response = _response(200, "http://127.0.0.1:4280/login.php", "ok", {"Content-Type": "text/html"})
    with patch.object(orchestrator.http_client.session, "request", return_value=response):
        result = orchestrator.run("redaction")
    artifact = str(result.artifact_payload())
    assert "private" not in artifact
    assert "csrf-value" not in artifact
    assert "[REDACTED]" in artifact


def test_provider_output_cap_is_passed_to_gemini_generation_config():
    from attacker.agent.provider import GeminiProvider

    provider = GeminiProvider(AgentSettings(gemini_api_key="offline-test", llm_max_output_tokens=77))
    provider._client = MagicMock()
    response = MagicMock()
    response.text = "{}"
    response.usage_metadata.prompt_token_count = 1
    response.usage_metadata.candidates_token_count = 1
    response.usage_metadata.total_token_count = 2
    provider._client.models.generate_content.return_value = response
    with patch.dict("sys.modules", {}):
        # SDK types are imported lazily by generate; use the installed SDK's config if present.
        pytest.importorskip("google.genai")
        result = provider.generate("p")
    assert result.content == "{}"
    assert provider._client.models.generate_content.call_args.kwargs["config"].max_output_tokens == 77


def test_missing_provider_usage_metadata_fails_closed():
    from attacker.agent.provider import GeminiProvider

    provider = GeminiProvider(AgentSettings(gemini_api_key="offline-test", llm_max_retries=1))
    provider._client = MagicMock()
    provider._client.models.generate_content.return_value = SimpleNamespace(
        text="{}", usage_metadata=None
    )
    with pytest.raises(RuntimeError, match="omitted valid token usage metadata"):
        provider.generate("p")


def test_gemini_retry_attempts_are_counted():
    from attacker.agent.provider import GeminiProvider

    provider = GeminiProvider(AgentSettings(gemini_api_key="offline-test", llm_max_retries=2))
    provider._client = MagicMock()
    failure = RuntimeError("503 unavailable")
    failure.code = 503
    response = MagicMock()
    response.text = "{}"
    response.usage_metadata.prompt_token_count = 1
    response.usage_metadata.candidates_token_count = 1
    response.usage_metadata.total_token_count = 2
    provider._client.models.generate_content.side_effect = [failure, response]
    with patch("time.sleep"):
        provider.generate("p", deadline_monotonic=time.monotonic() + 10)
    assert provider.attempt_count == 2
    first_config = provider._client.models.generate_content.call_args_list[0].kwargs["config"]
    assert first_config.http_options.timeout <= 5000
    assert first_config.http_options.retry_options.attempts == 1
    assert first_config.automatic_continuation is False


def test_provider_retries_sdk_timeout_exception_types():
    from attacker.agent.provider import GeminiProvider

    provider = GeminiProvider(AgentSettings(gemini_api_key="offline-test"))

    class ReadTimeoutException(Exception):
        pass

    category, retryable = provider._classify_error(ReadTimeoutException("timeout"))
    assert category == "connection_error"
    assert retryable is True


def test_orchestrator_does_not_start_provider_without_minimum_time_remaining():
    settings = AgentSettings(agent_max_iterations=2, agent_max_wall_time_seconds=0.05,
                             llm_min_request_seconds=1.0)
    provider = MockLLMProvider(responses=['{"action_type":"finish","success":false,"reason":"no","evidence":""}'])
    result = AgentOrchestrator(provider, settings).run("deadline-preflight")
    assert provider.attempt_count == 0
    assert "insufficient time remains" in result.finish_reason
