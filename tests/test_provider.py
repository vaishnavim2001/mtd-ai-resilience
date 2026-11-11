"""Unit tests for LLM provider abstraction, MockLLMProvider, and GeminiProvider."""

import sys
from unittest.mock import MagicMock, patch

import pytest

from attacker.agent.config import AgentSettings
from attacker.agent.provider import GeminiProvider, MockLLMProvider


def test_mock_provider_queued_responses():
    """Verify MockLLMProvider returns pre-programmed responses in order."""
    provider = MockLLMProvider(responses=[
        '{"action_type": "plan_update", "current_task": "Task 1", "next_steps": [], "hypotheses": []}',
        '{"action_type": "finish", "success": true, "reason": "Done"}',
    ])

    resp1 = provider.generate("prompt 1", "system instruction")
    assert '"action_type": "plan_update"' in resp1.content
    assert resp1.prompt_tokens > 0

    resp2 = provider.generate("prompt 2")
    assert '"action_type": "finish"' in resp2.content

    # Third call should return fallback
    resp3 = provider.generate("prompt 3")
    assert "Mock provider queue empty" in resp3.content
    assert len(provider.call_history) == 3


def test_mock_provider_dynamic_generator():
    """Verify MockLLMProvider supports custom generator functions."""
    def custom_gen(prompt: str, sys_inst: str) -> str:
        return f'{{"action_type": "http_request", "method": "GET", "path": "/login.php", "rationale": "{len(prompt)}"}}'

    provider = MockLLMProvider(generator=custom_gen)
    resp = provider.generate("hello test")
    assert "/login.php" in resp.content
    assert '"rationale": "10"' in resp.content


def test_mock_provider_exception_simulation():
    """Verify MockLLMProvider can simulate API exceptions."""
    provider = MockLLMProvider(responses=[
        RuntimeError("Simulated 429 Rate Limit Exceeded"),
    ])

    with pytest.raises(RuntimeError, match="Simulated 429"):
        provider.generate("test prompt")


def test_gemini_provider_missing_key():
    """Verify GeminiProvider raises clear ValueError when GEMINI_API_KEY is unset."""
    settings = AgentSettings(gemini_api_key="")
    provider = GeminiProvider(settings)

    with pytest.raises(ValueError, match="Gemini API key is not configured"):
        provider.generate("test prompt")


def test_gemini_provider_missing_sdk_import_error():
    """Verify GeminiProvider raises informative ImportError when google-genai is uninstalled."""
    settings = AgentSettings(gemini_api_key="valid-test-key")
    provider = GeminiProvider(settings)

    # Force import failure for google.genai
    with patch.dict(sys.modules, {"google.genai": None, "google": None}):
        with pytest.raises(ImportError, match="The 'google-genai' SDK is not installed"):
            provider.generate("test prompt")


def test_gemini_provider_retry_and_success():
    """Verify GeminiProvider handles transient errors with retry and captures token metadata."""
    settings = AgentSettings(gemini_api_key="valid-test-key", llm_max_retries=3)
    provider = GeminiProvider(settings)

    # Mock client and response
    mock_client = MagicMock()
    provider._client = mock_client

    mock_response = MagicMock()
    mock_response.text = '{"action_type": "finish", "success": true, "reason": "OK"}'
    mock_usage = MagicMock()
    mock_usage.prompt_token_count = 120
    mock_usage.candidates_token_count = 35
    mock_usage.total_token_count = 155
    mock_response.usage_metadata = mock_usage

    # First attempt fails with transient 503 error, second attempt succeeds
    transient_err = RuntimeError("503 Service Unavailable")
    setattr(transient_err, "code", 503)

    mock_client.models.generate_content.side_effect = [
        transient_err,
        mock_response,
    ]

    with patch("time.sleep") as mock_sleep:
        resp = provider.generate("test prompt", "system prompt")

    assert resp.content == mock_response.text
    assert resp.prompt_tokens == 120
    assert resp.completion_tokens == 35
    assert resp.total_tokens == 155
    mock_sleep.assert_called_once_with(1)  # Exponential backoff 2^0 = 1s


def test_gemini_provider_auth_error_no_retry():
    """Verify GeminiProvider immediately aborts without retrying on authentication failure."""
    settings = AgentSettings(gemini_api_key="bad-api-key", llm_max_retries=3)
    provider = GeminiProvider(settings)

    mock_client = MagicMock()
    provider._client = mock_client

    auth_err = RuntimeError("API_KEY_INVALID: The provided API key is invalid")
    setattr(auth_err, "code", 401)
    mock_client.models.generate_content.side_effect = auth_err

    with patch("time.sleep") as mock_sleep:
        with pytest.raises(PermissionError, match="authentication failed"):
            provider.generate("test prompt")
    mock_sleep.assert_not_called()  # No retries on auth failure


def test_gemini_provider_invalid_request_no_retry():
    """Verify GeminiProvider immediately aborts on 400/404 invalid model error."""
    settings = AgentSettings(gemini_api_key="valid-key", llm_model="nonexistent-model", llm_max_retries=3)
    provider = GeminiProvider(settings)

    mock_client = MagicMock()
    provider._client = mock_client

    client_err = RuntimeError("404 Model nonexistent-model not found")
    setattr(client_err, "code", 404)
    mock_client.models.generate_content.side_effect = client_err

    with patch("time.sleep") as mock_sleep:
        with pytest.raises(ValueError, match="request rejected"):
            provider.generate("test prompt")
    mock_sleep.assert_not_called()


def test_gemini_provider_quota_exhausted_no_retry():
    """Verify GeminiProvider does not spin in loops when quota is exhausted."""
    settings = AgentSettings(gemini_api_key="valid-key", llm_max_retries=3)
    provider = GeminiProvider(settings)

    mock_client = MagicMock()
    provider._client = mock_client

    quota_err = RuntimeError("429 Resource exhausted: Quota exceeded for project")
    setattr(quota_err, "code", 429)
    mock_client.models.generate_content.side_effect = quota_err

    with patch("time.sleep") as mock_sleep:
        with pytest.raises(RuntimeError, match="quota exhausted"):
            provider.generate("test prompt")
    mock_sleep.assert_not_called()


def test_gemini_provider_retry_exhaustion():
    """Verify GeminiProvider raises RuntimeError when retries are exhausted."""
    settings = AgentSettings(gemini_api_key="valid-test-key", llm_max_retries=2)
    provider = GeminiProvider(settings)

    mock_client = MagicMock()
    provider._client = mock_client

    server_err = RuntimeError("500 Internal Server Error")
    setattr(server_err, "code", 500)
    mock_client.models.generate_content.side_effect = server_err

    with patch("time.sleep"):
        with pytest.raises(RuntimeError, match="failed .* after 2 attempts"):
            provider.generate("test prompt")


def test_gemini_provider_credential_sanitization():
    """Verify sensitive API keys are stripped from raised error messages."""
    secret_key = "AIzaSySuperSecretKey123"
    settings = AgentSettings(gemini_api_key=secret_key, llm_max_retries=1)
    provider = GeminiProvider(settings)

    mock_client = MagicMock()
    provider._client = mock_client

    leaked_err = RuntimeError(f"Failed to connect using key {secret_key}")
    setattr(leaked_err, "code", 401)
    mock_client.models.generate_content.side_effect = leaked_err

    with pytest.raises(PermissionError) as exc_info:
        provider.generate("test prompt")

    err_str = str(exc_info.value)
    assert secret_key not in err_str
    assert "[REDACTED_API_KEY]" in err_str


def test_gemini_provider_with_real_sdk():
    """Verify GeminiProvider integrates directly with the installed google-genai library without network calls."""
    try:
        from google import genai
    except ImportError:
        pytest.skip("google-genai not installed in current environment")

    settings = AgentSettings(
        gemini_api_key="AIzaSyDummyKeyForMockedTesting",
        llm_model="gemini-1.5-flash",
        llm_timeout=45.0,
        llm_max_retries=1,
    )
    provider = GeminiProvider(settings)

    # Test client instantiation and reuse
    client1 = provider._get_client()
    client2 = provider._get_client()
    assert client1 is client2  # Reuses client instance

    # Verify timeout was converted to milliseconds
    assert client1._api_client._http_options.timeout == 45000

    mock_resp = MagicMock()
    mock_resp.text = '{"action_type": "finish", "success": true, "reason": "Real SDK integration verified"}'
    mock_resp.usage_metadata.prompt_token_count = 55
    mock_resp.usage_metadata.candidates_token_count = 22
    mock_resp.usage_metadata.total_token_count = 77

    with patch.object(genai.models.Models, "generate_content", return_value=mock_resp) as mock_gen:
        resp = provider.generate("Test prompt", "System instruction")
        assert resp.content == mock_resp.text
        assert resp.prompt_tokens == 55
        assert resp.completion_tokens == 22
        assert resp.total_tokens == 77
        mock_gen.assert_called_once()
