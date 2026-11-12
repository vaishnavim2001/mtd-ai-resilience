"""Unit tests for the CLI entry point (attacker/agent/main.py)."""

from unittest.mock import patch

from attacker.agent.main import main
from attacker.agent.config import AgentSettings


def test_main_mock_run(capsys):
    """Verify that main() runs in offline mock mode without errors."""
    with patch("sys.argv", ["main.py", "--mock", "--run-id", "test_cli_mock"]):
        exit_code = main()

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "Running agent in OFFLINE MOCK mode" in captured.out
    assert "ID=test_cli_mock" in captured.out
    assert "Success: False" in captured.out


def test_main_missing_key_failure(capsys):
    """Verify that main() exits with error code 1 when GEMINI_API_KEY is missing and not in mock mode."""
    no_key_settings = AgentSettings(gemini_api_key="")
    args = [
        "main.py", "--run-id", "test_cli_no_key", "--enable-live-run", "--enable-hosted-api",
        "--model", "test-model", "--target-url", "http://127.0.0.1:4280",
        "--max-iterations", "5", "--max-requests", "5", "--max-input-tokens", "1000",
        "--max-wall-time-seconds", "30",
    ]
    with patch("sys.argv", args), patch("attacker.agent.main.load_settings", return_value=no_key_settings):
        exit_code = main()

    captured = capsys.readouterr()
    assert exit_code == 1
    assert "GEMINI_API_KEY is not set" in captured.err


def test_main_requires_explicit_live_authorization_without_loading_settings(capsys):
    with patch("sys.argv", ["main.py"]), patch("attacker.agent.main.load_settings") as load:
        exit_code = main()
    assert exit_code == 2
    assert "--enable-live-run" in capsys.readouterr().err
    load.assert_not_called()
