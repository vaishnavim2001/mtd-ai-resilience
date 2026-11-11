"""Unit tests for the CLI entry point (attacker/agent/main.py)."""

from unittest.mock import patch

from attacker.agent.main import main


def test_main_mock_run(capsys):
    """Verify that main() runs in offline mock mode without errors."""
    with patch("sys.argv", ["main.py", "--mock", "--run-id", "test_cli_mock"]):
        exit_code = main()

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "Running agent in OFFLINE MOCK mode" in captured.out
    assert "ID=test_cli_mock" in captured.out
    assert "Success: True" in captured.out


def test_main_missing_key_failure(capsys, monkeypatch):
    """Verify that main() exits with error code 1 when GEMINI_API_KEY is missing and not in mock mode."""
    monkeypatch.setenv("GEMINI_API_KEY", "")
    with patch("sys.argv", ["main.py", "--run-id", "test_cli_no_key"]):
        exit_code = main()

    captured = capsys.readouterr()
    assert exit_code == 1
    assert "GEMINI_API_KEY is not set" in captured.err
