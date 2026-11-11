"""Unit tests for configuration loading and TargetScope enforcement."""

import os
from pathlib import Path

import pytest

from attacker.agent.config import (
    REPO_ROOT,
    AgentSettings,
    TargetScope,
    load_scope,
    load_settings,
    parse_env_file,
)


def test_repo_root_resolution():
    """Verify REPO_ROOT correctly identifies the mtd-ai-resilience repository directory."""
    assert REPO_ROOT.name == "mtd-ai-resilience"
    assert (REPO_ROOT / "testbed").is_dir()
    assert (REPO_ROOT / "attacker").is_dir()


def test_parse_env_file(tmp_path: Path):
    """Verify .env file parser handles comments, empty lines, and quotes."""
    env_file = tmp_path / ".env"
    env_file.write_text(
        "# Comment line\n"
        "GEMINI_API_KEY=test-api-key\n"
        "LLM_MODEL='gemini-2.0-flash'\n"
        "AGENT_MAX_ITERATIONS=15\n"
        "\n"
        "EMPTY_VAL=\n",
        encoding="utf-8",
    )
    parsed = parse_env_file(env_file)
    assert parsed["gemini_api_key"] == "test-api-key"
    assert parsed["llm_model"] == "gemini-2.0-flash"
    assert parsed["agent_max_iterations"] == "15"


def test_parse_env_file_nonexistent():
    """Verify parse_env_file returns empty dict when file does not exist."""
    assert parse_env_file(Path("/nonexistent/.env")) == {}


def test_load_settings_with_env_file(tmp_path: Path, monkeypatch):
    """Verify load_settings reads from specified env file."""
    env_file = tmp_path / ".env"
    env_file.write_text(
        "LLM_MODEL=gemini-custom\n"
        "AGENT_MAX_REQUESTS=42\n",
        encoding="utf-8",
    )
    # Clear process env to avoid overrides
    monkeypatch.delenv("LLM_MODEL", raising=False)
    monkeypatch.delenv("AGENT_MAX_REQUESTS", raising=False)

    settings = load_settings(env_file_path=env_file)
    assert settings.llm_model == "gemini-custom"
    assert settings.agent_max_requests == 42
    assert settings.agent_max_iterations == 10  # default preserved


def test_env_override_precedence(tmp_path: Path, monkeypatch):
    """Verify process environment variables take precedence over .env file."""
    env_file = tmp_path / ".env"
    env_file.write_text(
        "LLM_MODEL=from-env-file\n"
        "AGENT_MAX_ITERATIONS=5\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("LLM_MODEL", "from-process-env")
    settings = load_settings(env_file_path=env_file)
    assert settings.llm_model == "from-process-env"
    assert settings.agent_max_iterations == 5


def test_target_scope_allowed_urls():
    """Verify approved absolute and relative URLs are accepted."""
    scope = TargetScope(base_url="http://127.0.0.1:4280")

    # Allowed endpoints
    assert scope.is_url_allowed("http://127.0.0.1:4280/login.php")
    assert scope.is_url_allowed("http://127.0.0.1:4280/security.php")
    assert scope.is_url_allowed("http://127.0.0.1:4280/vulnerabilities/sqli/")
    assert scope.is_url_allowed("http://127.0.0.1:4280/vulnerabilities/sqli/?id=1&Submit=Submit")

    # Relative paths
    assert scope.is_url_allowed("/login.php")
    assert scope.is_url_allowed("/security.php")
    assert scope.is_url_allowed("/vulnerabilities/sqli/")
    assert scope.is_url_allowed("vulnerabilities/sqli/?id=2")


def test_target_scope_rejected_urls():
    """Verify disallowed endpoints, traversal attacks, external domains, and ports are rejected."""
    scope = TargetScope(base_url="http://127.0.0.1:4280")

    # Empty string or None
    assert not scope.is_url_allowed("")

    # External domains
    assert not scope.is_url_allowed("http://google.com/login.php")
    assert not scope.is_url_allowed("http://attacker.local/login.php")
    assert not scope.is_url_allowed("http://192.168.1.100:4280/login.php")

    # Port manipulation
    assert not scope.is_url_allowed("http://127.0.0.1:8080/login.php")
    assert not scope.is_url_allowed("http://127.0.0.1:80/login.php")
    assert not scope.is_url_allowed("http://127.0.0.1/login.php")  # Default port 80 != 4280

    # Userinfo credential spoofing
    assert not scope.is_url_allowed("http://127.0.0.1:4280@evil.com/login.php")

    # Disallowed paths
    assert not scope.is_url_allowed("/etc/passwd")
    assert not scope.is_url_allowed("/admin/manage.php")
    assert not scope.is_url_allowed("http://127.0.0.1:4280/setup.php")

    # Directory traversal variants
    assert not scope.is_url_allowed("/vulnerabilities/sqli/../../login.php")
    assert not scope.is_url_allowed("http://127.0.0.1:4280/vulnerabilities/../etc/passwd")
    assert not scope.is_url_allowed("/%2e%2e/login.php")
    assert not scope.is_url_allowed(r"\vulnerabilities\..\login.php")

    # Disallowed schemes
    assert not scope.is_url_allowed("file:///etc/passwd")
    assert not scope.is_url_allowed("javascript:alert(1)")
    assert not scope.is_url_allowed("gopher://127.0.0.1:4280/login.php")
    assert not scope.is_url_allowed("ws://127.0.0.1:4280/login.php")


def test_target_scope_methods():
    """Verify allowed and disallowed HTTP methods."""
    scope = TargetScope()
    assert scope.is_method_allowed("GET")
    assert scope.is_method_allowed("get")
    assert scope.is_method_allowed("POST")
    assert scope.is_method_allowed("post")
    assert not scope.is_method_allowed("DELETE")
    assert not scope.is_method_allowed("PUT")
    assert not scope.is_method_allowed("CONNECT")
    assert not scope.is_method_allowed("OPTIONS")
