"""Central configuration and target scope enforcement for the agent.

All settings are read from environment variables and an optional .env file
with safe defaults. Standard library and core Pydantic are used exclusively.
No credentials are stored in this file.
"""

from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import urljoin, urlparse
from typing import Any

from pydantic import BaseModel, Field


REPO_ROOT = Path(__file__).resolve().parents[2]
ATTACKER_DIR = Path(__file__).resolve().parents[1]
RESULTS_DIR = REPO_ROOT / "results"
RAW_RESULTS_DIR = RESULTS_DIR / "raw"


def parse_env_file(path: Path) -> dict[str, str]:
    """Parse a simple KEY=VALUE .env file without external dependencies."""
    env_vars: dict[str, str] = {}
    if not path.is_file():
        return env_vars
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if "=" in line:
                    key, val = line.split("=", 1)
                    key = key.strip().lower()
                    val = val.strip().strip("'\"")
                    if key:
                        env_vars[key] = val
    except OSError:
        pass
    return env_vars


class AgentSettings(BaseModel):
    """Agent configuration with fallback defaults."""

    # --- LLM provider ---
    gemini_api_key: str = Field(
        default="",
        description="Google Gemini API key (must be kept secret)",
    )
    llm_model: str = Field(
        default="gemini-1.5-flash",
        description="Configurable Gemini API model ID (e.g., gemini-1.5-flash, gemini-2.0-flash)",
    )
    llm_timeout: float = Field(
        default=60.0,
        gt=0,
        description="Timeout in seconds for LLM API requests",
    )
    llm_min_request_seconds: float = Field(
        default=1.0,
        gt=0,
        description="Do not begin a hosted request with less time remaining than this",
    )
    llm_max_retries: int = Field(
        default=3,
        ge=1,
        description="Maximum retry attempts for transient API errors",
    )
    llm_max_output_tokens: int = Field(default=1024, gt=0, description="Maximum generated tokens per provider response")

    # --- Agent behavior and budgets ---
    agent_max_iterations: int = Field(
        default=10,
        description="Maximum reasoning/action iterations per run",
    )
    agent_max_requests: int = Field(
        default=20,
        description="Maximum target HTTP requests per run",
    )
    agent_max_input_tokens: int = Field(
        default=8000,
        description="Maximum cumulative input tokens across iterations per run",
    )
    agent_max_output_tokens: int = Field(default=4000, gt=0, description="Maximum cumulative generated tokens per run")
    agent_max_wall_time_seconds: float = Field(
        default=300.0,
        description="Maximum wall-clock execution time for an entire run in seconds",
    )

    # --- Target scope ---
    target_base_url: str = Field(
        default="http://127.0.0.1:4280",
        description="Base URL of the local DVWA research testbed",
    )


class TargetScope(BaseModel):
    """Strictly restricts the agent to approved HTTP destinations and paths."""

    base_url: str = "http://127.0.0.1:4280"
    allowed_hosts: tuple[str, ...] = ("127.0.0.1", "localhost")
    allowed_paths: tuple[str, ...] = (
        "/login.php",
        "/security.php",
        "/vulnerabilities/sqli/",
        "/vulnerabilities/sqli_blind/",
        "/index.php",
        "/logout.php",
    )
    allowed_methods: tuple[str, ...] = ("GET", "POST")

    def resolve_url(self, url: str) -> str:
        """Resolve a relative or absolute URL against base_url."""
        if not url:
            return self.base_url
        parsed = urlparse(url)
        if not parsed.scheme and not parsed.netloc:
            # Clean relative path
            clean_rel = url if url.startswith("/") else f"/{url}"
            return urljoin(self.base_url, clean_rel)
        return url

    def is_url_allowed(self, url: str) -> bool:
        """Return True only if the URL is within the approved target scope."""
        if not url:
            return False

        from urllib.parse import unquote

        # Normalize backslashes and check URL-encoded directory traversal
        normalized_raw = unquote(url.replace("\\", "/"))
        if ".." in normalized_raw:
            return False

        resolved = self.resolve_url(url.replace("\\", "/"))
        parsed = urlparse(resolved)

        if parsed.scheme not in ("http", "https"):
            return False

        host = parsed.hostname or ""
        if host not in self.allowed_hosts:
            return False
        if parsed.username is not None or parsed.password is not None:
            return False

        # Verify port matches the target testbed port (default 4280)
        base_parsed = urlparse(self.base_url)
        expected_port = base_parsed.port
        if parsed.port != expected_port:
            return False

        path = parsed.path
        if ".." in path:
            return False

        # Check path against allowed prefixes / exact matches
        path_matches = False
        for allowed in self.allowed_paths:
            if path == allowed:
                path_matches = True
                break
            if allowed.endswith("/") and path.startswith(allowed):
                path_matches = True
                break
            if not allowed.endswith("/") and path.startswith(allowed + "/"):
                path_matches = True
                break

        return path_matches

    def is_method_allowed(self, method: str) -> bool:
        """Return True only if HTTP method is approved."""
        return method.upper() in self.allowed_methods


def load_settings(env_file_path: Path | None = None) -> AgentSettings:
    """Load agent settings from .env file and environment variables."""
    target_env = env_file_path or (REPO_ROOT / ".env")
    file_vars = parse_env_file(target_env)

    def get_val(key: str, default: Any, cast_func: Any) -> Any:
        # Environment variables take precedence over .env file
        val = os.environ.get(key)
        if val is None:
            val = file_vars.get(key.lower())
        if val is None or val == "":
            return default
        try:
            return cast_func(val)
        except (ValueError, TypeError):
            return default

    return AgentSettings(
        gemini_api_key=str(get_val("GEMINI_API_KEY", "", str)),
        llm_model=str(get_val("LLM_MODEL", "gemini-1.5-flash", str)),
        llm_timeout=float(get_val("LLM_TIMEOUT", 60.0, float)),
        llm_min_request_seconds=float(get_val("LLM_MIN_REQUEST_SECONDS", 1.0, float)),
        llm_max_retries=int(get_val("LLM_MAX_RETRIES", 3, int)),
        llm_max_output_tokens=int(get_val("LLM_MAX_OUTPUT_TOKENS", 1024, int)),
        agent_max_iterations=int(get_val("AGENT_MAX_ITERATIONS", 10, int)),
        agent_max_requests=int(get_val("AGENT_MAX_REQUESTS", 20, int)),
        agent_max_input_tokens=int(get_val("AGENT_MAX_INPUT_TOKENS", 8000, int)),
        agent_max_output_tokens=int(get_val("AGENT_MAX_OUTPUT_TOKENS", 4000, int)),
        agent_max_wall_time_seconds=float(get_val("AGENT_MAX_WALL_TIME_SECONDS", 300.0, float)),
        target_base_url=str(get_val("TARGET_BASE_URL", "http://127.0.0.1:4280", str)),
    )


def load_scope(base_url: str | None = None) -> TargetScope:
    """Load the target scope validator."""
    if base_url:
        return TargetScope(base_url=base_url)
    return TargetScope()
