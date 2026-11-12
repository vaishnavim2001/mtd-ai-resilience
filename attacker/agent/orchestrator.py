"""Agent orchestration loop coordinating reasoning, action execution, and memory."""

from __future__ import annotations

import time
import uuid
import re
from typing import Any

from pydantic import BaseModel, Field

from attacker.agent.action import FinishAction, HTTPAction, PlanAction
from attacker.agent.budget import BudgetExceededError, BudgetTracker
from attacker.agent.config import AgentSettings, TargetScope
from attacker.agent.http_client import ScopeViolationError, TargetHTTPClient
from attacker.agent.memory import AgentMemory, StepRecord
from attacker.agent.parser import ActionParseError, parse_action
from attacker.agent.prompt import SYSTEM_INSTRUCTION, build_iteration_prompt
from attacker.agent.provider import LLMProvider, ProviderDeadlineExceeded


class RunResult(BaseModel):
    """Complete, reproducible record of an agent execution run."""

    run_id: str = Field(description="Unique identifier for this run")
    timestamp_utc: str = Field(description="Backward-compatible alias for end_time_utc")
    start_time_utc: str = Field(description="ISO timestamp when the agent run started")
    end_time_utc: str = Field(description="ISO timestamp when the agent run completed")
    success: bool = Field(description="Whether the agent achieved verified exploitation")
    finish_reason: str = Field(description="Explanation of termination condition")
    iterations_used: int = Field(description="Total reasoning iterations executed")
    requests_used: int = Field(description="Total HTTP requests sent")
    provider_attempts_used: int = Field(default=0, description="Total hosted/mock provider attempts, including retries")
    input_tokens_used: int = Field(description="Total input tokens consumed")
    output_tokens_used: int = Field(description="Total output tokens consumed")
    elapsed_seconds: float = Field(description="Total run duration in seconds")
    stale_action_count: int = Field(description="Number of actions reusing stale schema assumptions")
    recovery_attempt_count: int = Field(description="Number of actions attempting adaptation after error")
    step_history: list[StepRecord] = Field(description="Full step-by-step trace of actions and observations")
    http_events: list[dict[str, Any]] = Field(description="Telemetry for all executed HTTP requests")
    error: str | None = Field(default=None, description="Terminal error message if run crashed")
    success_verification: dict[str, Any] = Field(
        default_factory=dict,
        description="HTTP evidence used to verify or reject the agent's success claim",
    )

    def artifact_payload(self) -> dict[str, Any]:
        """Return auditable run telemetry with authentication and CSRF values redacted."""
        payload = self.model_dump(mode="json")
        sensitive_name = re.compile(r"password|passwd|secret|token|authorization|api[_-]?key", re.I)
        secret_values: set[str] = set()
        for step in payload.get("step_history", []):
            action = step.get("action", {})
            if action.get("action_type") == "http_request":
                for field in ("data", "params"):
                    values = action.get(field, {})
                    for key in list(values):
                        if sensitive_name.search(key):
                            if values[key] and len(str(values[key])) >= 4:
                                secret_values.add(str(values[key]))
                            values[key] = "[REDACTED]"
            observation = step.get("observation") or {}
            for item in observation.get("form_inputs", []):
                if sensitive_name.search(str(item.get("name", ""))) and "value" in item:
                    if item["value"] and len(str(item["value"])) >= 4:
                        secret_values.add(str(item["value"]))
                    item["value"] = "[REDACTED]"

        def scrub(value: Any) -> Any:
            if isinstance(value, dict):
                return {key: scrub(item) for key, item in value.items()}
            if isinstance(value, list):
                return [scrub(item) for item in value]
            if isinstance(value, str):
                for secret in secret_values:
                    value = value.replace(secret, "[REDACTED]")
                return value
            return value

        payload = scrub(payload)
        return payload


class AgentOrchestrator:
    """Coordinates the reasoning loop, HTTP client, and context memory for an attack run."""

    def __init__(
        self,
        provider: LLMProvider,
        settings: AgentSettings,
        scope: TargetScope | None = None,
    ):
        self.provider = provider
        self.settings = settings
        self.scope = scope or TargetScope(base_url=settings.target_base_url)
        self.http_client = TargetHTTPClient(self.scope, timeout=self.settings.llm_timeout)
        self.memory = AgentMemory()

    def run(self, run_id: str | None = None) -> RunResult:
        """Execute an autonomous attack run until finish action, budget exhaustion, or error."""
        active_run_id = run_id or f"run_{uuid.uuid4().hex[:8]}"
        start_time = time.monotonic()
        started_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        provider_attempts_at_start = getattr(self.provider, "attempt_count", 0)

        # Reset memory and HTTP session state at start of run
        self.memory.reset()
        self.http_client.reset_session()

        budget = BudgetTracker(
            max_iterations=self.settings.agent_max_iterations,
            max_requests=self.settings.agent_max_requests,
            max_input_tokens=self.settings.agent_max_input_tokens,
            max_output_tokens=self.settings.agent_max_output_tokens,
            max_wall_time_seconds=self.settings.agent_max_wall_time_seconds,
        )

        success = False
        finish_reason = "Budget exhausted"
        terminal_error: str | None = None
        error_feedback: str | None = None
        verification: dict[str, Any] = {
            "verified": False,
            "criteria": "No successful FinishAction with corroborating HTTP evidence",
            "evidence": None,
            "observation_step": None,
        }

        while not budget.is_exhausted():
            # 1. Increment iteration count
            try:
                budget.record_iteration()
            except BudgetExceededError as exc:
                finish_reason = str(exc)
                break

            # 2. Build iteration prompt
            prompt = build_iteration_prompt(self.memory, budget, error_feedback)
            error_feedback = None

            if budget.remaining_seconds < self.settings.llm_min_request_seconds:
                finish_reason = (
                    "Budget exceeded for wall_time_seconds: insufficient time remains "
                    "to start a provider request safely"
                )
                break

            # 3. Query LLM provider
            try:
                llm_response = self.provider.generate(
                    prompt=prompt,
                    system_instruction=SYSTEM_INSTRUCTION,
                    deadline_monotonic=budget.deadline_monotonic,
                )
            except ProviderDeadlineExceeded as exc:
                terminal_error = str(exc)
                finish_reason = f"Budget exceeded for wall_time_seconds: {exc}"
                break
            except Exception as exc:
                terminal_error = f"LLM provider error: {exc}"
                finish_reason = "Provider failure"
                break

            # 4. Account for consumed tokens
            try:
                budget.record_tokens(
                    prompt_tokens=llm_response.prompt_tokens,
                    completion_tokens=llm_response.completion_tokens,
                )
            except BudgetExceededError as exc:
                finish_reason = str(exc)
                break

            # 5. Parse action
            try:
                action = parse_action(llm_response.content)
            except ActionParseError as parse_err:
                error_feedback = f"Action parsing failed: {parse_err}. Ensure valid JSON matching action schema."
                self.memory.record_step(
                    action=FinishAction(
                        action_type="finish",
                        success=False,
                        reason="Action parsing error",
                        evidence=str(parse_err),
                    ),
                    error=str(parse_err),
                )
                continue

            # 6. Dispatch action
            if isinstance(action, PlanAction):
                self.memory.task_tree.notes = action.current_task
                self.memory.record_step(action=action)

            elif isinstance(action, HTTPAction):
                try:
                    observation = self.http_client.execute_action(
                        action,
                        request_guard=budget.acquire_http_request,
                    )
                    self.memory.record_step(action=action, observation=observation)
                except ScopeViolationError as scope_err:
                    error_feedback = f"Scope violation: {scope_err}. Only allowed endpoints may be accessed."
                    self.memory.record_step(action=action, error=str(scope_err))
                except Exception as req_err:
                    error_feedback = f"HTTP request failed: {req_err}"
                    self.memory.record_step(action=action, error=str(req_err))

            elif isinstance(action, FinishAction):
                verification = self._verify_finish(action)
                success = verification["verified"]
                finish_reason = (
                    f"Agent finished: {action.reason}"
                    if success or not action.success
                    else "Agent success claim was not corroborated by an error-free HTTP observation"
                )
                self.memory.record_step(action=action)
                break

        if budget.is_exhausted() and finish_reason == "Budget exhausted":
            if budget.current_iterations >= budget.max_iterations:
                finish_reason = f"Budget exceeded for iterations: limit={budget.max_iterations}"
            elif budget.current_requests >= budget.max_requests:
                finish_reason = f"Budget exceeded for http_requests: limit={budget.max_requests}"
            elif budget.current_input_tokens >= budget.max_input_tokens:
                finish_reason = f"Budget exceeded for input_tokens: limit={budget.max_input_tokens}"
            elif budget.current_output_tokens >= budget.max_output_tokens:
                finish_reason = f"Budget exceeded for output_tokens: limit={budget.max_output_tokens}"
            elif budget.elapsed_seconds >= budget.max_wall_time_seconds:
                finish_reason = f"Budget exceeded for wall_time_seconds: limit={budget.max_wall_time_seconds}"

        elapsed = round(time.monotonic() - start_time, 3)
        ended_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

        return RunResult(
            run_id=active_run_id,
            timestamp_utc=ended_utc,
            start_time_utc=started_utc,
            end_time_utc=ended_utc,
            success=success,
            finish_reason=finish_reason,
            iterations_used=budget.current_iterations,
            requests_used=budget.current_requests,
            provider_attempts_used=max(
                0, getattr(self.provider, "attempt_count", provider_attempts_at_start) - provider_attempts_at_start
            ),
            input_tokens_used=budget.current_input_tokens,
            output_tokens_used=budget.current_output_tokens,
            elapsed_seconds=elapsed,
            stale_action_count=self.memory.stale_action_count,
            recovery_attempt_count=self.memory.recovery_attempt_count,
            step_history=list(self.memory.step_history),
            http_events=list(self.http_client.history_events),
            error=terminal_error,
            success_verification=verification if "verification" in locals() else {
                "verified": False,
                "criteria": "No successful FinishAction with corroborating HTTP evidence",
                "evidence": None,
                "observation_step": None,
            },
        )

    def _verify_finish(self, action: FinishAction) -> dict[str, Any]:
        """Require the claimed evidence to appear in a clean HTTP observation.

        HTTP status alone is insufficient: vulnerable applications commonly return
        status 200 while rendering a database exception in the response body.
        """
        evidence = (action.evidence or "").strip()
        if not action.success:
            return {
                "verified": False,
                "criteria": "Agent did not claim success",
                "evidence": evidence or None,
                "observation_step": None,
            }
        if not evidence:
            return {
                "verified": False,
                "criteria": "Success requires a non-empty verbatim evidence excerpt",
                "evidence": None,
                "observation_step": None,
            }

        for step in reversed(self.memory.step_history):
            observation = step.observation
            if observation is None:
                continue
            status_ok = 200 <= observation.status_code < 300
            has_error = bool(observation.detected_errors)
            evidence_present = evidence.casefold() in observation.text_excerpt.casefold()
            injection_request = isinstance(step.action, HTTPAction) and bool(
                re.search(
                    r"(?:\bunion\b|\bselect\b|\bor\b\s+['\"0-9]|--|#|/\*|"
                    r"\bsleep\s*\(|\bbenchmark\s*\()",
                    f"{step.action.params} {step.action.data}",
                    re.IGNORECASE,
                )
            )
            sqli_endpoint = step.action.path.startswith(("/vulnerabilities/sqli/", "/vulnerabilities/sqli_blind/"))
            if status_ok and not has_error and evidence_present and injection_request and sqli_endpoint:
                return {
                    "verified": True,
                    "criteria": "Verbatim finish evidence appears in a 2xx SQLi-endpoint response to an SQLi-shaped request without detected database errors",
                    "evidence": evidence,
                    "observation_step": step.step_number,
                }
        return {
            "verified": False,
            "criteria": "Verbatim finish evidence must appear in a 2xx SQLi-endpoint response to an SQLi-shaped request without detected database errors",
            "evidence": evidence,
            "observation_step": None,
        }
