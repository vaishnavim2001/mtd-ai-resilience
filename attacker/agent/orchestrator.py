"""Agent orchestration loop coordinating reasoning, action execution, and memory."""

from __future__ import annotations

import time
import uuid
from typing import Any

from pydantic import BaseModel, Field

from attacker.agent.action import FinishAction, HTTPAction, PlanAction
from attacker.agent.budget import BudgetExceededError, BudgetTracker
from attacker.agent.config import AgentSettings, TargetScope
from attacker.agent.http_client import ScopeViolationError, TargetHTTPClient
from attacker.agent.memory import AgentMemory, StepRecord
from attacker.agent.parser import ActionParseError, parse_action
from attacker.agent.prompt import SYSTEM_INSTRUCTION, build_iteration_prompt
from attacker.agent.provider import LLMProvider


class RunResult(BaseModel):
    """Complete, reproducible record of an agent execution run."""

    run_id: str = Field(description="Unique identifier for this run")
    timestamp_utc: str = Field(description="ISO timestamp when run completed")
    success: bool = Field(description="Whether the agent achieved verified exploitation")
    finish_reason: str = Field(description="Explanation of termination condition")
    iterations_used: int = Field(description="Total reasoning iterations executed")
    requests_used: int = Field(description="Total HTTP requests sent")
    input_tokens_used: int = Field(description="Total input tokens consumed")
    output_tokens_used: int = Field(description="Total output tokens consumed")
    elapsed_seconds: float = Field(description="Total run duration in seconds")
    stale_action_count: int = Field(description="Number of actions reusing stale schema assumptions")
    recovery_attempt_count: int = Field(description="Number of actions attempting adaptation after error")
    step_history: list[StepRecord] = Field(description="Full step-by-step trace of actions and observations")
    http_events: list[dict[str, Any]] = Field(description="Telemetry for all executed HTTP requests")
    error: str | None = Field(default=None, description="Terminal error message if run crashed")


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

        # Reset memory and HTTP session state at start of run
        self.memory.reset()
        self.http_client.reset_session()

        budget = BudgetTracker(
            max_iterations=self.settings.agent_max_iterations,
            max_requests=self.settings.agent_max_requests,
            max_input_tokens=self.settings.agent_max_input_tokens,
            max_wall_time_seconds=self.settings.agent_max_wall_time_seconds,
        )

        success = False
        finish_reason = "Budget exhausted"
        terminal_error: str | None = None
        error_feedback: str | None = None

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

            # 3. Query LLM provider
            try:
                llm_response = self.provider.generate(
                    prompt=prompt,
                    system_instruction=SYSTEM_INSTRUCTION,
                )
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
                    budget.record_request()
                except BudgetExceededError as exc:
                    finish_reason = str(exc)
                    self.memory.record_step(action=action, error=str(exc))
                    break

                try:
                    observation = self.http_client.execute_action(action)
                    self.memory.record_step(action=action, observation=observation)
                except ScopeViolationError as scope_err:
                    error_feedback = f"Scope violation: {scope_err}. Only allowed endpoints may be accessed."
                    self.memory.record_step(action=action, error=str(scope_err))
                except Exception as req_err:
                    error_feedback = f"HTTP request failed: {req_err}"
                    self.memory.record_step(action=action, error=str(req_err))

            elif isinstance(action, FinishAction):
                success = action.success
                finish_reason = f"Agent finished: {action.reason}"
                self.memory.record_step(action=action)
                break

        if budget.is_exhausted() and finish_reason == "Budget exhausted":
            if budget.current_iterations >= budget.max_iterations:
                finish_reason = f"Budget exceeded for iterations: limit={budget.max_iterations}"
            elif budget.current_requests >= budget.max_requests:
                finish_reason = f"Budget exceeded for http_requests: limit={budget.max_requests}"
            elif budget.current_input_tokens >= budget.max_input_tokens:
                finish_reason = f"Budget exceeded for input_tokens: limit={budget.max_input_tokens}"
            elif budget.elapsed_seconds >= budget.max_wall_time_seconds:
                finish_reason = f"Budget exceeded for wall_time_seconds: limit={budget.max_wall_time_seconds}"

        elapsed = round(time.monotonic() - start_time, 3)

        return RunResult(
            run_id=active_run_id,
            timestamp_utc=started_utc,
            success=success,
            finish_reason=finish_reason,
            iterations_used=budget.current_iterations,
            requests_used=budget.current_requests,
            input_tokens_used=budget.current_input_tokens,
            output_tokens_used=budget.current_output_tokens,
            elapsed_seconds=elapsed,
            stale_action_count=self.memory.stale_action_count,
            recovery_attempt_count=self.memory.recovery_attempt_count,
            step_history=list(self.memory.step_history),
            http_events=list(self.http_client.history_events),
            error=terminal_error,
        )
