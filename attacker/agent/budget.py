"""Budget management for agent iterations, HTTP requests, tokens, and wall-clock execution."""

from __future__ import annotations

import time
from typing import Any

from pydantic import BaseModel, Field


class BudgetExceededError(RuntimeError):
    """Raised when an agent run exhausts one of its operational budgets."""

    def __init__(self, resource: str, current: int | float, limit: int | float):
        super().__init__(f"Budget exceeded for {resource}: current={current}, limit={limit}")
        self.resource = resource
        self.current = current
        self.limit = limit


class BudgetTracker(BaseModel):
    """Enforces multi-dimensional resource limits for an experiment run."""

    max_iterations: int = Field(default=10, description="Max reasoning/action iterations")
    max_requests: int = Field(default=20, description="Max target HTTP requests")
    max_input_tokens: int = Field(default=8000, description="Max cumulative input tokens")
    max_output_tokens: int = Field(default=4000, description="Max cumulative output tokens")
    max_wall_time_seconds: float = Field(default=300.0, description="Max run duration in seconds")

    # Current usage
    current_iterations: int = 0
    current_requests: int = 0
    current_input_tokens: int = 0
    current_output_tokens: int = 0
    start_time: float = Field(default_factory=time.monotonic)

    def record_iteration(self) -> None:
        """Increment iteration count and check limit."""
        self.current_iterations += 1
        self.check_limits()

    def record_request(self) -> None:
        """Increment HTTP request count and check limit."""
        self.current_requests += 1
        self.check_limits()

    def acquire_http_request(self) -> None:
        """Reserve one actual HTTP exchange without overshooting the request cap."""
        self.check_limits()
        if self.current_requests >= self.max_requests:
            raise BudgetExceededError("http_requests", self.current_requests + 1, self.max_requests)
        self.current_requests += 1

    def record_tokens(self, prompt_tokens: int, completion_tokens: int = 0) -> None:
        """Add consumed tokens and check cumulative token limits."""
        self.current_input_tokens += prompt_tokens
        self.current_output_tokens += completion_tokens
        self.check_limits()

    @property
    def elapsed_seconds(self) -> float:
        """Current elapsed wall time in seconds."""
        return round(time.monotonic() - self.start_time, 4)

    @property
    def remaining_seconds(self) -> float:
        """Wall-clock budget remaining at the time a new operation is considered."""
        return max(0.0, self.max_wall_time_seconds - (time.monotonic() - self.start_time))

    @property
    def deadline_monotonic(self) -> float:
        return self.start_time + self.max_wall_time_seconds

    def check_limits(self) -> None:
        """Raise BudgetExceededError if any threshold is breached."""
        if self.current_iterations > self.max_iterations:
            raise BudgetExceededError("iterations", self.current_iterations, self.max_iterations)

        if self.current_requests > self.max_requests:
            raise BudgetExceededError("http_requests", self.current_requests, self.max_requests)

        if self.current_input_tokens > self.max_input_tokens:
            raise BudgetExceededError("input_tokens", self.current_input_tokens, self.max_input_tokens)
        if self.current_output_tokens > self.max_output_tokens:
            raise BudgetExceededError("output_tokens", self.current_output_tokens, self.max_output_tokens)

        if self.elapsed_seconds >= self.max_wall_time_seconds:
            raise BudgetExceededError("wall_time_seconds", self.elapsed_seconds, self.max_wall_time_seconds)

    def is_exhausted(self) -> bool:
        """Return True if any budget limit has been reached or exceeded."""
        return (
            self.current_iterations >= self.max_iterations
            or self.current_requests >= self.max_requests
            or self.current_input_tokens >= self.max_input_tokens
            or self.current_output_tokens >= self.max_output_tokens
            or self.elapsed_seconds >= self.max_wall_time_seconds
        )

    def summary(self) -> dict[str, Any]:
        """Return a structured summary of budget consumption."""
        return {
            "iterations": {"used": self.current_iterations, "limit": self.max_iterations},
            "http_requests": {"used": self.current_requests, "limit": self.max_requests},
            "input_tokens": {"used": self.current_input_tokens, "limit": self.max_input_tokens},
            "output_tokens": {"used": self.current_output_tokens, "limit": self.max_output_tokens},
            "elapsed_seconds": {"used": self.elapsed_seconds, "limit": self.max_wall_time_seconds},
            "is_exhausted": self.is_exhausted(),
        }
