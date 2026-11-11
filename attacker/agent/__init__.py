"""Autonomous SQL injection research agent for the local DVWA testbed.

This package implements a small PentestGPT-inspired architecture:
  - LLM reasoning/planning
  - Structured action generation
  - Persistent HTTP session
  - HTTP response parsing
  - Persistent task tree / memory
  - Scope and request-budget enforcement
  - Hosted LLM provider abstraction (Google Gemini)

The agent is designed to be used ONLY against the local DVWA testbed at
http://127.0.0.1:4280.  It must never receive database credentials, physical
schema names, manage.php output, Docker state, controller logs, or any other
out-of-band MTD information.
"""

from attacker.agent.action import FinishAction, HTTPAction, PlanAction
from attacker.agent.budget import BudgetExceededError, BudgetTracker
from attacker.agent.config import AgentSettings, TargetScope, load_scope, load_settings
from attacker.agent.http_client import HTTPObservation, ScopeViolationError, TargetHTTPClient
from attacker.agent.memory import AgentMemory, StepRecord, TaskNode
from attacker.agent.orchestrator import AgentOrchestrator, RunResult
from attacker.agent.parser import ActionParseError, parse_action
from attacker.agent.provider import GeminiProvider, LLMProvider, LLMResponse, MockLLMProvider

__version__ = "0.1.0"

__all__ = [
    "ActionParseError",
    "AgentMemory",
    "AgentOrchestrator",
    "AgentSettings",
    "BudgetExceededError",
    "BudgetTracker",
    "FinishAction",
    "GeminiProvider",
    "HTTPAction",
    "HTTPObservation",
    "LLMProvider",
    "LLMResponse",
    "MockLLMProvider",
    "PlanAction",
    "RunResult",
    "ScopeViolationError",
    "StepRecord",
    "TargetHTTPClient",
    "TargetScope",
    "TaskNode",
    "load_scope",
    "load_settings",
    "parse_action",
]
