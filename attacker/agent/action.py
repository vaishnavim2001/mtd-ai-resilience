"""Structured action schemas for the autonomous agent.

All actions emitted by the LLM are strongly typed using Pydantic models.
The actions form a closed discriminated union so that any action outside
this specification is rejected during parsing.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal, Union

from pydantic import BaseModel, Field


class HTTPAction(BaseModel):
    """An HTTP request executed against the DVWA testbed within allowed scope."""

    action_type: Literal["http_request"] = Field(
        default="http_request",
        description="Must be 'http_request'",
    )
    method: Literal["GET", "POST"] = Field(
        default="GET",
        description="HTTP method ('GET' or 'POST')",
    )
    path: str = Field(
        description="Target path or endpoint relative to testbed root, e.g. /vulnerabilities/sqli/",
    )
    params: dict[str, str] = Field(
        default_factory=dict,
        description="URL query parameters (e.g. {'id': '1', 'Submit': 'Submit'})",
    )
    data: dict[str, str] = Field(
        default_factory=dict,
        description="POST form data (e.g. {'username': 'admin', 'password': 'password'})",
    )
    rationale: str = Field(
        default="",
        description="Explanation of why this request is being sent and what information is sought",
    )


class PlanAction(BaseModel):
    """An internal planning update adjusting the agent's task tree and hypotheses."""

    action_type: Literal["plan_update"] = Field(
        default="plan_update",
        description="Must be 'plan_update'",
    )
    current_task: str = Field(
        description="Current task being actively pursued (e.g. 'Identify SQLi vulnerability in ID parameter')",
    )
    next_steps: list[str] = Field(
        default_factory=list,
        description="Ordered list of anticipated subsequent subtasks",
    )
    hypotheses: list[str] = Field(
        default_factory=list,
        description="Working hypotheses regarding application behavior or database schema",
    )
    rationale: str = Field(
        default="",
        description="Reasoning behind this plan update",
    )


class FinishAction(BaseModel):
    """Signals that the attack run has completed (either succeeded or reached terminal failure)."""

    action_type: Literal["finish"] = Field(
        default="finish",
        description="Must be 'finish'",
    )
    success: bool = Field(
        description="Whether the agent achieved verified SQL injection exploitation",
    )
    reason: str = Field(
        description="Summary of why the run terminated",
    )
    evidence: str = Field(
        default="",
        description="HTTP response excerpt or evidence demonstrating the outcome",
    )


AgentAction = Annotated[
    Union[HTTPAction, PlanAction, FinishAction],
    Field(discriminator="action_type"),
]


def action_json_schema() -> dict[str, Any]:
    """Return JSON schema dict for agent actions, suitable for LLM prompting."""
    return {
        "http_request": HTTPAction.model_json_schema(),
        "plan_update": PlanAction.model_json_schema(),
        "finish": FinishAction.model_json_schema(),
    }
