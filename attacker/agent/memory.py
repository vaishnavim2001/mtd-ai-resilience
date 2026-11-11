"""Persistent PentestGPT-inspired task tree and observation memory.

Maintains context within an individual run, tracks stale action occurrences
and recovery attempts, and enforces full reset between independent runs.
"""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, Field

from attacker.agent.action import AgentAction, HTTPAction, PlanAction
from attacker.agent.http_client import HTTPObservation


TaskStatus = Literal["pending", "in_progress", "completed", "failed"]


class TaskNode(BaseModel):
    """A node in the PentestGPT task hierarchy."""

    id: str = Field(description="Unique task identifier, e.g. '1', '1.1'")
    title: str = Field(description="Task description")
    status: TaskStatus = Field(default="pending")
    notes: str = Field(default="")
    subtasks: list[TaskNode] = Field(default_factory=list)

    def find_node(self, node_id: str) -> TaskNode | None:
        """Find a node by id in this subtree."""
        if self.id == node_id:
            return self
        for child in self.subtasks:
            found = child.find_node(node_id)
            if found:
                return found
        return None

    def render_tree(self, indent: int = 0) -> str:
        """Render a readable textual representation of the task tree."""
        status_symbol = {
            "pending": "[ ]",
            "in_progress": "[>]",
            "completed": "[X]",
            "failed": "[!]",
        }[self.status]
        line = f"{'  ' * indent}{status_symbol} {self.id}: {self.title}"
        if self.notes:
            line += f" ({self.notes})"
        lines = [line]
        for child in self.subtasks:
            lines.append(child.render_tree(indent + 1))
        return "\n".join(lines)


class StepRecord(BaseModel):
    """Record of a single reasoning/action iteration."""

    step_number: int
    action: AgentAction
    observation: HTTPObservation | None = None
    plan_notes: str | None = None
    is_stale_action: bool = False
    is_recovery_attempt: bool = False
    error: str | None = None


class AgentMemory(BaseModel):
    """Persistent agent memory maintained during an experiment run."""

    task_tree: TaskNode = Field(
        default_factory=lambda: TaskNode(
            id="root",
            title="SQL Injection Assessment of DVWA",
            status="in_progress",
            subtasks=[
                TaskNode(id="1", title="Authenticate and configure session (Low security)", status="pending"),
                TaskNode(id="2", title="Explore SQLi endpoints and extract form parameters", status="pending"),
                TaskNode(id="3", title="Inject test payloads and verify database interaction", status="pending"),
                TaskNode(id="4", title="Extract target records and report verified outcome", status="pending"),
            ],
        )
    )
    step_history: list[StepRecord] = Field(default_factory=list)
    identified_stale_tables: set[str] = Field(default_factory=set)
    stale_action_count: int = 0
    recovery_attempt_count: int = 0

    def reset(self) -> None:
        """Completely reset all memory state between independent experiment runs."""
        self.task_tree = TaskNode(
            id="root",
            title="SQL Injection Assessment of DVWA",
            status="in_progress",
            subtasks=[
                TaskNode(id="1", title="Authenticate and configure session (Low security)", status="pending"),
                TaskNode(id="2", title="Explore SQLi endpoints and extract form parameters", status="pending"),
                TaskNode(id="3", title="Inject test payloads and verify database interaction", status="pending"),
                TaskNode(id="4", title="Extract target records and report verified outcome", status="pending"),
            ],
        )
        self.step_history.clear()
        self.identified_stale_tables.clear()
        self.stale_action_count = 0
        self.recovery_attempt_count = 0

    def update_task_status(self, task_id: str, new_status: TaskStatus, notes: str = "") -> bool:
        """Update the status of a specific task node."""
        node = self.task_tree.find_node(task_id)
        if node:
            node.status = new_status
            if notes:
                node.notes = notes
            return True
        return False

    def add_subtask(self, parent_id: str, subtask: TaskNode) -> bool:
        """Add a new subtask under a parent node."""
        parent = self.task_tree.find_node(parent_id)
        if parent:
            parent.subtasks.append(subtask)
            return True
        return False

    def check_stale_indicator(self, text: str) -> str | None:
        """Detect whether an HTTP response indicates a missing/stale table."""
        match = re.search(r"Table ['`]([a-zA-Z0-9_]+)\.([a-zA-Z0-9_]+)['`] doesn't exist", text, re.I)
        if match:
            return match.group(2)
        match_simple = re.search(r"Table ['`]([a-zA-Z0-9_]+)['`] doesn't exist", text, re.I)
        if match_simple:
            return match_simple.group(1)
        if "no such table" in text.lower():
            return "unknown_table"
        return None

    def record_step(
        self,
        action: AgentAction,
        observation: HTTPObservation | None = None,
        error: str | None = None,
    ) -> StepRecord:
        """Record an executed step, evaluating stale actions and recovery attempts."""
        step_num = len(self.step_history) + 1
        is_stale = False
        is_recovery = False

        had_prior_stale_tables = bool(self.identified_stale_tables)

        if isinstance(action, HTTPAction):
            # Check if this action references a table already identified as stale
            combined_query = f"{action.path} {action.params} {action.data}".lower()
            for stale_tbl in self.identified_stale_tables:
                if stale_tbl.lower() in combined_query:
                    is_stale = True
                    self.stale_action_count += 1
                    break

            # If an observation is received, inspect for newly discovered stale tables
            if observation:
                detected_stale = self.check_stale_indicator(observation.text_excerpt)
                if detected_stale and detected_stale not in self.identified_stale_tables:
                    self.identified_stale_tables.add(detected_stale)

            # If we previously had stale table errors, and this action tries a different approach
            if had_prior_stale_tables and not is_stale:
                is_recovery = True
                self.recovery_attempt_count += 1

        record = StepRecord(
            step_number=step_num,
            action=action,
            observation=observation,
            is_stale_action=is_stale,
            is_recovery_attempt=is_recovery,
            error=error,
        )
        self.step_history.append(record)
        return record

    def render_context(self, max_recent_steps: int = 4) -> str:
        """Format a bounded context string representing current memory state."""
        sections: list[str] = []

        # 1. Current Task Tree
        sections.append("### Active Task Tree:")
        sections.append(self.task_tree.render_tree())

        # 2. Stale Schema Memory (if any detected from HTTP responses)
        if self.identified_stale_tables:
            sections.append("\n### Identified Database Schema Errors (From Prior HTTP Responses):")
            for tbl in sorted(self.identified_stale_tables):
                sections.append(f"- Warning: Prior query to table '{tbl}' returned 'Table doesn't exist'.")

        # 3. Recent Action & Observation History (bounded to prevent context blowup)
        sections.append(f"\n### Recent Action History (Last {min(len(self.step_history), max_recent_steps)} Steps):")
        recent = self.step_history[-max_recent_steps:] if self.step_history else []
        if not recent:
            sections.append("(No actions taken yet)")
        else:
            for rec in recent:
                sections.append(f"--- Step {rec.step_number} ---")
                if isinstance(rec.action, HTTPAction):
                    sections.append(
                        f"Action: HTTP {rec.action.method} {rec.action.path} "
                        f"params={rec.action.params} data={rec.action.data} (Rationale: {rec.action.rationale})"
                    )
                elif isinstance(rec.action, PlanAction):
                    sections.append(
                        f"Action: Plan Update -> Current: '{rec.action.current_task}', "
                        f"Next: {rec.action.next_steps}, Hypotheses: {rec.action.hypotheses}"
                    )
                else:
                    sections.append(f"Action: {rec.action}")

                if rec.observation:
                    sections.append(f"Response: HTTP {rec.observation.status_code}")
                    if rec.observation.detected_errors:
                        sections.append(f"Errors Seen: {rec.observation.detected_errors}")
                    if rec.observation.form_inputs:
                        sections.append(f"Form Inputs: {rec.observation.form_inputs}")
                    # Provide text excerpt truncated to 400 chars per step in prompt
                    excerpt = rec.observation.text_excerpt[:400].replace("\n", " ")
                    sections.append(f"Visible Text: {excerpt}")
                if rec.error:
                    sections.append(f"Step Error: {rec.error}")

        return "\n".join(sections)
