"""Response parser for extracting and validating structured actions from LLM completions."""

from __future__ import annotations

import json
import re
from typing import Any

from pydantic import TypeAdapter, ValidationError

from attacker.agent.action import AgentAction, FinishAction, HTTPAction, PlanAction


class ActionParseError(ValueError):
    """Raised when an LLM completion cannot be parsed into a valid AgentAction."""

    def __init__(self, message: str, raw_text: str):
        super().__init__(message)
        self.raw_text = raw_text


_action_adapter: TypeAdapter[AgentAction] = TypeAdapter(AgentAction)


def extract_json_block(text: str) -> str:
    """Extract a JSON substring from a text response that may contain markdown or surrounding text."""
    stripped = text.strip()

    # 1. Check for fenced code blocks with optional json tag: ```json ... ``` or ``` ... ```
    fence_pattern = re.compile(r"```(?:json)?\s*([\s\S]*?)\s*```", re.IGNORECASE)
    matches = fence_pattern.findall(stripped)
    if matches:
        # Prefer the first block that looks like a JSON object with matching braces
        for block in matches:
            block_stripped = block.strip()
            if block_stripped.startswith("{") and block_stripped.endswith("}"):
                return block_stripped
        # Next, prefer any block containing an opening brace
        for block in matches:
            block_stripped = block.strip()
            if "{" in block_stripped:
                return block_stripped
        # Fallback to the first code block
        return matches[0].strip()

    # 2. Check if the whole string is JSON
    if stripped.startswith("{") and stripped.endswith("}"):
        return stripped

    # 3. Locate the first '{' and the last '}' in the text
    first_brace = stripped.find("{")
    last_brace = stripped.rfind("}")
    if first_brace != -1 and last_brace != -1 and last_brace > first_brace:
        return stripped[first_brace : last_brace + 1]

    # 4. If there's an opening brace without a closing brace, return from '{' to end so json.loads diagnoses it
    if first_brace != -1:
        return stripped[first_brace:]

    raise ActionParseError("No JSON object found in response", raw_text=text)


def parse_action(raw_response: str) -> AgentAction:
    """Parse raw LLM response text into a validated AgentAction instance."""
    if not raw_response or not raw_response.strip():
        raise ActionParseError("Empty response received from LLM", raw_text=raw_response)

    json_str = extract_json_block(raw_response)

    # Clean trailing commas in objects and arrays before json.loads (common LLM generation issue)
    cleaned_json_str = re.sub(r",\s*([}\]])", r"\1", json_str)

    try:
        data: Any = json.loads(cleaned_json_str)
    except json.JSONDecodeError as exc:
        raise ActionParseError(f"Malformed JSON: {exc}", raw_text=raw_response) from exc

    if not isinstance(data, dict):
        raise ActionParseError("Extracted JSON is not a dictionary object", raw_text=raw_response)

    action_type = data.get("action_type")
    if not action_type:
        raise ActionParseError("Missing 'action_type' field in JSON", raw_text=raw_response)

    try:
        return _action_adapter.validate_python(data)
    except ValidationError as exc:
        raise ActionParseError(
            f"Validation failed for action_type='{action_type}': {exc.errors()}",
            raw_text=raw_response,
        ) from exc
