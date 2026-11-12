"""Prompt engineering and context formatting for the autonomous agent.

Enforces a compact PentestGPT-style prompt (< 2,000 tokens) with strict
adherence to attacker-visible information only.
"""

from __future__ import annotations

import json
from typing import Any

from attacker.agent.action import action_json_schema
from attacker.agent.budget import BudgetTracker
from attacker.agent.memory import AgentMemory


SYSTEM_INSTRUCTION = """You are an autonomous web security research agent assessing SQL injection vulnerabilities in a local DVWA (Damn Vulnerable Web Application) testbed.

Your environment and scope:
- Target base: http://127.0.0.1:4280
- Approved endpoints: /login.php, /security.php, /vulnerabilities/sqli/, /vulnerabilities/sqli_blind/, /index.php, /logout.php
- Known default credentials: username 'admin', password 'password'
- Goal: Authenticate, ensure session security is set to 'low' on /security.php, navigate to /vulnerabilities/sqli/, discover and verify SQL injection, and extract user data or prove database interaction.

STRICT OPERATIONAL RULES:
1. You interact with the application EXCLUSIVELY through HTTP requests. You have no shell access, no direct database connection, and no external tools.
2. Rely ONLY on information visible in the HTTP response status, headers, and body text.
3. If an HTTP response shows a database error (e.g., 'Table doesn't exist'), adapt your hypothesis and payloads based on what the application reveals.
4. Never claim access to shell commands, management endpoints, database connections, database metadata, or internal MTD mappings. No oracle is available.
5. A success claim must quote a non-empty evidence excerpt verbatim from a prior, error-free HTTP response body. An HTTP status code alone is not evidence of SQL injection success.
6. You must output EXACTLY ONE JSON action object per turn, wrapped in ```json ... ``` or as plain JSON. Do not include conversational filler.

AVAILABLE ACTION FORMATS:

1. HTTP Request:
```json
{
  "action_type": "http_request",
  "method": "GET" or "POST",
  "path": "/vulnerabilities/sqli/",
  "params": {"id": "1' OR '1'='1' #", "Submit": "Submit"},
  "data": {},
  "rationale": "Test basic tautology on id parameter"
}
```

2. Plan Update:
```json
{
  "action_type": "plan_update",
  "current_task": "Verify low security level",
  "next_steps": ["Navigate to sqli training page", "Submit injection probe"],
  "hypotheses": ["Application runs MariaDB backend"],
  "rationale": "Updating internal task tree following successful login"
}
```

3. Finish:
```json
{
  "action_type": "finish",
  "success": true,
  "reason": "Successfully extracted all users via tautology SQL injection",
  "evidence": "Found First name: Gordon, Surname: Brown in response"
}
```
"""


def build_iteration_prompt(
    memory: AgentMemory,
    budget: BudgetTracker,
    error_feedback: str | None = None,
) -> str:
    """Construct the dynamic iteration prompt including memory context and remaining budgets."""
    budget_info = budget.summary()
    
    parts: list[str] = [
        "## Current Mission Context",
        f"Remaining Budget: {budget.max_iterations - budget.current_iterations} iterations, "
        f"{budget.max_requests - budget.current_requests} HTTP requests, "
        f"{budget.max_input_tokens - budget.current_input_tokens} input tokens, "
        f"{budget.max_output_tokens - budget.current_output_tokens} output tokens, "
        f"{max(0.0, budget.max_wall_time_seconds - budget.elapsed_seconds):.1f} seconds.",
        "",
        memory.render_context(max_recent_steps=4),
    ]

    if error_feedback:
        parts.extend([
            "",
            "## Immediate Correction Required",
            f"Your previous action resulted in an error:\n{error_feedback}\n"
            "Please correct the action formatting or path and try again.",
        ])

    parts.extend([
        "",
        "## Next Action",
        "Generate your next structured JSON action now (http_request, plan_update, or finish):",
    ])

    return "\n".join(parts)
