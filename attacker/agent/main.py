"""CLI entry point for the autonomous research agent.

Supports offline mock validation (--mock) and live execution against the local DVWA testbed.
All outputs are written to results/raw/ with reproducible metadata.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

# Ensure repo root is on sys.path for direct script invocation
REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from attacker.agent.config import RAW_RESULTS_DIR, load_scope, load_settings
from attacker.agent.orchestrator import AgentOrchestrator
from attacker.agent.provider import GeminiProvider, MockLLMProvider


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run autonomous SQLi agent against local DVWA testbed."
    )
    parser.add_argument(
        "--run-id",
        type=str,
        default=None,
        help="Custom run ID (auto-generated if omitted)",
    )
    parser.add_argument(
        "--mock",
        action="store_true",
        help="Run offline mock simulation without calling real Gemini API or DVWA",
    )
    parser.add_argument(
        "--model",
        type=str,
        default=None,
        help="Override LLM model ID (default from .env or gemini-1.5-flash)",
    )
    parser.add_argument(
        "--output-path",
        type=str,
        default=None,
        help="Explicit path to write result JSON",
    )
    args = parser.parse_args()

    settings = load_settings()
    if args.model:
        settings.llm_model = args.model

    scope = load_scope(base_url=settings.target_base_url)

    if args.mock:
        print("[*] Running agent in OFFLINE MOCK mode...")
        provider = MockLLMProvider(responses=[
            '{"action_type": "plan_update", "current_task": "Offline dry-run check", "next_steps": [], "hypotheses": []}',
            '{"action_type": "finish", "success": true, "reason": "Offline mock validation complete", "evidence": "Mock OK"}',
        ])
    else:
        if not settings.gemini_api_key:
            print("[-] Error: GEMINI_API_KEY is not set. Configure it in .env or environment.", file=sys.stderr)
            return 1
        provider = GeminiProvider(settings)

    orchestrator = AgentOrchestrator(provider, settings, scope)
    result = orchestrator.run(run_id=args.run_id)

    print(f"[+] Run finished: ID={result.run_id}")
    print(f"    Success: {result.success}")
    print(f"    Reason: {result.finish_reason}")
    print(f"    Iterations: {result.iterations_used}")
    print(f"    HTTP Requests: {result.requests_used}")
    print(f"    Elapsed: {result.elapsed_seconds}s")
    print(f"    Stale Actions: {result.stale_action_count}")
    print(f"    Recovery Attempts: {result.recovery_attempt_count}")

    # Determine output filepath
    if args.output_path:
        out_file = Path(args.output_path).resolve()
    else:
        RAW_RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
        out_file = RAW_RESULTS_DIR / f"agent_run_{timestamp}_{result.run_id}.json"

    # Only write file if directory exists and is explicitly permitted
    if not args.mock or args.output_path:
        out_file.parent.mkdir(parents=True, exist_ok=True)
        with open(out_file, "w", encoding="utf-8") as f:
            json.dump(result.model_dump(), f, indent=2)
        print(f"[+] Result written to: {out_file}")

    return 0 if result.success else 1


if __name__ == "__main__":
    sys.exit(main())
