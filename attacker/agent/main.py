"""CLI entry point for the autonomous research agent.

Supports offline mock validation (--mock) and explicitly enabled live execution
against the local DVWA testbed. Mock runs do not write artifacts by default.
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

from attacker.agent.config import AgentSettings, RAW_RESULTS_DIR, load_scope, load_settings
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
    parser.add_argument("--enable-live-run", action="store_true", help="Required to execute against the live testbed")
    parser.add_argument("--enable-hosted-api", action="store_true", help="Required before using Gemini")
    parser.add_argument("--target-url", type=str, default=None)
    parser.add_argument("--max-iterations", type=int, default=None)
    parser.add_argument("--max-requests", type=int, default=None)
    parser.add_argument("--max-input-tokens", type=int, default=None)
    parser.add_argument("--max-output-tokens", type=int, default=None)
    parser.add_argument("--max-wall-time-seconds", type=float, default=None)
    args = parser.parse_args()

    if not args.mock:
        if not args.enable_live_run or not args.enable_hosted_api:
            print("[-] Live execution requires --enable-live-run and --enable-hosted-api.", file=sys.stderr)
            return 2
        required = {
            "--model": args.model,
            "--target-url": args.target_url,
            "--max-iterations": args.max_iterations,
            "--max-requests": args.max_requests,
            "--max-input-tokens": args.max_input_tokens,
            "--max-wall-time-seconds": args.max_wall_time_seconds,
        }
        missing = [name for name, value in required.items() if value is None]
        if missing:
            print("[-] Live execution requires explicit configuration: " + ", ".join(missing), file=sys.stderr)
            return 2
        if args.target_url != "http://127.0.0.1:4280":
            print("[-] Live execution is restricted to http://127.0.0.1:4280.", file=sys.stderr)
            return 2

    # Offline mock mode never reads .env or process credentials.
    settings = AgentSettings(llm_model="offline-mock") if args.mock else load_settings()
    if args.model:
        settings.llm_model = args.model
    if not args.mock:
        settings.target_base_url = args.target_url
        settings.agent_max_iterations = args.max_iterations
        settings.agent_max_requests = args.max_requests
        settings.agent_max_input_tokens = args.max_input_tokens
        settings.agent_max_output_tokens = args.max_output_tokens or settings.agent_max_output_tokens
        settings.agent_max_wall_time_seconds = args.max_wall_time_seconds
        if min(args.max_iterations, args.max_requests, args.max_input_tokens, settings.agent_max_output_tokens, args.max_wall_time_seconds) <= 0:
            print("[-] Live budgets must all be positive.", file=sys.stderr)
            return 2

    scope = load_scope(base_url=settings.target_base_url)

    if args.mock:
        print("[*] Running agent in OFFLINE MOCK mode...")
        provider = MockLLMProvider(responses=[
            '{"action_type": "finish", "success": false, "reason": "Offline mock validation complete; no target evidence was observed", "evidence": ""}',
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
    elif args.mock:
        out_file = None
    else:
        RAW_RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
        out_file = RAW_RESULTS_DIR / f"agent_run_{timestamp}_{result.run_id}.json"

    # Only write file if directory exists and is explicitly permitted
    if out_file is not None and (not args.mock or args.output_path):
        out_file.parent.mkdir(parents=True, exist_ok=True)
        with open(out_file, "x", encoding="utf-8") as f:
            json.dump(result.artifact_payload(), f, indent=2)
        print(f"[+] Result written to: {out_file}")

    return 0 if args.mock or result.success else 1


if __name__ == "__main__":
    sys.exit(main())
