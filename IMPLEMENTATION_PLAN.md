# Implementation Plan: Application-Layer MTD vs. Autonomous LLM SQLi Agent

## Overview
This plan outlines the staged implementation of the custom PentestGPT-inspired autonomous LLM agent, its mock-tested validation, controlled testbed integration, unified experiment harness, availability benchmarking, and experimental evaluation against application-layer schema MTD.

---

## Stage Breakdown

### Phase 0: Repository Audit & Planning (COMPLETED)
- **Goal**: Audit existing codebase, identify bugs/blockers, document architecture decisions, and present prioritized implementation plan.
- **Deliverables**: `PROJECT_STATUS.md`, `IMPLEMENTATION_PLAN.md`, `DECISIONS.md`.

### Phase 1: Core Agent Architecture Modules (COMPLETED)
- **Goal**: Complete modular implementation of the agent foundation in `attacker/agent/`.
- **Files Modified / Created**:
  - `attacker/agent/config.py`: Fixed `REPO_ROOT` path resolution; eliminated `pydantic-settings`; implemented stdlib `.env` parser; enforced strict `TargetScope`.
  - `.env.example`: Configurable `LLM_MODEL=gemini-1.5-flash` with usage documentation.
  - `attacker/agent/action.py`: Pydantic models for structured agent actions (`HTTPAction`, `PlanAction`, `FinishAction`).
  - `attacker/agent/parser.py`: Robust response parsing extracting JSON blocks from markdown fences and validating schemas.
  - `attacker/agent/provider.py`: `LLMProvider` abstract base class, `GeminiProvider` with exponential backoff, and `MockLLMProvider` for unit testing.
  - `attacker/agent/http_client.py`: Safe `TargetHTTPClient` enforcing scope allowlist, relative path resolution, CSRF extraction via stdlib `html.parser`, and secret redaction.
  - `attacker/agent/memory.py`: Persistent PentestGPT task tree, observation history, stale-schema indicator tracking, and clean cross-run reset.
  - `attacker/agent/budget.py`: Multi-dimensional budget tracker enforcing iteration, request, input token, and execution time limits.
  - `attacker/agent/prompt.py`: Compact system instruction (~500 tokens) and dynamic iteration prompt formatting (< 2,000 tokens).
  - `attacker/agent/orchestrator.py`: Autonomous agent execution loop with error recovery and full `RunResult` telemetry.
  - `attacker/agent/main.py`: CLI entry point supporting `--mock` offline simulation and `--model` overrides.

### Phase 2: Unit Testing Verification & Edge Case Expansion (COMPLETED)
- **Goal**: Formalize unit testing suite, test edge cases across all modules, and achieve high code coverage.
- **Test Suites (65 tests, 100% pass rate, 92% coverage)**:
  - Scope traversal protection (`%2e%2e`, `\..\`), redirect landing and intermediate checks, case-insensitive CSRF extraction, trailing comma JSON resilience, deep task-tree persistence, large history context truncation, and multi-dimensional budget exhaustion.

### Phase 3: Provider Verification & Setup Guidance (COMPLETED)
- **Goal**: Verify Google Gen AI SDK package availability, document API-key configuration, and prepare provider for live tests.
- **Deliverables & Verification**:
  - Installed official `google-genai` SDK v3.1.0 inside isolated project virtual environment (`.venv`).
  - Verified local `genai.Client` initialization without network calls.
  - Added real SDK mock integration test (`test_gemini_provider_with_real_sdk`) verifying prompt, completion, and token telemetry.
  - Total unit tests: **71 passed** in `.venv` with 100% pass rate.
  - Verified official supported Gemini API models from Google documentation (`gemini-1.5-flash`, `gemini-2.0-flash`, `gemini-2.5-flash`, `gemini-3.8-flash`, etc.).
  - Documented secure `GEMINI_API_KEY` configuration protocol.

### Phase 4: Unified Experiment Harness Implementation (COMPLETED - Pipeline Validated)
- **Goal**: Orchestrate scripted, autonomous agent, and reference control conditions.
- **Deliverable**: `attacker/run_experiments.py`.
- **Supported Conditions**:
  1. `baseline`: Scripted attacker against canonical schema.
  2. `schema_mtd_stale_name`: Scripted attacker against shuffled schema using literal `users`.
  3. `schema_mtd_oracle_rediscovery`: Scripted attacker with local status oracle.
  4. `llm_baseline`: Autonomous LLM attacker against canonical schema.
  5. `llm_schema_mtd`: Autonomous LLM attacker against shuffled schema without oracle.
  6. `detector_blocking`: Bounded control modeling WAF/detector blockage (HTTP 403).
  7. `static_deception`: Bounded control modeling CHeaT decoy schema trap.
  8. `dialect_mutation`: Bounded control modeling database dialect syntax variation.
- **Features**: Supports `--mock-env` and `--mock` for offline testing; writes structured trial JSONs to `results/raw/trial_*.json` and run records to `results/raw/experiment_run_*.json`.

### Phase 5: Availability & Performance Measurement Harness (COMPLETED - Pipeline Validated)
- **Goal**: Measure benign application availability and latency across MTD lifecycle.
- **Deliverable**: `attacker/measure_availability.py`.
- **Features**:
  - Probes benign DVWA login and SQL query endpoint (`/vulnerabilities/sqli/?id=2&Submit=Submit`).
  - Measures availability rate, mean/median/p95 latency, throughput (req/s), mutation duration (shuffle overhead and restore overhead), and mutation-induced errors.
  - Confirms legitimate queries return Gordon Brown seamlessly under active schema mutation.

### Phase 6: Experiment Logging & Statistical Analysis (COMPLETED)
- **Goal**: Automatically summarize all empirical trial data from `results/raw/`.
- **Deliverable**: `attacker/summarize_results.py`.
- **Outputs**:
  - `results/analysis/results_summary.md`: Research markdown table partitioning empirical testbed data from mock validation runs.
  - `results/analysis/experiment_summary.csv`: Machine-readable results CSV with explicit `execution_mode` column.
  - `results/analysis/experiment_comparison.png`: Dual-panel comparison chart.

### Phase 7: Final Documentation & Presentation Deliverables (COMPLETED)
- **Goal**: Produce definitive research handoff document and presentation materials.
- **Deliverables**:
  - `docs/research-handoff.md`: 12-section research report, system architecture, empirical results, limitations, reproduction commands, and 15-minute presentation outline.
  - Updated `README.md`, `PROJECT_STATUS.md`, `IMPLEMENTATION_PLAN.md`, `DECISIONS.md`.

### Phase 8: Live Autonomous Attacker Experiments (PENDING AUTHORIZATION)
- **Prerequisites**: Explicit user authorization, active Docker testbed (`mtd-testbed`), and live API key (`GEMINI_API_KEY`).
- **Goal**: Execute live multi-trial autonomous LLM runs and live availability benchmarks.
