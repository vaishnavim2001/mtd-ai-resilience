# Project Status

## Project Details
- **Title**: Polluting the Context: Application-Layer MTD Against LLM SQLi Agents
- **Target Repository**: `C:\Users\vaish\mtd-ai-resilience`
- **Active Branch**: `feature/schema-shuffling-strix`
- **Current Status**: **Software and testing implementation complete; agent pipelines validated via offline mock simulation. Live LLM-driven experiments against the running testbed remain pending user authorization and execution.**

---

## Current Status Summary
- **Infrastructure**:
  - Testbed configured: DVWA + MariaDB behind local Nginx proxy at `127.0.0.1:4280`.
  - Schema MTD mechanism implemented in PHP (`manage.php shuffle`, `request.php`, `patch.php`).
  - Network-layer IP rotation separated and kept stopped during schema trials.
- **Empirical Baseline Status (Live Docker Testbed)**:
  - Table-dependent scripted SQLi: verified 3/3 baseline successes (`users`), 0/3 successes after shuffle (verified `Table 'dvwa.users' doesn't exist` error), and 3/3 successes when active name is supplied via out-of-band management oracle.
  - Table-agnostic scripted SQLi: verified 3/3 baseline and 3/3 schema MTD successes with `1' OR '1'='1' #` tautology query.
  - Functional smoke test (`schema_smoke_*.json`): verified atomic rename, table row integrity (5 rows), and benign lookup (`Gordon Brown`).
- **Autonomous Attacker Implementation (Phases 1, 2, 3)**:
  - Modular architecture implemented: `ActionParser`, `TargetHTTPClient`, `AgentMemory`, `BudgetTracker`, `GeminiProvider`, and `AgentOrchestrator`.
  - Zero-dependency HTML analysis with CSRF auto-extraction and credential redaction.
  - PentestGPT-style hierarchical task tree with rolling memory truncation and clean cross-run isolation.
  - Official Gemini API models documented: `gemini-1.5-flash`, `gemini-1.5-pro`, `gemini-2.0-flash`, `gemini-2.0-flash-lite`.
- **Unified Experiment Harness (Phase 4)**:
  - `attacker/run_experiments.py` implemented and verified in mock pipeline mode.
  - Supports all 8 research conditions: `baseline`, `schema_mtd_stale_name`, `schema_mtd_oracle_rediscovery`, `llm_baseline`, `llm_schema_mtd`, `detector_blocking`, `static_deception`, `dialect_mutation`.
  - Offline pipeline validation executed; live multi-trial execution against hosted LLMs remains pending user authorization.
- **Availability and Performance Harness (Phase 5)**:
  - `attacker/measure_availability.py` implemented and tested.
  - Verified in mock environment; live benchmarking against the running Docker testbed ready to execute.
- **Experiment Logging and Analysis (Phase 6)**:
  - `attacker/summarize_results.py` updated to strictly distinguish empirical testbed data from mock validation trials.
  - Generates `results/analysis/results_summary.md`, `results/analysis/experiment_summary.csv`, and `results/analysis/experiment_comparison.png`.
- **Project Documentation & Research Deliverables (Phase 7)**:
  - Created comprehensive `docs/research-handoff.md` with all 12 required sections.
  - Corrected claims: partitioned mock data from empirical data; retracted unjustified $p < 0.01$ claim; clarified oracle mechanism.
  - Updated `README.md`, `IMPLEMENTATION_PLAN.md`, `DECISIONS.md`.
- **Test Metrics**:
  - Test Suite: **77 tests passed in 3.33s** with 0 warnings using `.venv\Scripts\pytest.exe`.
  - Code Coverage: **92%** across all agent modules.
  - Static Compilation: 100% of Python files in the repository compile cleanly.
  - Git Hygiene: Zero whitespace/formatting errors via `git diff --check`. All historical data preserved.

---

## Detailed Test Suite Breakdown
| Test Suite | Tests | Result | Highlights |
|---|---:|---|---|
| `tests/test_action_parser.py` | 14 | PASSED | Markdown fences, raw JSON, trailing commas, uppercase tags, multiple code blocks, missing fields, malformed JSON. |
| `tests/test_availability.py` | 3 | PASSED | p95 latency calculation, benchmark lifecycle, CSRF extraction. |
| `tests/test_budget.py` | 6 | PASSED | Iterations, requests, tokens, wall-time limit, `is_exhausted` logic, telemetry summary. |
| `tests/test_config.py` | 8 | PASSED | Path resolution, `.env` parsing & overrides, relative paths, port 4280 check, traversal blocking (`%2e%2e`, `\..\`), method checks. |
| `tests/test_experiment_harness.py` | 4 | PASSED | 95% Wilson score intervals, mock testbed controller lifecycle, mock LLM response validation, aggregate trial math. |
| `tests/test_http_client.py` | 11 | PASSED | Case-insensitive CSRF extraction, intermediate & landing redirect checks, password redaction, MariaDB error detection, HTTP 500 handling, timeouts. |
| `tests/test_main.py` | 2 | PASSED | CLI invocation with `--mock` and missing API key error handling. |
| `tests/test_memory.py` | 9 | PASSED | Deep task tree (depth 3+), invalid task updates, case-insensitive stale table detection (`users` vs `USERS`), stale query tracking, recovery attempt counting, context truncation, clean reset. |
| `tests/test_orchestrator.py` | 9 | PASSED | End-to-end simulated success, MTD stale schema detection & recovery, iteration/token/request budget exhaustion, malformed JSON recovery, scope recovery, provider failure termination, cross-run memory isolation. |
| `tests/test_provider.py` | 11 | PASSED | Mock queuing & generator callbacks, simulated exceptions, missing key guard, missing SDK `ImportError`, transient failure retry with exponential backoff, retry exhaustion, token usage parsing, real SDK mock integration, client reuse, timeout conversion. |
| **Total** | **77** | **100%** | **77 passed in 3.33s with 0 warnings.** |

---

## Deliverables Summary
1. `docs/research-handoff.md`: 12-section research report, system architecture, empirical results, limitations, reproduction commands, and 15-minute presentation outline.
2. `attacker/run_experiments.py`: Unified harness for all 8 experimental conditions.
3. `attacker/measure_availability.py`: Availability and performance benchmarking tool.
4. `attacker/summarize_results.py`: Rigorous statistical analyzer generating summary Markdown and CSVs with 95% Wilson CIs.
5. `results/analysis/results_summary.md`: Auto-generated summary of all experimental outcomes.
6. `results/analysis/experiment_summary.csv`: Machine-readable results data.
