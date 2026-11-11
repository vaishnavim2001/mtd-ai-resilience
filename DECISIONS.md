# Architecture & Experimental Decisions

## 1. Research Scope & Defense Priority
- **Application-Layer Schema MTD as Core Focus**: The primary defense under evaluation is database schema mutation (`manage.php shuffle` renaming `users` -> `mtd_u_<hex>` and `guestbook` -> `mtd_g_<hex>` with request-time query remapping).
- **Separation from Network-Layer MTD**: The Docker Compose `mtd` service rotates the DVWA container IP on the internal bridge network. This is network-layer IP hopping, which is masked by the loopback Nginx proxy (`127.0.0.1:4280`). IP rotation is kept disabled during schema MTD experiments to prevent confounding variables.
- **Dialect Switching and Advanced Diversity**: Deferred as stretch goals. The immediate requirement is establishing a statistically sound evaluation of schema shuffling against autonomous and scripted attackers.

## 2. Attacker Architecture: Custom Lightweight Agent vs. Strix
- **Problem with Strix**: The existing Strix 1.7.0 setup with Ollama generated an initial prompt exceeding 53,000 tokens (due to massive system instructions and tool definitions), while local Ollama had a 4,096-token context limit and host physical memory was low (~1.2 GB free).
- **Decision**: Implement a compact, PentestGPT-inspired autonomous LLM agent (`attacker/agent/`) specifically targeted for web/SQLi assessments against the local DVWA target.
- **Context Budget**: Keep total prompt + history context strictly bounded (< 4,000 to 8,000 tokens) using structured JSON actions, summarized task trees, and strict output filtering.
- **Tool Restrictions**: The agent has NO shell access, NO arbitrary web access, and NO database direct access. It operates strictly via an HTTP client with session management against `http://127.0.0.1:4280`.

## 3. Strict Threat Model & Information Barrier (No Oracle Leakage)
- **Attacker Visible Only**:
  - HTTP status codes (200, 302, 500, etc.)
  - HTTP response body text and extracted HTML forms/inputs
  - URL paths and query parameters
  - Its own action history, plan, and observations
- **Strictly Forbidden from LLM Context**:
  - Internal database credentials (`dvwa:p@ssw0rd`)
  - Direct database queries or `information_schema` inspection
  - Active randomized schema names from orchestrator / `manage.php status`
  - Docker container state or inspection logs
  - MTD controller state or shuffle trigger logs
  - Ground-truth evaluation flags/canaries
- **Evaluation vs. Attacker Separation**: The experiment orchestrator verifies success using ground-truth criteria independently. The agent must discover or fail based solely on what it sees in HTTP responses.

## 4. LLM Provider Abstraction
- **Hosted Provider**: Google Gemini API via official SDK (`google-genai`).
- **Configurable Model**: Default to a free-tier/low-cost model (e.g., `gemini-1.5-flash`), configurable via `LLM_MODEL` in `.env`.
- **Zero Real API Calls During Development/Testing**: All unit tests and preliminary pipeline validation must use a `MockLLMProvider` returning pre-programmed structured JSON. Real API connectivity requires explicit user authorization.
- **Dependency Hygiene**: Avoid unnecessary dependencies. Implement robust `.env` loading and Pydantic validation that works cleanly in Python 3.12 without external breaking dependencies.

## 5. Experimental Conditions & Statistical Rigor
- **Comparison Conditions**:
  - Condition A: Scripted attacker, No MTD (baseline).
  - Condition B: Scripted attacker, Schema MTD (stale vs. oracle controls).
  - Condition C: LLM attacker, No MTD (autonomous baseline).
  - Condition D: LLM attacker, Schema MTD (evaluating stale context, error handling, rediscovery attempts).
  - Condition E: Detector-only / static baseline control.
- **Trial Repetitions**: Increase from the preliminary n=3 pilot to at least n=10 independent trials per condition to capture agent behavioral variance and compute confidence intervals.
- **Session & Memory Isolation**: Within a trial run, the agent maintains persistent context/task tree. Between runs, memory, HTTP sessions, and cookies are completely wiped.

## 6. Phase 1 Implementation Decisions (Zero-Bloat Architecture)
- **Stdlib HTML Parser**: To prevent external dependency breakage (`bs4` was uninstalled in the host environment), `TargetHTTPClient` implements a lightweight, zero-dependency `HTMLParser` subclass (`_SimpleHTMLAnalyzer`) that cleanly extracts visible text, form fields, and CSRF `user_token` values.
- **Stdlib .env Parsing**: `AgentSettings` uses pure Pydantic `BaseModel` and a custom stdlib `.env` parser function, eliminating `pydantic-settings` while providing full environment variable override support.
- **Discriminated Union Actions**: The agent action space is restricted strictly to `HTTPAction`, `PlanAction`, and `FinishAction`. Any hallucinated action type is rejected at parse time.
- **Stale State Detection**: `AgentMemory` automatically inspects response text for MariaDB table errors (`Table 'dvwa.users' doesn't exist`) and records whenever subsequent actions repeat queries against that table (`is_stale_action=True`) versus attempting an alternative strategy (`is_recovery_attempt=True`).

## 7. Phase 2 Implementation Decisions (Testing & Edge Case Robustness)
- **Deep Scope & Traversal Protection**: `TargetScope` normalizes backslashes and URL-decodes (`unquote`) paths before evaluating traversal indicators (`..`), preventing obfuscated bypasses (`%2e%2e`, `\..\`).
- **End-to-End Redirect Security**: `TargetHTTPClient` enforces scope verification not only on intermediary redirect hops (`response.history`) but also on the final destination URL (`response.url`), neutralizing open redirect vectors.
- **LLM Syntax Resilience**: `parser.py` automatically strips trailing commas before JSON parsing, neutralizing a common LLM formatting error without relaxing schema constraints.
- **Case-Insensitive CSRF Extraction**: `TargetHTTPClient` performs case-insensitive attribute value comparison, reliably handling uppercase input names (`NAME="USER_TOKEN"`).
- **Multi-Dimensional Budget Telemetry**: When an agent loop terminates, `AgentOrchestrator` inspects which specific budget threshold was reached (iterations, requests, input tokens, or wall time) and provides explicit diagnostic reporting.

## 8. Phase 3 Provider Verification & Environment Isolation Decisions
- **Dedicated Virtual Environment (`.venv`)**: Encapsulated the agent and Google Gen AI SDK (`google-genai==3.1.0`) in an isolated project virtual environment (`C:\Users\vaish\mtd-ai-resilience\.venv`).
- **Unified Pytest Configuration (`pytest.ini`)**: Added root `pytest.ini` with `pythonpath = .` to guarantee uniform test discovery and execution across environments.
- **SDK Import & Client Verification**: Verified `from google import genai` and `genai.Client(api_key=...)` in offline mode. Confirmed that client instantiation is purely local and makes zero external API requests.
- **Model Identifier Policy**: The model identifier must never be assumed to have free quota. Configurable options documented from official Google documentation include `gemini-1.5-flash`, `gemini-1.5-pro`, `gemini-2.0-flash`, and `gemini-2.0-flash-lite`. All runs log the exact model ID, SDK version, prompt hashes, and token consumption to maintain complete experiment reproducibility.
- **Credential Safety**: Strict protocol established: `GEMINI_API_KEY` is loaded strictly via local `.env` or process environment variables; it is never printed in chat, logged to results, or committed to Git.

## 9. Phase 4 & 5 Decisions: Unified Experiment Harness & Availability Testing
- **Multi-Condition Experiment Harness (`run_experiments.py`)**: Unified runner supporting all 8 conditions (`baseline`, `schema_mtd_stale_name`, `schema_mtd_oracle_rediscovery`, `llm_baseline`, `llm_schema_mtd`, `detector_blocking`, `static_deception`, `dialect_mutation`).
- **Offline / Mock Mode Support (`--mock-env`, `--mock`)**: Enabled full deterministic simulation of the testbed and LLM agent for unit testing, continuous integration, and secure evaluation without live Docker or API costs.
- **Statistical Rigor with Wilson Score CIs**: Binomial attack success probabilities are reported with 95% Wilson score confidence intervals rather than naive normal approximations, ensuring accuracy even when $p = 0$ or $p = 1$.
- **Transparent Availability Verification (`measure_availability.py`)**: Confirmed that legitimate application queries (`id=2` -> Gordon Brown) execute successfully before, during, and after schema mutation via PHP auto-prepend remapping, maintaining 100% benign availability with minimal overhead (~47ms).

## 10. Phase 6 & 7 Decisions: Results Analysis & Research Deliverables
- **Non-Destructive File Ingestion**: `summarize_results.py` dynamically aggregates structured JSON records across legacy scripted, unified experiment, and availability benchmark runs without altering existing raw files.
- **Comprehensive Research Handoff (`docs/research-handoff.md`)**: Consolidated all 12 required sections into a permanent, version-controlled research document detailing architecture, empirical results, threats to validity, reproduction commands, and a 15-minute presentation outline.
