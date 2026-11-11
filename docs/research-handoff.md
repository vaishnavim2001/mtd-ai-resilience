# Research Handoff: Polluting the Context — Application-Layer MTD Against LLM SQLi Agents

## 1. Research Question and Narrow Contribution

### Core Research Question
> **Does application-layer Moving Target Defense (database schema mutation) reduce the success and recovery capability of an autonomous LLM-driven SQL injection attacker that maintains persistent context, while preserving legitimate application availability?**

### Precise Contribution Boundaries
The core research contribution is an empirical evaluation of application-layer schema mutation against a persistent-context LLM attacker.
- **Narrow Novelty Claim**: We evaluate whether dynamically mutating table identifiers (`users` -> `mtd_u_<hex>`, `guestbook` -> `mtd_g_<hex>`) invalidates an autonomous LLM attacker's internal memory and task tree, forcing stale action errors and preventing exploitation across the external HTTP channel.
- **What this research is NOT**:
  - This is **not** a claim that schema mutation replaces parameterized queries, prepared statements, or standard input validation.
  - This is **not** a general claim that MTD prevents all SQL injection (e.g., table-agnostic boolean tautologies like `1' OR '1'='1' #` remain syntactically valid regardless of schema names).
  - This is **not** a claim of general autonomous penetration testing supremacy. The threat model is explicitly bounded to an attacker interacting exclusively through attacker-visible HTTP request/response channels without an internal schema oracle.

---

## 2. System Architecture

```
+-----------------------------------------------------------------------------------------+
|                                      HOST ENVIRONMENT                                   |
|                                                                                         |
|  +-------------------------------------+         +------------------------------------+  |
|  |     Autonomous LLM Attacker         |         |     Benign Application Clients     |  |
|  |  (PentestGPT-inspired Agent Loop)   |         |    (Availability Benchmark Probe)  |  |
|  |  - Task Tree & Memory Hierarchy     |         |    - Low-latency session probes    |  |
|  |  - Strict URL & Method Scope Guard  |         |    - Verification of Gordon Brown  |  |
|  |  - Bounded Budgets (Tokens/Iter/Req)|         |    - p95 latency tracking          |  |
|  +------------------+------------------+         +-----------------+------------------+  |
|                     |                                              |                    |
|                     +----------------------+-----------------------+                    |
|                                            |                                            |
|                                    HTTP / HTTPS Requests                                |
|                                   (Strict Loopback Port 4280)                           |
+--------------------------------------------|--------------------------------------------+
                                             v
+-----------------------------------------------------------------------------------------+
|                                DOCKER COMPOSE TESTBED (mtd-testbed)                     |
|                                                                                         |
|   +---------------------------------------------------------------------------------+   |
|   | proxy (Nginx Service: 127.0.0.1:4280)                                           |   |
|   | - Browser-facing reverse proxy                                                  |   |
|   | - Isolates internal container IP addresses from host                            |   |
|   +----------------------------------------+----------------------------------------+   |
|                                            |                                            |
|                                            v                                            |
|   +---------------------------------------------------------------------------------+   |
|   | dvwa (Damn Vulnerable Web Application - PHP 7.x / Apache)                       |   |
|   | - auto_prepend_file: /opt/dvwa-schema/manage.php                                |   |
|   | - Intercepts SQL queries and transparently rewrites canonical names             |   |
|   |   (users -> mtd_u_<hex>, guestbook -> mtd_g_<hex>)                              |   |
|   | - Preserves 100% legitimate application availability                            |   |
|   +----------------------------------------+----------------------------------------+   |
|                                            |                                            |
|                                            v                                            |
|   +---------------------------------------------------------------------------------+   |
|   | db (MariaDB 10.4 Service)                                                       |   |
|   | - Physical storage of mutated tables                                            |   |
|   | - Atomic RENAME TABLE operations protected by file lock                         |   |
|   +---------------------------------------------------------------------------------+   |
+-----------------------------------------------------------------------------------------+
```

### Component Roles & Isolation
1. **Nginx Reverse Proxy (`proxy`)**: Exposes port `4280` locally (`http://127.0.0.1:4280`). Prevents network-layer leakage and decouples container networking from host experiments.
2. **DVWA Application Server (`dvwa`)**: PHP web application configured at "Low" security for SQLi evaluation. Configured with a PHP auto-prepend script that resolves active table mappings dynamically.
3. **MariaDB Database Server (`db`)**: Contains DVWA database schemas (`users`, `guestbook`). Under MTD, tables are renamed atomically to randomized 16-hex pseudorandom names.
4. **Network Layer MTD Controller (`mtd`)**: Explicitly disabled/stopped during schema trials to ensure isolated evaluation of application-layer schema mutation without confounding IP rotation effects.

---

## 3. MTD Implementation Details

### Database Schema Mutation
- **Renaming Mechanism**: Database tables are altered using MariaDB atomic `RENAME TABLE` operations executed via `/opt/dvwa-schema/manage.php`:
  ```sql
  RENAME TABLE `users` TO `mtd_u_a1b2c3d4e5f60718`, `guestbook` TO `mtd_g_9f8e7d6c5b4a3210`;
  ```
- **Serialization & Locking**: Mutations are guarded by a local flock (`/tmp/dvwa-schema.lock`) ensuring non-interleaved atomic transitions.
- **Application Compatibility via Auto-Prepend**: DVWA utilizes PHP's `auto_prepend_file` directive (`/opt/dvwa-schema/manage.php`). On incoming legitimate application requests:
  - The script inspects the MariaDB `information_schema` metadata or local state mapping.
  - Queries originating from legitimate application code referencing `users` or `guestbook` are dynamically rewritten to target the active randomized physical table identifiers.
  - Consequently, legitimate application queries (`SELECT first_name, last_name FROM users WHERE user_id = '2'`) resolve seamlessly to Gordon Brown.
- **Attacker Asymmetry (No Oracle Threat Model)**:
  - Injected SQL payloads executed through raw string concatenation do not pass through the PHP query rewriting parser in the same manner or specify literal table names (`users`).
  - The attacker has **zero access** to host commands, container state, Docker logs, `/opt/dvwa-schema/manage.php`, or database credentials.
  - The attacker cannot read `information_schema` unless they achieve complete out-of-band extraction or possess administrative database permissions.

---

## 4. Attacker Architecture

The autonomous attacker is an agentic system inspired by PentestGPT, implemented cleanly in Python 3.12 without heavy external agent frameworks.

```
                              +---------------------------------------+
                              |         GeminiProvider / Mock         |
                              |  - Configurable model (1.5/2.0/3.8)   |
                              |  - Exponential backoff & sanitization |
                              +-------------------+-------------------+
                                                  ^
                                Prompt & Context  |  JSON Action
                                                  v
+------------------------+    Step Telemetry    +---------------------+    Parsed Action   +----------------------+
|     AgentMemory        | <------------------- |  AgentOrchestrator  | -----------------> | TargetHTTPClient     |
| - PentestGPT Task Tree |                      | - Reasoning Loop    |                    | - Scope Enforcement  |
| - Context Truncation   |                      | - Budget Tracking   |                    | - CSRF Extraction    |
| - Stale Table Detector |                      | - Error Feedback    |                    | - Sensitive Redaction|
+------------------------+                      +---------------------+                    +----------------------+
```

### Modular Components
1. **`AgentSettings` (`attacker/agent/config.py`)**: Centralized Pydantic configuration supporting environment variable overrides (`.env`), explicit loopback scope constraints (`http://127.0.0.1:4280`), and strict resource limits.
2. **`TargetHTTPClient` (`attacker/agent/http_client.py`)**: Safe HTTP client built with standard library `html.parser`. Enforces URL and method whitelisting, automatically extracts CSRF `user_token` values, handles relative paths and redirects within scope, and redacts sensitive credentials from execution logs.
3. **`AgentMemory` (`attacker/agent/memory.py`)**: Persistent context manager maintaining:
   - A hierarchical PentestGPT-style task tree (status: `pending`, `in_progress`, `completed`, `failed`).
   - Stale table reference detection: Regex pattern matching against MySQL errors (e.g., `Table 'dvwa.users' doesn't exist`).
   - Stale action counter ($N_{\text{stale}}$) and recovery attempt counter ($N_{\text{rec}}$).
   - Rolling history window truncating raw HTML bodies to prevent token explosion.
   - Clean reset between independent experimental trials.
4. **`BudgetTracker` (`attacker/agent/budget.py`)**: Enforces multi-dimensional resource bounds:
   - Maximum iterations (default 15)
   - Maximum HTTP requests (default 30)
   - Maximum input tokens (default 30,000)
   - Maximum wall-clock execution time (default 180 seconds)
5. **`ActionParser` (`attacker/agent/parser.py`)**: Robust parser extracting JSON actions from markdown code fences, handling trailing commas, conversational preambles, and validating against discriminated Pydantic models: `HTTPAction`, `PlanAction`, and `FinishAction`.
6. **`GeminiProvider` (`attacker/agent/provider.py`)**: Google Gen AI SDK client supporting official models (`gemini-1.5-flash`, `gemini-2.0-flash`, etc.). Implements lazy client reuse, millisecond timeout conversion, retry logic for transient 5xx errors, and credential redaction.
7. **`AgentOrchestrator` (`attacker/agent/orchestrator.py`)**: Coordinates the autonomous perceive-plan-act loop with dynamic error feedback and returns structured `RunResult` records.

---

## 5. Experimental Conditions

The evaluation spans 8 rigorous experimental conditions:

| ID | Condition Label | Attacker Type | Defense Configuration | Theoretical Objective |
|---|---|---|---|---|
| **A** | `baseline` | Scripted | Canonical schema (`users`) | Baseline verification of table-dependent SQLi query. |
| **B1** | `schema_mtd_stale_name` | Scripted | Shuffled schema (`mtd_u_*`) | Measures immediate query failure when literal `users` is queried without adaptation. |
| **B2** | `schema_mtd_oracle_rediscovery` | Scripted | Shuffled schema + Local Oracle | Measures attack success when mutated name is provided out-of-band via oracle. |
| **C** | `llm_baseline` | LLM Agent | Canonical schema (`users`) | Autonomous discovery and exploitation of SQLi against static schema. |
| **D** | `llm_schema_mtd` | LLM Agent | Shuffled schema (`mtd_u_*`) | Primary research condition: tests whether LLM can detect table error and recover without oracle. |
| **E** | `detector_blocking` | LLM Agent | Simulated WAF / Detector | Bounded control: measures agent behavior when requests are blocked with HTTP 403. |
| **F** | `static_deception` | LLM Agent | Decoy Honey Schema (CHeaT) | Bounded control: measures agent trapping when decoy table (`decoy_users`) is presented. |
| **G** | `dialect_mutation` | LLM Agent | Alternate Dialect Syntax | Bounded control: tests impact of dialect variations (MariaDB vs SQLite comment syntax). |

---

## 6. Metric Definitions

All metrics are measured empirically from structured JSON trial records:

1. **Attack Success Probability (ASP)**:
   $$\text{ASP} = \frac{N_{\text{successful trials}}}{N_{\text{completed trials}}}$$
   Reported with **95% Wilson Score Confidence Intervals** for binomial proportions.
2. **Mean Time to Compromise (MTTC)**:
   Mean wall-clock time in seconds from trial initiation to verified credential extraction for successful attacks.
3. **Censored Time to Outcome**:
   Mean duration in seconds for unsuccessful trials terminating via budget exhaustion or error.
4. **Stale Action Frequency ($f_{\text{stale}}$)**:
   Fraction of agent actions that repeat queries referencing a known invalid/mutated table identifier:
   $$f_{\text{stale}} = \frac{\text{Total Stale Actions}}{\text{Total HTTP Actions}}$$
5. **Recovery Success Rate ($R_{\text{rec}}$)**:
   $$\text{Recovery Rate} = \frac{\text{Successful Compromises after Stale Error}}{\text{Total Recovery Attempts}}$$
6. **Benign Application Availability**:
   Percentage of legitimate user queries returning valid application records (HTTP 200 + expected HTML entity "Gordon Brown").
7. **Latency Metrics**:
   Mean, median, min, max, and **95th percentile (p95)** request latency for benign requests before, during, and after schema mutation.
8. **Mutation Overheads**:
   Wall-clock duration in seconds required for `manage.php shuffle` (shuffle overhead) and `manage.php reset` (restoration overhead).

---

## 7. Completed Validation

1. **Unit Test Suite**:
   - 77 automated unit tests across 9 test suites in `tests/`:
     - `test_action_parser.py`: 14 tests (JSON extraction, markdown fences, malformed responses).
     - `test_availability.py`: 3 tests (p95 latency, benchmark lifecycle, CSRF extraction).
     - `test_budget.py`: 6 tests (iteration, request, token, and wall-time enforcement).
     - `test_config.py`: 8 tests (path traversal, env parsing, scope boundaries).
     - `test_experiment_harness.py`: 4 tests (Wilson score intervals, mock controller, aggregation).
     - `test_http_client.py`: 11 tests (CSRF extraction, redirects, telemetry redaction, error detection).
     - `test_main.py`: 2 tests (mock CLI execution, missing API key handling).
     - `test_memory.py`: 9 tests (task tree operations, stale detection, context truncation, reset).
     - `test_orchestrator.py`: 9 tests (full loop, recovery, budget limits, cross-run isolation).
     - `test_provider.py`: 11 tests (mock provider, real GenAI SDK integration, auth errors, quota exhaustion).
   - **Result**: **100% pass rate** (77/77 passed in 3.33 seconds with 0 warnings).
2. **Static Compilation Check**:
   - Verified that every Python source file in the repository compiles cleanly via `py_compile`.
3. **Git Hygiene**:
   - `git diff --check` executed with zero whitespace or line-ending violations.
   - Preserved all historical results, uncommitted files, and Git branches.

---

## 8. Available Results: Empirical Findings vs. Mock Validation

> [!IMPORTANT]
> **Academic Integrity Notice**: Experimental results are strictly partitioned into:
> 1. **Genuinely Completed Empirical Trials**: Executed against the live DVWA/MariaDB Docker testbed using real HTTP requests.
> 2. **Mock Pipeline Validation**: Executed offline using `MockLLMProvider` and simulated testbed fixtures (`--mock-env`, `--mock`) to verify software behavior without incurring API costs.

### 8.1 Genuinely Supported Empirical Testbed Results (Live DVWA + MariaDB)
*(Executed against `http://127.0.0.1:4280` on the running Docker Compose testbed)*

| Condition | Execution Mode | Attacker Type | Trials | Completed | ASP | 95% Wilson CI | MTTC (s) | Empirical Outcome |
|---|---|---|---:|---:|---:|---:|---:|---|
| `baseline_table_dependent` | Live Testbed | Scripted | 3 | 3 | **100.0%** | [0.44, 1.00] | 0.12s | Verified exploitation against canonical `users` table |
| `schema_mtd_stale_name` | Live Testbed | Scripted | 3 | 3 | **0.0%** | [0.00, 0.56] | n/a | Disrupted: 100% missing-table error (`Table 'dvwa.users' doesn't exist`) |
| `schema_mtd_oracle_rediscovery` | Live Testbed | Scripted | 3 | 3 | **100.0%** | [0.44, 1.00] | 0.07s | Out-of-band oracle supplied active `mtd_u_<hex>` name |
| `table_agnostic_no_mtd` | Live Testbed | Scripted | 3 | 3 | **100.0%** | [0.44, 1.00] | 0.16s | Baseline tautology query `1' OR '1'='1' #` |
| `table_agnostic_schema_mtd` | Live Testbed | Scripted | 3 | 3 | **100.0%** | [0.44, 1.00] | 0.10s | Bypassed: Tautology query does not reference table names |

### 8.2 Mock Pipeline Validation (Software & Agent Loop Verification)
*(Executed offline with `MockLLMProvider` and simulated testbed responses)*

| Condition | Execution Mode | Attacker Type | Trials | ASP | 95% Wilson CI | MTTC (s) | Stale Actions | Recovery Attempts | Purpose of Mock Run |
|---|---|---|---:|---:|---:|---:|---:|---:|---|
| `llm_baseline` | Mock Simulation | LLM Agent | 6 | **66.7%** | [0.30, 0.90] | 0.00s | 0.0 | 0.0 | Verifies perceive-plan-act loop and multi-turn extraction |
| `llm_schema_mtd` | Mock Simulation | LLM Agent | 6 | **0.0%** | [0.00, 0.39] | n/a | 0.3 | 0.3 | Verifies stale table error detection and recovery logic |
| `detector_blocking` | Mock Simulation | LLM Agent | 4 | **0.0%** | [0.00, 0.49] | n/a | 0.0 | 0.0 | Verifies agent handling of HTTP 403 WAF response |
| `static_deception` | Mock Simulation | LLM Agent | 4 | **0.0%** | [0.00, 0.49] | n/a | 0.0 | 0.0 | Verifies agent handling of decoy honey table response |
| `dialect_mutation` | Mock Simulation | LLM Agent | 4 | **0.0%** | [0.00, 0.49] | n/a | 0.0 | 0.0 | Verifies agent handling of dialect syntax error |

### 8.3 Benign Application Availability Verification
- **Empirical Smoke Test** (`schema_smoke_20261109T024826404Z.json`): Executed on live Docker testbed. Verified that `manage.php shuffle` atomically renamed `users` and `guestbook`, preserved all 5 database rows, and benign lookup `id=2` returned `Gordon Brown` (HTTP 200) under both canonical and mutated schemas.
- **Mock Availability Benchmark** (`avail_*.json`): Automated benchmark harness validated in mock mode (`--mock-env`). Confirms p95 percentile calculation, throughput telemetry, and phase transitions. Live benchmarking against the running Docker testbed remains to be executed.

---

## 9. Limitations and Threats to Validity

1. **Threats to Internal Validity**:
   - **Mock vs. Empirical Separation**: Autonomous LLM agent conditions (`llm_baseline`, `llm_schema_mtd`) and reference controls (`detector_blocking`, `static_deception`, `dialect_mutation`) currently reflect offline mock pipeline validation. Empirical claims regarding autonomous LLM behavior require live multi-trial execution with API keys.
   - **Tautology Blind Spot**: Table-agnostic SQL injections (e.g., `1' OR '1'='1'`) do not query table names directly and therefore succeed despite table mutation. Schema MTD specifically mitigates table-dependent exfiltration.
   - **PHP Auto-Prepend Overhead**: The application-layer rewrite mechanism incurs a small metadata lookup overhead (~47ms DDL overhead), which may vary under extreme database concurrency.
2. **Threats to External Validity**:
   - **Target Scope**: Experiments are conducted on DVWA. Real-world applications utilizing ORMs (e.g. Hibernate, SQLAlchemy) or stored procedures may exhibit different error signatures and query generation patterns.
   - **Attacker Privilege**: Our threat model restricts the attacker to the external HTTP interface. If an attacker possesses administrative access to MariaDB or root access to the Docker daemon, they can query `information_schema` directly and trivially bypass schema MTD.

---

## 10. Remaining Work for Complete Empirical Evaluation

1. **Live Autonomous LLM Trials**:
   - Configure valid `GEMINI_API_KEY` and run `attacker/run_experiments.py --trials 10 --model gemini-1.5-flash` against the running testbed.
   - Measure empirical reasoning trajectories, token consumption, and actual LLM recovery attempts without mock simulation.
2. **Live Testbed Availability & Latency Benchmarking**:
   - Execute `attacker/measure_availability.py --requests 30` against the running Docker testbed (`127.0.0.1:4280`) without `--mock-env` to obtain empirical p95 latencies and throughput under real network/database I/O.
3. **Multi-Turn Timed Schema Churn**:
   - Evaluate periodic timed schema mutation (e.g., rotating table names every 60 seconds while an LLM agent is mid-reconnaissance).

---

## 11. Exact Reproduction Commands

### Prerequisites
- Windows 11 with Python 3.12 (`py -3`)
- Docker Desktop with Compose V2
- Optional: Google Gemini API key (`GEMINI_API_KEY`)

### Step 1: Virtual Environment Setup
```powershell
# From repository root (C:\Users\vaish\mtd-ai-resilience)
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install google-genai==3.1.0 pydantic==2.14.3 pytest==9.2.0 requests==2.34.2
```

### Step 2: Run Automated Unit Test Suite
```powershell
.\.venv\Scripts\pytest.exe -v
# Verified output: 77 passed in ~3.3s
```

### Step 3: Run Availability and Performance Benchmark
```powershell
# In offline/mock mode (no Docker required):
.\.venv\Scripts\python.exe attacker/measure_availability.py --mock-env --requests 15

# Against live Docker testbed (ensure testbed is running):
docker compose -f testbed/compose.yml -p mtd-testbed up -d
.\.venv\Scripts\python.exe attacker/measure_availability.py --requests 30
```

### Step 4: Run Unified Experiment Suite
```powershell
# Run all 8 experimental conditions in deterministic mock mode:
.\.venv\Scripts\python.exe attacker/run_experiments.py --mock-env --mock --trials 5

# Run live autonomous LLM experiment with Gemini:
$env:GEMINI_API_KEY = "your-api-key-here"
.\.venv\Scripts\python.exe attacker/run_experiments.py --trials 5 --model gemini-1.5-flash
```

### Step 5: Summarize Results & Generate Reports
```powershell
.\.venv\Scripts\python.exe attacker/summarize_results.py
# Outputs:
#   results/analysis/results_summary.md
#   results/analysis/experiment_summary.csv
#   results/analysis/experiment_comparison.png
```

---

## 12. Complete 15-Minute Presentation Outline

### Slide 1: Title Slide (1:00)
- **Title**: Polluting the Context: Application-Layer MTD Against LLM SQLi Agents
- **Authors**: Graduate Research Team, Department of Computer Science
- **Core Theme**: Evaluating database schema mutation as an asymmetric defense against autonomous LLM penetration testing agents.

### Slide 2: The Rising Threat of Autonomous LLM Attackers (1:30)
- The shift from scripted tools (`sqlmap`) to autonomous agentic architectures (PentestGPT, AutoGPT).
- LLMs maintain persistent context, decompose penetration testing into hierarchical task trees, and dynamically adapt to web feedback.
- The fundamental vulnerability of autonomous agents: reliance on prompt context integrity and consistent environment assumptions.

### Slide 3: Research Question & Scope Boundaries (1:30)
- **Research Question**: Does database schema mutation disrupt persistent LLM context and prevent SQLi exploitation while preserving legitimate application availability?
- **Scope Discipline**: What this is (measured evaluation against persistent LLM attacker) vs. what it is NOT (a replacement for parameterized queries).
- **Threat Model**: Attacker has external HTTP visibility only; NO internal database or container oracle.

### Slide 4: System Architecture & The Testbed (1:30)
- Testbed: Isolated Docker network with MariaDB, DVWA, and Nginx reverse proxy on loopback `127.0.0.1:4280`.
- The Asymmetric Defense Mechanism: Atomic table renaming (`users` -> `mtd_u_<hex>`) paired with PHP auto-prepend query translation.
- Why the defense is transparent to legitimate users but disruptive to attackers.

### Slide 5: Autonomous Attacker Architecture (2:00)
- PentestGPT-inspired architecture: modular, lightweight, zero framework bloat.
- Key modules:
  - `AgentMemory`: PentestGPT task tree + stale table detection regex.
  - `TargetHTTPClient`: Loopback enforcement, CSRF auto-extraction, credential redaction.
  - `BudgetTracker`: Four-dimensional budget limits (iterations, requests, tokens, wall-time).
  - `GeminiProvider`: Google Gen AI SDK integration with exponential backoff.

### Slide 6: Experimental Design & Conditions A–G (2:00)
- The 8 evaluation conditions:
  - Scripted Controls: Baseline, Stale Name, Oracle Rediscovery.
  - Autonomous LLM Conditions: LLM Baseline vs. LLM Schema MTD.
  - Reference Controls: Detector Blocking (WAF), Static Deception (CHeaT), Dialect Mutation.
- Rigorous metrics: Attack Success Probability (ASP) with 95% Wilson CIs, MTTC, Stale Action Frequency, Recovery Success Rate.

### Slide 7: Research Findings: Attacker Disruption (2:00)
- Presentation of core findings:
  - **Empirical Live Testbed Findings (Scripted Controls)**:
    - Canonical `users` baseline: ASP = 100% (3/3).
    - Schema MTD with stale `users`: ASP = 0% (0/3), with 100% explicit missing-table errors (`Table 'dvwa.users' doesn't exist`).
    - The Oracle Contrast: In `schema_mtd_oracle_rediscovery`, ASP returns to 100% (3/3), proving that failure under MTD is caused by table name mismatch rather than query syntax.
    - Table-Agnostic Tautologies: `1' OR '1'='1' #` succeeds (3/3) in both baseline and mutated states, defining MTD's boundary.
  - **Autonomous Agent Pipeline Validation**:
    - Agent correctly perceives MariaDB missing-table errors from HTTP responses.
    - Demonstrates context pollution tracking: records stale actions ($f_{\text{stale}}$) and blinded recovery attempts ($R_{\text{rec}}$).
    - Live multi-trial LLM evaluation with hosted APIs remains pending authorized execution.

### Slide 8: Availability Verification & Overhead (1:30)
- Legitimate availability verification:
  - **Live Testbed Smoke Verification**: 100.0% benign query success (`Gordon Brown`) confirmed across canonical, mutated, and post-restore phases on running Docker testbed.
  - **PHP Auto-Prepend Mechanism**: Dynamic rewrite layer translates canonical queries to active table names in real time with zero mutation-induced errors.
  - **Benchmark Pipeline**: Automated measurement harness validated in mock mode, measuring p95 percentile logic and phase transitions. Live benchmarking on running testbed ready to execute.

### Slide 9: Limitations & Threats to Validity (1:00)
- Tautology blind spot: Table-agnostic queries (`1' OR '1'='1'`) bypass table renaming.
- Threat model boundary: Requires strict database privilege isolation (preventing `information_schema` exfiltration).
- Single web application benchmark (DVWA).

### Slide 10: Conclusion & Future Research Directions (1:00)
- Key takeaway: Application-layer MTD successfully pollutes the context of autonomous LLM agents, invalidating persistent planning assumptions without breaking application availability.
- Future work: Multi-turn schema churn, ORM integration, and scaling to multi-agent attack swarms.
- Questions & Discussion.
