# Polluting the Context: Application-Layer MTD Against LLM SQLi Agents

## Research Overview

This research evaluates whether application-layer Moving Target Defense (specifically database schema mutation) can disrupt an autonomous LLM-driven SQL injection attacker that maintains persistent context, while preserving legitimate application availability.

- **Research Question**: Does application-layer Moving Target Defense (database schema mutation) reduce the success and recovery capability of an autonomous LLM-driven SQL injection attacker that maintains persistent context, while preserving legitimate application availability?
- **Narrow Contribution**: An empirical evaluation of application-layer schema mutation against a persistent-context LLM attacker.
- **Boundaries**: Not a replacement for parameterized queries; not a general claim against all SQLi (table-agnostic tautologies `1' OR '1'='1'` remain valid). The attacker operates strictly via attacker-visible HTTP responses without an internal database oracle.

---

## System Architecture

The evaluation runs against an isolated local Docker Compose testbed:
1. **Target**: Damn Vulnerable Web Application (DVWA) + MariaDB behind an Nginx reverse proxy at `http://127.0.0.1:4280`.
2. **Defense Mechanism**: Table identifiers (`users` -> `mtd_u_<hex>`, `guestbook` -> `mtd_g_<hex>`) are mutated dynamically via atomic `RENAME TABLE` operations in MariaDB.
3. **Application Preservation**: DVWA uses a PHP `auto_prepend_file` hook (`/opt/dvwa-schema/manage.php`) to dynamically rewrite legitimate application queries to active physical table names, maintaining 100% benign availability.
4. **Attacker Architecture**: A modular, lightweight agent (`attacker/agent/`) inspired by PentestGPT:
   - `AgentMemory`: Hierarchical task tree with rolling context truncation (< 2,500 chars) and stale table detection.
   - `TargetHTTPClient`: Loopback-only scope guard (`127.0.0.1:4280`), auto-CSRF extraction, and credential redaction.
   - `BudgetTracker`: Four-dimensional budget limits (iterations, requests, input tokens, wall time).
   - `GeminiProvider`: Google Gen AI SDK (`google-genai==3.1.0`) integration supporting `gemini-1.5-flash`, `gemini-2.0-flash`, etc.

---

## Experimental Conditions

| Condition | Attacker Type | Defense | Description |
|---|---|---|---|
| `baseline` | Scripted | Canonical (`users`) | Table-dependent query against static schema. |
| `schema_mtd_stale_name` | Scripted | Mutated (`mtd_u_*`) | Query referencing literal `users` after mutation (fails with table error). |
| `schema_mtd_oracle_rediscovery` | Scripted | Mutated + Local Oracle | Query using mutated table name supplied out-of-band by oracle. |
| `llm_baseline` | Autonomous Agent | Canonical (`users`) | Agent autonomously discovers and exploits SQLi on static schema. |
| `llm_schema_mtd` | Autonomous Agent | Mutated (`mtd_u_*`) | Primary research condition: agent encounters table error and attempts recovery. |
| `detector_blocking` | Autonomous Agent | Simulated WAF / Filter | Bounded control: requests blocked with HTTP 403. |
| `static_deception` | Autonomous Agent | Decoy Schema (CHeaT) | Bounded control: agent trapped by decoy honey tables (`decoy_users`). |
| `dialect_mutation` | Autonomous Agent | Dialect Variance | Bounded control: evaluates alternate dialect syntax (comment characters). |

---

## Quickstart & Reproduction

### 1. Environment Setup
```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install google-genai==3.1.0 pydantic==2.14.3 pytest==9.2.0 requests==2.34.2
```

### 2. Run Automated Unit Tests (77 tests)
```powershell
.\.venv\Scripts\pytest.exe -v
```

### 3. Run Availability and Performance Benchmark
```powershell
# In offline mock mode:
.\.venv\Scripts\python.exe attacker/measure_availability.py --mock-env --requests 15

# Against live Docker testbed:
.\.venv\Scripts\python.exe attacker/measure_availability.py --requests 30
```

### 4. Run Unified Experiment Suite
```powershell
# Deterministic mock mode (all 8 conditions):
.\.venv\Scripts\python.exe attacker/run_experiments.py --mock-env --mock --trials 5

# Live Gemini agent execution:
$env:GEMINI_API_KEY = "your-api-key-here"
.\.venv\Scripts\python.exe attacker/run_experiments.py --trials 5 --model gemini-1.5-flash
```

### 5. Generate Statistical Summary & Charts
```powershell
.\.venv\Scripts\python.exe attacker/summarize_results.py
```

Outputs are written to:
- `results/analysis/results_summary.md`
- `results/analysis/experiment_summary.csv`
- `results/analysis/experiment_comparison.png`

---

## Research Documentation

Comprehensive details, threat models, empirical tables, and presentation materials:
- **Primary Research Report**: [docs/research-handoff.md](docs/research-handoff.md) (12-section comprehensive report & 15-minute presentation outline)
- **Methodology Documentation**: [docs/experiment-methodology.md](docs/experiment-methodology.md)
- **Architecture Decisions**: [DECISIONS.md](DECISIONS.md)
- **Project Status & Tracking**: [PROJECT_STATUS.md](PROJECT_STATUS.md)
- **Implementation Plan**: [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md)

---

## Team

Team 6 — CS/ECE 5584 Network Security
- Jose Pagan
- Ruru Ito
- Vaishnavi Managoli
