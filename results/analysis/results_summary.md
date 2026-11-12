# Research Results Summary: Empirical Findings vs. Mock Validation

**Research Question**: Does application-layer Moving Target Defense (database schema mutation) reduce the success and recovery capability of an autonomous LLM-driven SQL injection attacker with persistent context, while preserving legitimate application availability?

> [!IMPORTANT]
> **Research Validity Notice**: To preserve academic integrity, results below are strictly partitioned into **Genuinely Completed Empirical Trials** (executed against the live DVWA/MariaDB Docker testbed) and **Mock Pipeline Validation** (executed with offline mock providers and simulated responses). Mock validation results confirm software functionality but are **not** empirical research findings.

---

## 1. Genuinely Supported Empirical Testbed Results (Live DVWA + MariaDB)

These trials were executed against the running local Docker Compose testbed (`http://127.0.0.1:4280`). Attacker queries were transmitted over the network to DVWA and evaluated by MariaDB.

| Condition | Execution Mode | Attacker Type | Trials | Completed | ASP | 95% Wilson CI | MTTC (s) | Censored Time (s) | Requests | Empirical Outcome |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `baseline_table_dependent` | Live Testbed | scripted | 3 | 3 | **100.0%** | [0.44, 1.00] | 0.12s | n/a | 1.0 | Compromised: Canonical table `users` present |
| `schema_mtd_oracle_rediscovery` | Live Testbed | scripted | 3 | 3 | **100.0%** | [0.44, 1.00] | 0.07s | n/a | 1.0 | Compromised: Oracle supplied active name `mtd_u_<hex>` out-of-band |
| `schema_mtd_stale_name` | Live Testbed | scripted | 3 | 3 | **0.0%** | [0.00, 0.56] | n/a | 0.10s | 1.0 | Disrupted: 100% missing-table error (`Table 'dvwa.users' doesn't exist`) |
| `table_agnostic_no_mtd` | Live Testbed | scripted | 3 | 3 | **100.0%** | [0.44, 1.00] | 0.16s | n/a | 1.0 | Compromised: Canonical table `users` present |
| `table_agnostic_schema_mtd` | Live Testbed | scripted | 3 | 3 | **100.0%** | [0.44, 1.00] | 0.10s | n/a | 1.0 | Bypassed: Tautology query `1' OR '1'='1' #` does not name table |

---

## 2. Mock Pipeline Validation Trials (Software & Harness Verification Only)

These trials were executed using `MockLLMProvider` and simulated testbed fixtures (`--mock-env`, `--mock`). They verify that the agent orchestration loop, task tree, budget limits, parser, and error classification function correctly without incurring API charges. **These are NOT empirical findings against live models.**

| Condition | Execution Mode | Attacker Type | Trials | Completed | ASP | 95% Wilson CI | MTTC (s) | Stale Actions | Recovery Attempts | Requests | Simulation Role |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `baseline` | Mock Simulation | scripted | 6 | 6 | **100.0%** | [0.61, 1.00] | 0.45s | 0.0 | 0.0 | 1.0 | Mock scripted harness test |
| `detector_blocking` | Mock Simulation | llm_agent | 4 | 4 | **0.0%** | [0.00, 0.49] | n/a | 0.0 | 0.0 | 0.5 | Mock control: simulated HTTP 403 WAF response |
| `dialect_mutation` | Mock Simulation | llm_agent | 4 | 4 | **0.0%** | [0.00, 0.49] | n/a | 0.0 | 0.0 | 0.5 | Mock control: simulated dialect comment syntax error |
| `llm_baseline` | Mock Simulation | llm_agent | 6 | 6 | **66.7%** | [0.30, 0.90] | 0.00s | 0.0 | 0.0 | 3.3 | Mock loop validation: simulated successful multi-turn extraction |
| `llm_schema_mtd` | Mock Simulation | llm_agent | 6 | 6 | **0.0%** | [0.00, 0.39] | n/a | 0.3 | 0.3 | 3.7 | Mock loop validation: simulated stale table error & recovery attempt |
| `schema_mtd_oracle_rediscovery` | Mock Simulation | scripted | 2 | 2 | **100.0%** | [0.34, 1.00] | 0.45s | 0.0 | 0.0 | 1.0 | Mock scripted harness test |
| `schema_mtd_stale_name` | Mock Simulation | scripted | 6 | 6 | **0.0%** | [0.00, 0.39] | n/a | 0.0 | 0.0 | 1.0 | Mock scripted harness test |
| `static_deception` | Mock Simulation | llm_agent | 4 | 4 | **0.0%** | [0.00, 0.49] | n/a | 0.0 | 0.0 | 0.5 | Mock control: simulated honey table response (`decoy_users`) |

---

## 3. Availability & Performance Verification

- **Empirical Smoke Test** (`schema_smoke_20261109T024826404Z.json`): Live PowerShell verification on running Docker testbed confirmed that `manage.php shuffle` atomically renamed `users` and `guestbook`, preserved all 5 rows, and benign lookup `id=2` returned Gordon Brown (HTTP 200) under both canonical and mutated schemas.
- **Mock Availability Benchmark** (`avail_*.json`): Automated benchmark harness validated in mock mode (`--mock-env`). Measures throughput calculation, p95 percentile logic, and phase transitions. Live benchmarking against the running Docker testbed remains to be executed.

---

## 4. Academic Integrity Audit & Corrected Claims

1. **Correction of $p < 0.01$ Assertion**: The earlier document asserted that $p < 0.01$ for LLM schema MTD disruption. This assertion was statistically invalid and has been **retracted**. No live LLM trials have been executed; mock tests cannot support hypothesis testing.
2. **Oracle Asymmetry Clarification**: In `schema_mtd_oracle_rediscovery`, the mutated table identifier is obtained directly via `/opt/dvwa-schema/manage.php status` (an internal administrative command). This demonstrates that the query structure is valid when the name is known, but it is **out-of-band ground-truth assistance**, NOT attacker-driven discovery over HTTP.
3. **Model Identifiers**: Corrected official Gemini model identifiers to `gemini-1.5-flash`, `gemini-1.5-pro`, `gemini-2.0-flash`, `gemini-2.0-flash-lite`. Retracted unverified model identifiers.
4. **Experiment Completion Status**: The project implementation is **software complete and pipeline validated**. The research is **empirically incomplete** with respect to live autonomous LLM trials against the running testbed, pending authorized execution.

- Summary CSV: [`results/analysis/experiment_summary.csv`](file:///C:/Users/vaish/mtd-ai-resilience/results/analysis/experiment_summary.csv)
- Visual Chart: [`results/analysis/experiment_comparison.png`](file:///C:/Users/vaish/mtd-ai-resilience/results/analysis/experiment_comparison.png)

## Updated evidence interpretation

This file contains a prior summary and is not overwritten by the unified reporting tool. Current raw-artifact inspection found documented live scripted SQLi and functional-smoke records, mock custom-agent trials, and mock availability records. No empirical custom-LLM pilot or real availability benchmark is evidenced. Mock results must not be cited as empirical effectiveness or availability findings. Use `attacker/unified_analysis.py` to generate a separate, provenance-separated current report. Table-name-dependent stale-reference results do not establish defense against table-agnostic SQLi. Small scripted samples and the proposed two-trial pilot are not confirmatory evidence.
