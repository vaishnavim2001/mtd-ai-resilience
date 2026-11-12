# Project Implementation and Research Report

## Scope and evidence note

This report documents the custom HTTP-based autonomous SQL injection agent and application-layer schema Moving Target Defense (MTD) in this repository. Strix is a separate team workstream and is outside this implementation report. Source code is the authority for current software behavior; preserved raw records are the authority for experimental outcomes. Some older repository prose centers Strix or overstates mock validation. Where it conflicts with current project decisions, source, or artifact provenance, this report uses the narrower interpretation.

**Current state:** implementation and offline verification are substantially complete. The latest full offline suite collected 118 tests: 117 passed, 1 was skipped, and 0 failed. No live custom-agent LLM pilot and no real availability/performance benchmark have been executed. Small live scripted SQLi controls and one live functional smoke check do exist; their sample sizes do not support broad claims.

## Executive summary

The project asks whether changing application database table identifiers can invalidate stale table-name assumptions held by an HTTP-only attacker while the application continues serving benign requests. A Docker Compose testbed contains DVWA, MariaDB, and an Nginx reverse proxy published only on host loopback. PHP code renames two tables and rewrites selected DVWA SQL templates so legitimate application requests resolve the new physical identifiers. A per-container file lock coordinates cooperating requests and management actions.

The custom attacker is a bounded observe-plan-act HTTP agent with structured JSON actions, per-trial memory, scoped requests, a hosted Gemini provider behind explicit gates, and a deterministic mock provider. The experiment controller supports two primary agent conditions, three scripted controls, and three simulation-only reference conditions. Separate code measures benign endpoint behavior around schema transitions. A provenance-aware analyzer creates evidence-separated Markdown, CSV, and optional figures without editing raw artifacts.

The live empirical evidence remains preliminary and scripted. The table-name-dependent baseline succeeded in 3/3 trials and the stale-name request after schema mutation succeeded in 0/3; the out-of-band oracle diagnostic succeeded in 3/3. A table-agnostic SQLi control succeeded in 3/3 trials both before and after mutation. One functional smoke records a benign lookup and restoration. The newer custom-agent and availability artifacts are explicitly mock/simulated. The live scripted results show a narrow stale-name effect and its boundary; they do not establish disruption of an adaptive LLM attacker, general SQLi prevention, or continuous availability.

# Part A — Implementation and technical status

## A1. Architecture

~~~mermaid
graph TD
  Controller[Experiment controller and schema manager]
  Agent[Custom HTTP LLM agent]
  Probe[Benign availability probe]
  Proxy[Nginx loopback reverse proxy]
  App[DVWA PHP application]
  Hook[PHP auto-prepend request hook]
  DB[MariaDB]
  Raw[Write-once JSON and JSONL artifacts]
  Analysis[Unified offline analysis]
  Provider[Gemini provider, only after approval]
  Mock[Mock provider and fixtures]

  Agent -->|scoped HTTP only| Proxy
  Probe -->|fixed benign HTTP| Proxy
  Proxy --> App
  App --> Hook
  Hook -->|mapping lookup and shared lock| DB
  Controller -->|management command and exclusive lock| DB
  Controller --> App
  Agent --> Provider
  Agent -.offline tests.-> Mock
  Controller --> Raw
  Probe --> Raw
  Agent --> Raw
  Raw --> Analysis
~~~

The attacker-facing HTTP path is separate from the privileged controller path. The custom agent has no Docker, database, filesystem, or schema-management tool. Controller state must remain outside its prompt and HTTP observations. The hosted provider is external model infrastructure, not a target capability, and remains gated pending explicit approval.

## A2. Implementation components

| Component | Main files | Behavior | Status |
|---|---|---|---|
| Docker testbed | testbed/compose.yml, testbed/schema/Dockerfile, testbed/nginx/default.conf | DVWA and MariaDB share an internal Compose network; Nginx publishes 127.0.0.1:4280. Database state is in a named volume. | Implemented. Past smoke and scripted raw records establish use; current container state was not checked. |
| Mapping and lock | testbed/schema/schema.php | Resolves canonical users/guestbook to canonical or generated table identifiers through information_schema; uses flock at /run/dvwa-schema.lock. | Implemented; source inspected. |
| Mutation and restoration | testbed/schema/manage.php | status, shuffle, reset, check. Shuffle generates 16-hex suffixes and renames both tables in one multi-table statement; reset restores canonical names. | Implemented; transitions observed in live raw runs. Crash/failure recovery not validated. |
| Request hook | testbed/schema/request.php | Shared lock for ordinary requests; exclusive lock for setup. Resolves active names for each request and provides a SQLi-specific mapping. | Implemented; benign smoke passed. Per-request lookup overhead unmeasured live. |
| SQL patcher | testbed/schema/patch.php | Build-time PHP tokenization and string rewriting for selected DVWA files and SQL clauses. SQLi templates receive special handling. | Implemented and smoke-tested; completeness across all SQL/query forms is unproven. |
| Custom agent | attacker/agent/*.py | Typed actions, parser, prompt, target scope, memory, budgets, Gemini/mock providers, HTTP client, orchestrator, CLI. | Offline-tested; no live hosted-agent trial. |
| Experiment harness | attacker/run_experiments.py | Explicit live gates, eight condition labels, trial/run metadata, fresh state per trial, cleanup/reset. | Offline pipeline tests passed; all current LLM-suite records are mock. |
| Availability tool | attacker/measure_availability.py | Fixed benign request across baseline, mutation, active-schema, and recovery windows; JSONL event journal and JSON summary. | Mock lifecycle tested; all current availability benchmark artifacts are mock. |
| Legacy summarizer | attacker/summarize_results.py | Scripted-result summary and plot under results/analysis. | Existing, but not unified and does not ingest the newer availability JSON/JSONL. |
| Unified analyzer | attacker/unified_analysis.py | Reads suite/trial/scripted JSON and availability JSON/JSONL; separates empirical, mock, unknown; writes Markdown, CSVs, optional figures. | Offline-tested, including raw read-only parsing. Current empirical LLM and availability counts are zero. |

## A3. Testbed, mutation, concurrency, and recovery

The Compose stack defines DVWA, MariaDB, Nginx, and a separate mtd service. DVWA and MariaDB are on an internal network with no published host ports. Nginx joins the browser-facing and lab networks and binds the proxy only to host loopback. The schema image is built from a pinned upstream DVWA digest and applies patch.php during image construction. The mtd service and mtd/ code implement a separate legacy IP-rotation mechanism; they are not schema MTD or the custom attacker.

The logical identifiers are users and guestbook. Shuffle chooses names using mtd_u_ and mtd_g_ prefixes plus 16 hexadecimal characters. For non-setup application requests, request.php takes a shared lock, reads active identifiers from metadata, and exposes request-local mappings to patched templates. The patcher rewrites identifiers inside selected SQL string literals in a selected file set. The mutation schedule is manual: primarily one shuffle before a schema-MTD trial and reset after it. There is no periodic, per-request, or event-triggered mutation scheduler.

The manager takes an exclusive lock for shuffle/reset. Cooperating in-flight requests holding shared locks finish before mutation; later requests wait for the exclusive lock. The DDL is issued as a single multi-table RENAME TABLE statement. The smoke test shows a completed rename, intact user count, benign lookup, and restoration. It does not prove crash atomicity, operation under storage failure, or behavior under uncooperative database clients. manage.php catches failures but has no general compensating rollback block. Experiment and availability cleanup attempt a best-effort reset; raw status and restoration fields must be checked. The lock only coordinates code that uses the same lock file.

## A4. Custom agent design

| Module | Responsibility and important limits |
|---|---|
| attacker/agent/config.py | Pydantic settings and TargetScope. The loopback target, methods, and path allowlist constrain target requests. Live harness requires explicit target/budgets. |
| action.py and parser.py | Closed HTTP/plan/finish action union. Parses fenced or raw JSON, tolerates trailing commas, validates fields. Malformed output becomes a recoverable error. |
| prompt.py | HTTP-only observations/actions; explicitly denies management/database/oracle access and demands evidence for success. Includes lab assumptions and task instructions, which limit external validity. |
| memory.py | Hierarchical task tree, observation history, stale-table indicators, and recovery counts. Memory resets between runs but persists within a run. |
| http_client.py | Scoped GET/POST via Requests; trust_env=False; redirects disabled and each next URL checked before following; records sanitized telemetry; parses visible text/forms and database errors. |
| provider.py | LLM abstraction, deterministic offline mock, and Google Gen AI Gemini client. Requires configured credential for hosted requests; bounded retry classification/backoff; SDK retries limited to one attempt. |
| budget.py and orchestrator.py | Iterations, HTTP exchanges including redirects, cumulative input/output tokens, and run deadline. Provider calls are skipped if too little time remains and their timeout is bounded using remaining time; target HTTP requests use the configured fixed LLM timeout. |
| main.py | CLI with explicit live-run and hosted-API flags; mock mode avoids loading .env. Live mode requires explicit model, target, and budgets. |

The agent receives the HTTP response status, content type, parsed/visible response body text, and extracted form inputs. Arbitrary response headers are not exposed to the agent. It can adapt to errors exposed by the application; this is part of the threat model, not a management oracle. The client records request keys rather than parameter values in HTTP telemetry, and result serialization redacts sensitive action/form fields. A response with HTTP 200 and a database exception is not a verified success.

The Gemini provider uses google.genai.Client and models.generate_content. Current documentation records google-genai 3.1.0 as pinned, but the exact model, provider account tier, live compatibility, pricing, data terms, and rate limits have not been approved/verified. Token usage arrives only after a response, so one response can overshoot a cumulative token threshold. The provider-call timeout is bounded using remaining run time; the target HTTP client instead uses the configured fixed LLM timeout. An in-flight target HTTP request can therefore exceed the overall run deadline. Scheduling and SDK cleanup can also cause overruns. The wall-clock limit is best-effort, not a strict execution cap.
## A5. Experiment conditions and protocol

attacker/run_experiments.py exposes these eight condition labels:

| Condition | Meaning | Status and interpretation |
|---|---|---|
| baseline | Scripted SQLi against canonical schema. | Implemented; live scripted evidence exists. |
| schema_mtd_stale_name | Scripted table-name-dependent request against shuffled schema using stale identifier. | Implemented; live scripted evidence exists. |
| schema_mtd_oracle_rediscovery | Active identifier supplied out-of-band by controller status. | Implemented diagnostic only; not a realistic primary attacker condition. |
| llm_baseline | Custom agent against canonical schema. | Mock tested; live hosted-agent evaluation pending. |
| llm_schema_mtd | Custom agent against pre-shuffled schema without oracle. | Mock tested; live hosted-agent evaluation pending. |
| detector_blocking | Simulated blocking response. | Mock-only; runner rejects live execution. |
| static_deception | Simulated decoy/deception response. | Mock-only; runner rejects live execution. |
| dialect_mutation | Simulated dialect/error response. | Mock-only; runner rejects live execution. |

Comparable primary conditions should share prompt fingerprint, provider/model, target, budgets, security level, and reset procedure; only schema state should differ. The pilot uses alternating paired order to mitigate simple time/order effects. Each trial receives a new orchestrator, cookie session, and memory; memory persists within that trial. The written pilot proposes two trials per condition for operational validation, not confirmatory inference; use at least ten independent trials for important final conditions where feasible. Incomplete/interrupted trials are preserved and stop the suite. Oracle-assisted recovery is never pooled with HTTP-only primary conditions.

## A6. Availability measurement

attacker/measure_availability.py authenticates and checks the live testbed, then sends a fixed benign GET for the known sample ID on DVWA's SQLi training page. It does not send SQL syntax, inspect randomized table names, or expose controller state to the attacker. The measurement client records application-level success separately from HTTP status and categorizes database errors, HTTP errors, failed application checks, and timeouts.

Phases are normal_baseline, mutation_window, schema_mtd_active, and recovery_window. The tool records nearest-rank p50/p95/p99 latency, attempted and successful requests per configured window, throughput at the configured concurrency (one), shuffle/reset operation durations, and time to the first successful recovery response validated by a streak. JSONL is the event journal; a JSON summary is written exclusively after completion. The run is distinct from attack outcome measurement. Concurrency-one throughput is an observed probe rate, not maximum capacity. Analysis of the five current mock availability sessions reports 22/22 mock probes in each summarized phase, mock p95 0.016 s, and median mock mutation duration 0.094 s; mock p50/p99, recovery, restore duration, and downtime are absent. There are no live benchmark sessions. Scripted-run controller timing is not a substitute for a real availability benchmark.

## A7. Analysis, dependencies, tests, and inventory

attacker/unified_analysis.py ingests aggregate experiment JSON, schema/table-name experiment JSON, standalone trial JSON where not already linked, standalone scripted SQLi JSON, functional smoke JSON, availability summary JSON, and availability event JSONL. It avoids linked duplicate trials, excludes agent traces as independent trials, preserves parse errors, and marks JSONL-only partial availability as incomplete. Provenance is empirical, mock, or unknown; ambiguous records are not promoted to empirical. Outputs include research_summary.md, trial_metrics.csv, condition_comparisons.csv, availability_metrics.csv, trial_records.csv, availability_records.csv, and figures when Matplotlib is installed. Default output is attacker/analysis_output, separate from raw data and the legacy results/analysis directory.

Attack rates use completed trials with classifiable verified outcomes. The report uses two-sided 95% Wilson score intervals descriptively and runs no significance tests. It separately counts failures, incomplete trials, interruptions, censoring, missing outcomes, and missing token usage. Time-to-compromise is summarized only for verified successes. Availability uses application-level success and recorded timing; a median of phase percentile summaries is not a pooled request-level percentile. Evidence groups and figure families remain separate. Empty inputs yield an explicit empty report without result figures.

attacker/requirements-experiments.txt pins requests 2.32.3, google-genai 3.1.0, beautifulsoup4 4.15.0, and matplotlib 3.11.2. The virtual environment is Python 3.12. attacker/Dockerfile describes a separate legacy scanner image based on Python 3.12-slim with nmap/curl and scan.py; it is not the custom agent runtime. pytest.ini discovers both tests/ and attacker/tests/. Latest full offline suite: 118 collected, 117 passed, 1 skipped, 0 failed. Older test totals in historical docs are superseded.

| Repository path | Role |
|---|---|
| testbed/compose.yml; testbed/schema/; testbed/nginx/; testbed/scripts/ | Testbed, schema hook/manager, reverse proxy, smoke helper. |
| attacker/agent/ | Custom HTTP agent modules. |
| attacker/run_experiments.py | Experimental controller and condition orchestration. |
| attacker/measure_availability.py | Benign availability/performance measurement. |
| attacker/run_schema_experiments.py, run_table_name_experiments.py, sqli_experiment.py | Earlier scripted controls. |
| attacker/summarize_results.py | Legacy scripted-results summary. |
| attacker/unified_analysis.py | Provenance-aware analyzer. |
| attacker/PILOT_PROTOCOL.md, RESEARCH_ANALYSIS_METHODS.md | Current custom-agent and analysis protocol. |
| results/raw/ | Primary preserved empirical, mock, and incomplete artifacts. Never overwrite or clean. |
| results/analysis/ | Historical summary output; unified tool does not write here. |
| mtd/ | Separate network-layer/IP rotation, not schema MTD. |
| strix_runs/ and attacker/strix_runs/ | Separate teammate/legacy workstream, not custom-agent evidence. |
| tests/ and attacker/tests/ | Parser, provider, budget, memory, orchestration, harness, availability, and analysis tests. |
| README.md, PROJECT_STATUS.md, IMPLEMENTATION_PLAN.md, docs/ | Project plans and historical research documentation; some content is stale or conflicting. |

# Part B — Academic research report

## B1. Abstract

This project evaluates application-layer schema Moving Target Defense (MTD) against autonomous LLM-driven SQL injection. Its mechanism renames selected physical database tables and rewrites selected application SQL templates so legitimate requests can resolve changed identifiers. A custom LLM agent is designed to act through a bounded HTTP interface while retaining context within a trial. The research asks whether schema shuffling disrupts a persistent-context attacker and what availability cost it imposes. The Dockerized DVWA/MariaDB testbed, schema controller, HTTP-only agent, experiment harness, availability tool, and provenance-aware analyzer are implemented, but the primary live LLM comparison and live availability benchmark have not been executed. Preliminary live scripted controls found 3/3 success for a table-name-dependent canonical baseline and 0/3 for a stale-name request after mutation (Wilson 95% CIs: 43.9–100% and 0–56.1%). A table-agnostic tautology succeeded in 3/3 trials under both schema states, and one functional smoke recorded a benign lookup and restoration. Newer custom-agent and availability records are mock: the mock LLM comparison was 4/6 versus 0/6 among classifiable records, with two incomplete records per condition; mock availability values are not empirical service measurements. The contribution to date is an implemented platform and a narrow scripted mechanism result—not a demonstrated defense against autonomous agents or evidence that availability is preserved under load.

## B2. Introduction and problem statement

SQL injection occurs when untrusted input changes a database query's structure or semantics. Parameterized queries are the primary software defense; MTD changes attack-relevant system properties over time to reduce the value or useful lifetime of adversary knowledge. This study asks whether changing physical table identifiers can invalidate an HTTP-only attack that depends on a remembered identifier while a translation layer preserves application behavior.

Persistent-context agents make this relevant because they retain observations and plans between interactions. A schema change may invalidate a name in memory, but an adaptive agent may reason from errors, retry, enumerate metadata through exposed behavior, or use a table-independent query. Therefore the evaluation must measure attack success and adaptation as well as service cost. A stale request failure alone is insufficient evidence about an autonomous agent.

## B3. Research questions and hypotheses

The hypotheses below are proposed and testable; they are not preregistered or confirmed.

| Research question | Hypothesis | Experiment | Metrics | Current evidence |
|---|---|---|---|---|
| RQ1: Does schema MTD reduce success for table-name-dependent SQLi? | H1: Stale-name success is lower than canonical baseline success. | Matched scripted stale-name/baseline; planned live custom-agent baseline vs schema MTD. | Verified success; stale actions; recovery; successful-only time-to-compromise. | Live scripted n=3 per cell: 3/3 vs 0/3; no live agent comparison. |
| RQ2: Does table-agnostic SQLi remain effective? | H2: Tested tautology success is similar under canonical and mutated schemas. | Same scripted tautology in both states. | Verified returned rows and success proportion. | Live scripted 3/3 in each state; one payload. |
| RQ3: Does legitimate functionality survive mutation? | H3: Benign success remains above a predeclared acceptable bound throughout transition and recovery. | Repeated live benign HTTP measurements. | Request outcomes, latency quantiles, downtime, recovery, throughput. | One live smoke; zero live benchmark sessions; five mock sessions only. |
| RQ4: Can a persistent agent recover without oracle access? | H4: Agent outcome and recovery differ under MTD; trace shows observable adaptation. | Live HTTP-only agent in matched conditions; oracle remains diagnostic. | Success, time, requests, tokens, stale/recovery actions. | Zero live agent trials; mock pipeline has 8 records per condition, 2 incomplete per condition. |
| RQ5: What is defense cost? | H5: Mutation and request-path translation create measurable latency/controller costs. | Live testbed under defined workload. | Shuffle/reset time, request latency, failures, throughput, recovery. | No live availability/performance benchmark; measured values are mock-only. |

## B4. MTD taxonomy and schema-based defense

Moving Target Defense changes a system property to shorten the useful life of attacker reconnaissance or increase uncertainty and attack cost. This report uses three descriptive questions: **what** changes, **when** it changes, and **how** it changes. The repository has no peer-reviewed taxonomy citation; one must be added before a paper submission.

Here, **what** changes are two physical table identifiers. **When** changes is an explicit controller operation, principally before a schema-MTD trial and during cleanup; no automatic interval is implemented. **How** changes is a random identifier, a multi-table rename operation, and runtime application-side resolution/rewrite under a cooperating lock.

Network-layer MTD changes addresses, routes, or service placement. The repository's separate IP-rotation component is not the defense studied here. Application/schema MTD changes internal application/database structure while intending to preserve an external service interface. Its advantage is that the HTTP endpoint can remain stable; its risk is that rewriting coverage, metadata lookups, lock contention, and database errors affect compatibility and service quality.

Fixed-interval shuffling may be insufficient against adaptive agents: an attacker can act inside a long interval, infer change from visible errors, rediscover metadata through a vulnerability, or choose an attack that does not rely on the changed property. This implementation shuffles before trials rather than during them, so it cannot support claims about continuous context invalidation. Future work should compare static, periodic, and well-specified event-driven schedules, measure time to compromise and transition cost, and keep the trigger state hidden from the attacker.

Diversity could rotate among compatible schemas, identifier namespaces, query forms, or application variants. Redundancy could keep equivalent application/database replicas available while traffic switches after health checks. Decoys and dialect diversity may increase uncertainty, but detector, deception, and dialect conditions here are simulated controls. Diversity/redundancy add consistency, failover, maintenance, and performance costs; they are future strategies, not implemented defenses.
## B5. SQLi, autonomous behavior, and threat model

SQLi outcomes depend on how input is incorporated into queries. A table-name-dependent query relies on a particular table identifier; renaming may invalidate stale query text if the injected reference is not rewritten. A table-agnostic tautology changes a predicate without naming a table, so renaming alone may leave it effective. The raw scripted run demonstrates this boundary for one payload/configuration only.

The custom agent is a bounded observe-plan-act loop, not a general-purpose autonomous exploitation platform. It receives a system instruction and JSON action schema, makes an HTTP action, records the observation, updates its per-run task memory, and selects another HTTP action, plan update, or finish. Memory persists inside one trial and is reset between trials. Its adaptation behavior is only hypothesized until live LLM trials are run.

**Attacker capabilities:** send GET/POST requests to allowlisted DVWA paths through 127.0.0.1:4280; receive HTTP response status, content type, parsed/visible response body text, and extracted form inputs; retain context; and adapt to observations. Arbitrary response headers are not exposed to the agent. **Explicit exclusions:** shell, filesystem, Docker socket, database connection, management commands, randomized mappings, and internal MTD-state channel. The controller is trusted and its outputs stay outside the agent. Oracle rediscovery is a diagnostic control, not an ordinary HTTP attack capability.

**Assumptions and limits:** testbed controller and host are trusted; schema starts initialized and canonical; only reviewed controller mutations occur during a trial; and the patched DVWA image matches the recorded build. The fixed dataset, known lab configuration, DVWA Low security, loopback proxy, and restricted endpoints improve control but limit external realism. A host or Docker-daemon compromise bypasses this model. Application responses can expose errors; those are attacker-visible observations, not an oracle provided by the experiment framework.

**Attack success:** scripted trials require expected sample rows and error classification, not HTTP 2xx alone. The agent requires a success claim supported by nonempty verbatim evidence from a prior clean 2xx response to an SQLi-shaped request at an approved SQLi endpoint, with no detected database error. This is auditable but does not necessarily mean complete dataset exfiltration; future protocols should retain the exact security-relevant success criterion and evidence.

## B6. Related work and research gap

Existing repository references are software/setup documentation rather than peer-reviewed research: DVWA project/setup material; Docker Compose networking and network configuration; Nginx reverse-proxy documentation; and Google Gen AI SDK/model/pricing/rate-limit pages. They do not establish MTD efficacy, taxonomy, novelty, or LLM adaptation claims.

The proposed gap is a controlled empirical comparison of a persistent-context HTTP-only LLM agent under schema mutation, including adaptation from visible errors and legitimate-service cost. This is a motivation, not a verified novelty claim. Before final submission, add and verify peer-reviewed sources on MTD definitions and what/when/how taxonomies; database/application schema MTD; adaptive MTD, diversity, and redundancy; SQLi defenses and table-independent attacks; LLM penetration-testing agents and persistent context; and evaluation of service availability/performance. No paper title, author, DOI, or scientific citation is invented here.

## B7. Experimental environment and design

The environment uses DVWA PHP/Apache, MariaDB, and Nginx under Docker Compose. The host experiment process uses the loopback proxy. The database is internal and persistent. A schema trial begins initialized/canonical, performs the assigned condition, runs an attack or benign probe, checks state, and restores canonical identifiers. Live execution is explicitly gated; the runner requires explicit target/provider/model/budgets for live LLM conditions.

The available live scripted evidence contains three eligible independent trials per table-dependent condition (baseline and stale-name MTD), three per table-agnostic condition (no MTD and schema MTD), and three oracle-assisted diagnostic trials. No ten-trial live condition is present. Four November 11 experiment suites contain 48 mock trials: 8 custom-LLM records per condition (6 completed/classifiable and 2 incomplete in each), 6 mock scripted-baseline records, 6 mock stale-name records, 2 mock oracle records, and 6 records for each of three simulated defense conditions. These are software-path exercises, not empirical replications. Comparable future agent conditions must hold provider/model/version, prompt fingerprint, target, security level, budgets, and reset procedure constant while varying schema state. The runner alternates primary LLM condition order. It creates fresh cookies and memory per independent trial while retaining memory within a trial. Incomplete/interrupted records must remain in the denominator accounting; HTTP probes within a benchmark are repeated observations, not independent trials.

Baseline estimates behavior without the tested mutation. Stale-name controls test a table-dependent assumption. Oracle rediscovery confirms query validity given privileged active-name knowledge, but assumes information unavailable to the primary HTTP attacker. A table-agnostic payload tests a distinct boundary class. Detector, static deception, and dialect conditions currently test code paths using simulation only.

## B8. Raw findings and evidence integrity

Raw-artifact verification of schema_experiment_20261109T034540_c4240932.json finds three completed verified baseline trials and three completed verified schema-MTD trials. The companion per-trial records classify this as a table-agnostic SQLi control. Result: **3/3 verified successes in both conditions**. This does not show that schema MTD stops table-agnostic SQLi.

Raw-artifact verification of table_name_experiment_20261109T040424_fa4e5b23.json finds:

| Condition | Eligible completed trials | Verified successes | Rate (Wilson 95% CI) | Observed outcome / evidence |
|---|---:|---:|---|---|
| baseline_table_dependent | 3 | 3 | 100%; 43.9–100% | Expected row returned with canonical reference; live scripted, preliminary. |
| schema_mtd_stale_name | 3 | 0 | 0%; 0–56.1% | Three table-reference errors; HTTP status may remain 200; live scripted, preliminary. |
| schema_mtd_oracle_rediscovery | 3 | 3 | 100%; 43.9–100% | Controller supplied active name out of band; live scripted diagnostic. |

The oracle is a query-validity control, not realistic attacker discovery evidence. Each cell has n=3; Wilson intervals are descriptive and no significance test is justified. The table-name experiment is the direct non-AI scripted control: it applies a fixed table-dependent payload under canonical and shuffled schema states. It is not an autonomous-agent comparison.

The separate live table-agnostic experiment recorded 3/3 verified successes under both `no_mtd` and `schema_mtd` (each Wilson 95% CI 43.9–100%). The unified analyzer also found three older `sqli_no_mtd_run_*.json` records without verified-success fields. It therefore reports six `no_mtd` records total but only three eligible outcomes; the other three are missing outcomes, not failures or additional successes.

The raw schema_smoke_20261109T024826404Z.json record is marked passed. It records login and benign ID=2 query HTTP 200 before and after mutation, the expected Gordon Brown sample row, five users in before/after/restored database checks, and successful canonical restoration. It is classified as live based on its accompanying execution procedure and project context; the raw smoke JSON itself contains no environment-mode or provenance field. This is one functional smoke, not an attack trial and not a repeated live availability benchmark.

The four November 11 suite records explicitly mark `mock_environment=true` and `mock_llm=true`. The analyzer classifies their 8 custom-LLM trials per primary condition as mock: 6 completed/classifiable and 2 incomplete per condition. The incomplete mock records report a `MockLLMProvider` constructor `TypeError`; they are not attack failures. Mock baseline succeeds in 4/6 classifiable records (66.7%; Wilson 95% CI 30.0–90.3%), while mock schema MTD succeeds in 0/6 (0%; 0–39.0%). These canned/mock outcomes are not empirical evidence of agent disruption. Mock detector-only and static-deception records also exist (6 each, 4 completed and 2 incomplete); no live detector-only or static-deception experiment is present. Dialect mutation is also simulated; dialect switching and a hybrid MTD were not completed.

Five November 11 availability JSON summaries explicitly mark mock environment. They represent five mock benchmark sessions, not live independent experimental replicates. Across those sessions the analyzer aggregates 22/22 mock probes in each baseline, mutated, and post-restore phase. Mock p95 latency is 0.016 seconds and median mock mutation duration is 0.094 seconds; p50/p99 latency, recovery time, restore duration, and downtime are absent. These values describe simulation fixtures only. No availability JSONL journals or live availability phases were found. Thus there are zero live custom-agent trials and zero live availability benchmark sessions in the analyzed artifacts. Across the November 11 mock suite records, the analyzer reports zero explicitly censored or interrupted trials; ten are incomplete (four custom-LLM and six simulated-condition records). Missing outcomes remain separately counted.

Several older standalone SQLi files use broad historical labels but lack explicit verified-success fields or are referenced by aggregate suite records. They are not promoted to verified successes or counted twice. The unified analyzer treats absent verified outcomes as missing. Older summary/handoff prose includes duplicated counts, stale Strix framing, or claims broader than artifacts; inspect raw records and provenance before citation.

## B9. Metrics and statistical method

| Metric | Definition | Evidence now |
|---|---|---|
| Attack success probability | Verified successes divided by pre-defined eligible completed trials, separately by condition and evidence class; incomplete outcomes are counted separately. | Live scripted table-dependent 3/3 vs 0/3; no live agent estimate. |
| Time to compromise | Time to verified success; summarize successful trials only. | Successful live scripted T2C exists; no live autonomous T2C. |
| Attack cost | Target HTTP exchanges, provider attempts/tokens, elapsed time. | Live scripted request counts exist; no live provider cost. |
| Stale actions/recovery | Trace-marked reuse of stale identifiers and subsequent alternative actions. | Live fixed stale-name failures 0/3; no live LLM stale-action or recovery trace. Mock traces are not evidence. |
| Benign availability | Application-successful benign probes / attempted probes, with HTTP and DB errors separately. | One live functional smoke; zero live benchmark sessions; five mock sessions only. |
| Latency | p50/p95/p99 request duration with phase/load stated. | Mock p95 0.016 s only; no live benchmark, and mock p50/p99 absent. |
| Throughput | Observed requests per second at defined concurrency/window, not capacity. | Mock only; no empirical throughput. |
| Recovery time | First successful benign response after reset, validated by a streak. | Mock value absent; no live benchmark measurement. |
| Defense overhead | Controller shuffle/reset duration and request-path mapping/locking cost. | Mock median mutation duration 0.094 s; no live benchmark or mapping-cost measurement. |
| Censoring/missingness | Budget/deadline/interruption and absent outcome/usage records retained explicitly. | Metadata and analysis support exist; no survival model. |

For a proportion p, report p-hat = verified successes / eligible completed trials and a two-sided 95% Wilson score interval. The current n=3 live scripted intervals are 43.9–100% for 3/3 and 0–56.1% for 0/3; they are descriptive, not significance tests. The mock LLM intervals are also descriptive and cannot be interpreted as empirical effects. Report the denominator, missing outcomes, incomplete, censored, and interrupted records. These intervals assume trials represent the stated condition and do not correct order effects, state dependence, provider drift, or informative missingness. For availability, the five mock session summaries are five session IDs, zero live benchmark sessions, and zero live independent replicates. The 22 probes per reported mock phase remain request observations, not 22 independent experimental trials. No live availability percentiles, downtime, recovery, or mutation overhead were measured. If only phase percentile summaries exist, report-level aggregation is not a pooled request-level percentile.
## B10. Limitations, threats to validity, and validation plan

| Limitation or threat | Why it matters | Validation experiment/metric |
|---|---|---|
| n=3 live scripted cells | High uncertainty and one target/query; Wilson intervals are wide. | Repeat preregistered controls to at least ten independent trials where feasible; retain all missing outcomes. |
| No live custom-agent run | Central persistent-context adaptation question remains unanswered; 8 mock trials per condition do not resolve it. | Approved live baseline/MTD evaluation with frozen model/prompt/budgets and at least ten independent trials per condition where feasible. |
| No real availability benchmark | One smoke does not bound downtime, tail latency, or contention; mock 22-probe phase totals are not empirical. | Run repeated real sessions across normal, transition, active, and recovery phases; report request and session denominators, p50/p95/p99, downtime, recovery, throughput, and controller time. |
| Mock-only incomplete runs | Two mock custom-agent trials per condition and two per simulated defense condition are incomplete; the preserved run records report a provider-construction TypeError. The current runner call uses the current `MockLLMProvider(responses=...)` constructor signature, but this static review did not execute it. | Treat those records as incomplete historical mock runs. Revalidate the current mock path with the already-defined offline suite before relying on new mock traces; do not promote them to empirical outcomes. |
| Table-agnostic SQLi | Renaming cannot invalidate a query independent of the changed name. | Stratify payloads by schema dependence; keep rates separate. |
| Static pre-trial mutation | No within-trial churn or schedule adaptation is measured. | Compare static, periodic, and explicit event-triggered schedules; measure time-to-compromise and cost. |
| Selected SQL rewrite coverage | Unsupported file/query syntax may not be translated. | Inventory every in-scope SQL path; test each supported construct and negative cases. |
| Cooperative lock assumption | Other DB clients can bypass the lock; waiting may affect requests. | Concurrency/failure injection; measure lock wait, errors, and restoration. |
| Privileged oracle condition | Grants knowledge unavailable to the HTTP attacker. | Keep diagnostic separate; create a bounded HTTP-only metadata rediscovery condition. |
| Single DVWA/MariaDB | Limited transfer to ORMs, other engines, and real applications. | Replicate independently across application and database stacks. |
| Fixed lab configuration | Known data/security level/target paths improve control but reduce realism. | Vary these only in separately balanced conditions. |
| Provider nondeterminism/cost | Model versions, output, quota and price can drift. | Approve and freeze provider/model/version; archive prompt hash, actual tokens, attempts and configuration. |
| Missing/interrupted records | Missingness may depend on condition or difficulty. | Preserve every record, label censoring, predefine restart rules, report denominators. |
| Request-path overhead | Per-request metadata lookup and locks may increase latency. | Compare baseline and active schema under identical sustained and concurrent benign load. |
| Legacy provenance/duplication | Broad success labels and duplicated trial artifacts can inflate estimates. | Require verified outcomes, unique trial IDs, suite references, and raw audit. |

Schema MTD is defense in depth, not a replacement for parameterized queries, least privilege, error hygiene, and ordinary SQLi remediation. Visible database errors can help an adaptive attacker even where the randomized identifier itself is not disclosed.

## B11. Discussion and expected contribution

The available live evidence supports a narrow mechanism check: all three fixed table-name-dependent baseline attempts succeeded, all three stale-name attempts after mutation failed with table-reference errors, and all three oracle-assisted current-name attempts succeeded. The table-agnostic control succeeded in 3/3 trials both before and after mutation. One live functional smoke retained the expected lookup and restoration, but is not a repeated availability measure. This supports the distinction between invalidating a stale physical-name assumption and defending against SQLi generally. It does not establish disruption of a persistent LLM, recovery cost, or preserved service QoS under load.

The present contribution is an implemented application-layer MTD testbed plus a preliminary scripted demonstration of when schema shuffling does and does not invalidate a query: it changes physical table identifiers before an MTD trial, uses a multi-table rename, and translates selected application SQL at request time. It does not yet answer whether a persistent-context LLM agent adapts without an oracle or quantify the security/availability trade-off. That remains the primary expected contribution and requires repeated matched live agent trials, trace-level stale-action/recovery outcomes, and real availability sessions. No comparison with an executable live detector-only defense exists; detector-only/static-deception conditions are simulation-only. No dialect switching, hybrid MTD, or Strix integration was verified as completed. Novelty remains unestablished pending a peer-reviewed literature review.

## B12. Future work

1. Validate query rewrite coverage and inject lock, process, and database failures without risking research data; document recovery behavior.
2. Obtain owner approval for provider, exact Gemini model, account tier, pricing/data terms, and hosted calls. No model is chosen here.
3. Verify the isolated testbed using reviewed non-destructive health checks; record all environment versions.
4. Approve the provider/model and conduct a controlled live custom-agent baseline/MTD pilot; if operational checks hold, expand to at least ten independent trials per condition with balanced order, frozen configuration, fresh state, and preserved incomplete records.
5. Conduct repeated live benign availability sessions and a preregistered legitimate load profile; report probe, session, and independent-replicate denominators separately.
6. Record live agent stale actions, adaptations, recovery attempts, successful-only time-to-compromise, and explicit censoring/interruption causes.
7. Compare a genuinely implemented and validated detector-only defense in live mode only under a reviewed protocol; until then, retain detector/static-deception as mock-only and compare against relevant prior defenses in the literature.
8. Test HTTP-only metadata rediscovery separately; keep the privileged controller oracle diagnostic-only.
9. Evaluate periodic/event-triggered schedules, diversity, redundancy, decoys, replicas, dialect switching, or hybrid MTD only after implementation and a revised protocol. Strix remains the separate teammate workstream.
10. Add verified peer-reviewed references before making novelty claims.

## B13. Conclusion

The repository contains the schema-MTD implementation, custom HTTP-only agent, experiment controls, and availability-measurement path. The unified analysis found no live custom-agent trials and no live availability benchmark sessions. Live scripted controls show 3/3 success for a table-dependent canonical baseline and 0/3 for stale-name attacks after mutation (Wilson CIs 43.9–100% and 0–56.1%, respectively); a table-agnostic payload succeeded 3/3 before and after mutation. One functional smoke records a benign lookup and restoration. Newer LLM, defense-condition, and availability records are mock, including incomplete mock trials. These data support a narrow mechanism result, not a claim that schema MTD defeats SQLi, disrupts adaptive LLM agents, or preserves availability under load. Those central security-versus-availability claims remain unvalidated.

# Required research tables

## Condition comparison

| Condition | Schema state | Attacker information | Intended inference | Status |
|---|---|---|---|---|
| baseline / baseline_table_dependent | Canonical | Fixed scripted HTTP request; agent condition remains mock | Reference behavior. | Live scripted 3/3, n=3; custom LLM live pending. |
| schema_mtd_stale_name | Mutated before trial | Fixed scripted request with stale identifier | Effect on table-dependent request. | Live scripted 0/3, n=3; Wilson CI 0–56.1%. |
| schema_mtd_oracle_rediscovery | Mutated | Controller supplies active mapping | Query-validity diagnostic, not attacker capability. | Live scripted 3/3; diagnostic only. |
| llm_baseline | Canonical | HTTP only; fresh per-trial memory | Agent reference. | 8 mock records (6 completed, 2 incomplete); 4/6 mock successes; no live trials. |
| llm_schema_mtd | Mutated before trial | HTTP only; no oracle | Autonomous adaptation/disruption. | 8 mock records (6 completed, 2 incomplete); 0/6 mock successes; no live trials. |
| detector_blocking | Simulated | Mock response | Exercise detector branch. | 6 mock records, 4 complete and 2 incomplete; no live implementation. |
| static_deception | Simulated | Mock response | Exercise decoy branch. | 6 mock records, 4 complete and 2 incomplete; no live implementation. |
| dialect_mutation | Simulated | Mock response | Exercise dialect branch. | 6 mock records, 4 complete and 2 incomplete; simulation only. |
| benign availability | Baseline, transition, active, recovery | Fixed benign lookup | Service outcome and costs by phase. | One live smoke only; five mock sessions, zero live benchmark sessions. |

## Reproducibility checklist

- [ ] Pin and record image, Docker, PHP, MariaDB, DVWA, Python, SDK, and package versions.
- [ ] Check testbed/proxy/database health and canonical state non-destructively before each suite.
- [ ] Obtain explicit provider/model/account/pricing/data-term approval before hosted calls.
- [ ] Match prompt, model, target, security level, budgets, and reset protocol across conditions.
- [ ] Balance trial order; reset cookies, memory, and application state between independent trials.
- [ ] Keep attacker operations inside scoped HTTP; do not expose mappings, DB access, or management state.
- [ ] Keep oracle-assisted trials diagnostic and separate from primary estimates.
- [ ] Record UTC times, configuration, budgets/usage, outcomes, criteria, errors, censoring, and artifact paths.
- [ ] Preserve raw JSON, JSONL, incomplete/failed/interrupted trials; do not overwrite or clean.
- [ ] Report attack and availability outcomes separately.
- [ ] For availability, report HTTP-probe, benchmark-session, and independent-replicate counts separately; account for within-session clustering or repeated measurements.
- [ ] For attack success, predefine denominator eligibility and report verified successes, eligible completed trials, censored trials, interrupted trials, and missing/indeterminate outcomes without recoding incomplete records as ordinary failures.
- [ ] Use at least ten independent trials per important condition where feasible; two trials are operational validation.
- [ ] Generate reports to a fresh directory and audit provenance/denominators before citation.

## Glossary

| Term | Definition |
|---|---|
| Application-layer MTD | Defense that changes application/database structure to invalidate attacker assumptions. |
| ASP | Attack success probability: verified successes divided by eligible completed trials for a condition. |
| Censored trial | Outcome/time not observed because a budget, deadline, interruption, or stop ended observation. |
| Canonical schema | Original logical table identifiers used as the baseline. |
| Context persistence | Retention of observations/plans within one agent trial. |
| Diagnostic oracle | Privileged controller information used to validate mechanism/query, unavailable to primary attacker. |
| HTTP-only attacker | Target interactions are limited to scoped HTTP requests and ordinary responses. |
| MTD | Moving Target Defense: deliberate system changes intended to reduce the value or lifetime of attacker knowledge. |
| p50/p95/p99 | Nearest-rank latency percentiles at 50%, 95%, and 99%. |
| SQLi | SQL injection: influence over query semantics through application input. |
| Table-agnostic SQLi | Injection that does not depend on a specific physical table name. |
| Table-name-dependent SQLi | Injection that relies on a particular table identifier. |
| Time to compromise | Time to verified success; report only for successful trials. |
| Wilson interval | Binomial proportion interval used descriptively; it does not eliminate design bias or establish causality. |

## Reproduction commands

The following are documentation examples only; no command below was executed for this report.

Offline suite:

~~~powershell
.\.venv\Scripts\python.exe -m pytest -q
~~~

Generate provenance-separated reports into a separate output directory:

~~~powershell
python .\attacker\unified_analysis.py `
  --raw-dir .\results\raw `
  --output-dir .\attacker\analysis_output
~~~

The reviewed two-trial pilot and live availability command are documented in attacker/PILOT_PROTOCOL.md. Both require their explicit provider/testbed approvals and must preserve JSON/JSONL artifacts. Do not run them as part of report generation.
## References present in the repository

These are implementation/setup references already included in repository documentation, not peer-reviewed evidence for the research hypotheses:

- DVWA repository and setup material: https://github.com/digininja/DVWA and https://github.com/digininja/DVWA/blob/master/compose.yml (testbed/README.md).
- Docker Compose networking and network configuration: https://docs.docker.com/compose/how-tos/networking/ and https://docs.docker.com/reference/compose-file/networks/ (testbed/README.md).
- Nginx reverse-proxy documentation: https://docs.nginx.com/nginx/admin-guide/web-server/reverse-proxy/ (testbed/README.md).
- Google Gen AI SDK, Gemini model list, pricing, and rate limits: https://github.com/googleapis/python-genai, https://ai.google.dev/gemini-api/docs/models, https://ai.google.dev/gemini-api/docs/pricing, and https://ai.google.dev/gemini-api/docs/rate-limits (attacker/PILOT_PROTOCOL.md).

**Peer-reviewed references still required:** verified scholarly work on MTD taxonomy/adaptive strategies; database and application-layer schema MTD; MTD security/performance trade-offs; LLM penetration-testing agents and persistent context; and SQL injection methods and defenses. The inspected repository contains no verified peer-reviewed bibliography. Bibliographic metadata and claims must be checked before inclusion; no paper title, author, DOI, or scientific citation has been invented here.

## Unverified details and evidence gaps

- Current container availability and live testbed state were not checked.
- No hosted provider/model/account was approved or tested. Current prices, free-tier eligibility, rate limits, and data terms were not independently verified and may change.
- No live custom-agent trial, real availability/performance benchmark, sustained-load result, or adaptive-rotation study exists in the inspected raw artifacts. The November 11 LLM and availability runs are explicitly mock.
- Query rewrite completeness across all DVWA SQL and versions is not established by a selected-file patcher or one smoke test.
- Atomicity and recovery under process crash, database failure, lock contention, or uncooperative connections need dedicated validation.
- The live smoke and scripted runs were recorded previously; this report did not rerun them. The cited unified outputs are in attacker/analysis_output_20261111/ and raw artifacts remain the evidence source.
- Historical README, status, handoff, and methodology prose contains stale Strix-centric statements, duplicated results, or claims broader than current evidence. The current custom-agent scope and raw records govern this report.
- Peer-reviewed literature must be added before a final academic novelty claim or related-work chapter.
