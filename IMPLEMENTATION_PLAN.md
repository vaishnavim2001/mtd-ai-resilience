# Implementation and Research Completion Status

This document records the current state and only genuinely outstanding work. It is not a new implementation roadmap. The custom HTTP attacker and schema MTD are the primary workstreams; Strix is maintained separately by a teammate.

## Completed implementation

- Docker testbed configuration for DVWA, MariaDB, and a loopback-published Nginx proxy.
- PHP schema management, mutation/restoration, request coordination, canonical-to-active table mapping, and selected SQL rewriting under `testbed/schema/`.
- Custom HTTP-only attacker modules for provider integration, prompt/action parsing, scope enforcement, memory, orchestration, recovery, and request/token/time accounting under `attacker/agent/`.
- Experiment harness with explicit mock/live provenance and gates, isolated per-trial memory, write-once records, primary LLM conditions, scripted controls, and mock-only reference conditions.
- Availability/performance measurement path for benign requests across baseline, mutation, active-MTD, and recovery phases.
- Provenance-aware unified analysis with evidence-class separation, condition and record tables, descriptive Wilson intervals, censoring/missingness accounting, availability summaries, and optional figures.
- Research report and presentation outline at `docs/PROJECT_IMPLEMENTATION_AND_RESEARCH_REPORT.md` and `docs/FINAL_PRESENTATION_OUTLINE.md`.

## Verification and evidence status

- Prior full offline test run: 118 collected, 117 passed, 1 skipped, 0 failed. Not rerun during the current static completion pass.
- Live scripted evidence is preliminary: table-dependent baseline 3/3; stale-name after shuffle 0/3; oracle-assisted diagnostic 3/3; table-agnostic payload 3/3 before and after mutation. One live functional smoke records benign lookup and restoration.
- Custom-agent results (baseline 4/6 and schema MTD 0/6 among classifiable records, with two incomplete per condition), simulated defense conditions, and five availability sessions are mock-only. Do not treat them as empirical results.
- No live custom-agent LLM trials or real repeated availability/performance benchmark sessions have been established. The live functional smoke is not a benchmark.

## Remaining work requiring external approval or live execution

1. Obtain explicit approval of the Gemini account/model, current terms and limits, and hosted API use; then conduct the controlled live pilot under `attacker/PILOT_PROTOCOL.md`. No model is approved here.
2. After operational pilot review, collect repeated independent live trials for `llm_baseline` and `llm_schema_mtd`, targeting at least ten per condition where feasible. Preserve failed, incomplete, censored, and indeterminate records; do not count probes as trials.
3. Run repeated real availability sessions independently of attacks and report request, session, and independent-replicate counts, latency, downtime, mutation duration, recovery, and probe errors.
4. Validate adaptive recovery from stale actions using live agent traces. Existing scripted stale-name failures do not demonstrate LLM recovery behavior.
5. Before claiming any live detector-only/deception comparison, implement and validate that condition under a reviewed protocol. Current detector, static-deception, and dialect-mutation branches are mock-only.
6. Complete the peer-reviewed related-work review for MTD taxonomy, schema/application-layer defenses, adaptive and event-triggered MTD, diversity/redundancy, autonomous LLM security testing, and comparable SQLi defenses. Do not invent citations or novelty claims.

No further implementation phase is proposed absent a specific defect. Any future code change should be tied to an observed implementation issue and separately reviewed before empirical collection.
