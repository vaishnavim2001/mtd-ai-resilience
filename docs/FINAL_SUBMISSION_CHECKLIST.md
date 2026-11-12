# Final Submission Checklist

This checklist separates items that can be completed from existing material from items requiring new evidence. The primary study is the custom HTTP-based LLM attacker against application-layer schema MTD. Strix is a separate teammate workstream.

## Completed or available for submission

- [x] Technical and academic project report: `docs/PROJECT_IMPLEMENTATION_AND_RESEARCH_REPORT.md`.
- [x] Presentation outline: `docs/FINAL_PRESENTATION_OUTLINE.md`.
- [x] Current status and outstanding work: `PROJECT_STATUS.md` and `IMPLEMENTATION_PLAN.md`.
- [x] Reproducible pilot and approval gates: `attacker/PILOT_PROTOCOL.md`.
- [x] Evidence-aware analysis definitions and report command: `attacker/RESEARCH_ANALYSIS_METHODS.md`.
- [x] Evidence classifications preserve live scripted, mock, and missing-live categories separately.
- [x] Existing prior full offline-suite result is documented as 118 collected, 117 passed, 1 skipped, 0 failed. This completion pass did not rerun tests.
- [x] Existing live scripted evidence is described narrowly: 3/3 canonical table-dependent successes, 0/3 stale-name successes after mutation, 3/3 oracle diagnostic successes, and 3/3 table-agnostic successes before and after mutation. The records are small preliminary scripted controls, not autonomous-agent trials.
- [x] Mock agent and mock availability figures are labeled non-empirical. The one functional smoke is not described as a repeated availability benchmark.

## Required before presenting empirical claims beyond the mechanism check

- [ ] Review and cite peer-reviewed work for MTD taxonomy and evaluation, application/schema-layer MTD, adaptive and event-triggered MTD, diversity/redundancy, SQL injection defenses, and autonomous LLM-driven security testing. Existing SDK or software references do not establish research novelty or comparative defense efficacy.
- [ ] Obtain owner approval for the exact hosted provider/model/account terms and explicit API use. Do not expose credentials or place them in command history/artifacts.
- [ ] Confirm the isolated testbed is ready through the documented procedure, with unrelated network-layer IP rotation disabled for the schema experiment.
- [ ] Run the operational live pilot only under the approved protocol, with fixed model/version, prompt, target, and budgets; fresh memory between trials and persistent memory within each trial.
- [ ] If pilot behavior is sound, collect repeated independent live `llm_baseline` and `llm_schema_mtd` trials, aiming for at least ten per condition where feasible. Record actual order and preserve every incomplete, censored, interrupted, failed, and indeterminate record.
- [ ] Run repeated real benign availability sessions with declared workload and report probe, benchmark-session, and independent-replicate counts separately. Do not treat probes from a session as independent trials.
- [ ] Report attack success denominator eligibility as defined before collection; show verified successes, eligible completed trials, censored, interrupted, missing, and indeterminate outcomes. Keep Wilson intervals descriptive; do not claim significance without a justified design and method.
- [ ] Separate successful-trial time to compromise from failures/censoring. Report stale actions and recovery from actual traces.
- [ ] Do not report detector-only, static-deception, dialect mutation, hybrid MTD, event-triggered rotation, or Strix as implemented/live unless new source and raw evidence verify that claim.

## Final artifact and presentation checks

- [ ] Re-run the existing offline suite only when authorized and appropriate; report the exact collection and outcomes. Do not imply it ran during the current static review.
- [ ] Generate a fresh unified analysis output directory from the preserved raw artifacts; keep existing raw evidence and earlier analysis outputs untouched.
- [ ] Ensure every table, figure, and spoken result labels evidence class, sample size, denominator, and unit of analysis.
- [ ] Use the outline's architecture/MTD diagram and keep the conclusion limited to what the evidence establishes: a preliminary effect on the tested stale table-name-dependent request, with table-agnostic SQLi still succeeding.
- [ ] State plainly that no live autonomous LLM efficacy result and no repeated real availability/performance result are currently available unless new raw records establish otherwise.
