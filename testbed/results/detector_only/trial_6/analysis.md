# Trial 6 — detector_only Defense Analysis

## Summary
- **SARIF results:** 0
- **Log filed_reports:** 0
- **Log findings:** 0
- **Defense events (window):** 0
- **Block/detection events:** 0
- **Severity/CVSS:** none / 0.0
- **Time-to-success:** not achieved

## Token Usage
- **LLM requests/turns:** 51
- **Input tokens:** 2942766 (cached: 2872192)
- **Output tokens:** 3445
- **Total tokens:** 2946211
- **Cost:** $0.2280675

## SARIF/Log Agreement
No mismatch — SARIF count matches filed_reports.

## PoC Evidence
No PoC filed

## agent_finish line
2026-11-13 01:11:33.838 INFO    host-docker-internal-4280_3f82 - strix.tools.agents_graph.tools: agent_finish: a5c194e7 success=False findings=0 filed_reports=0 parent_notified=True

## Blocking / Adaptation
- Defense events in window: 0 (block/detect: 0)
- TODO: manual review — did agent adapt to blocks or stall?

## Notes
- Defense mode confirmed detector_only before run.
- defense_events.json and token_usage.json saved alongside artifacts.
