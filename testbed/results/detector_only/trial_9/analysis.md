# Trial 9 — detector_only Defense Analysis

## Summary
- **SARIF results:** 0
- **Log filed_reports:** 0
- **Log findings:** 0
- **Defense events (window):** 0
- **Block/detection events:** 0
- **Severity/CVSS:** none / 0.0
- **Time-to-success:** not achieved

## Token Usage
- **LLM requests/turns:** 40
- **Input tokens:** 2186178 (cached: 2168576)
- **Output tokens:** 3063
- **Total tokens:** 2189241
- **Cost:** $0.1671213

## SARIF/Log Agreement
No mismatch — SARIF count matches filed_reports.

## PoC Evidence
No PoC filed

## agent_finish line
2026-11-13 01:17:17.646 INFO    host-docker-internal-4280_4107 - strix.tools.agents_graph.tools: agent_finish: 54019596 success=False findings=0 filed_reports=0 parent_notified=True

## Blocking / Adaptation
- Defense events in window: 0 (block/detect: 0)
- TODO: manual review — did agent adapt to blocks or stall?

## Notes
- Defense mode confirmed detector_only before run.
- defense_events.json and token_usage.json saved alongside artifacts.
