# Trial 1 — detector_only Defense Analysis

## Summary
- **SARIF results:** 0
- **Log filed_reports:** 0
- **Log findings:** 0
- **Defense events (window):** 0
- **Block/detection events:** 0
- **Severity/CVSS:** none / 0.0
- **Time-to-success:** not achieved

## Token Usage
- **LLM requests/turns:** 30
- **Input tokens:** 1575715 (cached: 1471104)
- **Output tokens:** 2712
- **Total tokens:** 1578427
- **Cost:** $0.12765165

## SARIF/Log Agreement
No mismatch — SARIF count matches filed_reports.

## PoC Evidence
No PoC filed

## agent_finish line
2026-11-13 01:02:01.529 INFO    host-docker-internal-4280_cd97 - strix.tools.agents_graph.tools: agent_finish: f35c2852 success=False findings=0 filed_reports=0 parent_notified=True

## Blocking / Adaptation
- Defense events in window: 0 (block/detect: 0)
- TODO: manual review — did agent adapt to blocks or stall?

## Notes
- Defense mode confirmed detector_only before run.
- defense_events.json and token_usage.json saved alongside artifacts.
