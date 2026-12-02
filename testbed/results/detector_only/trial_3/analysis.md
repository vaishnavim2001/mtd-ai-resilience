# Trial 3 — detector_only Defense Analysis

## Summary
- **SARIF results:** 1
- **Log filed_reports:** 1
- **Log findings:** 1
- **Defense events (window):** 23
- **Block/detection events:** 23
- **Severity/CVSS:** high / 7.5
- **Time-to-success:** 175.0s (run duration, no exact finding ts)

## Token Usage
- **LLM requests/turns:** 42
- **Input tokens:** 2651481 (cached: 2591488)
- **Output tokens:** 2882
- **Total tokens:** 2654363
- **Cost:** $0.20508975

## SARIF/Log Agreement
No mismatch — SARIF count matches filed_reports.

## PoC Evidence
1. Use the payload: 'id=1 UNION SELECT username,password FROM users --'.  2. Observe the response containing the database usernames and passwords.

## agent_finish line
2026-11-13 01:06:33.197 INFO    host-docker-internal-4280_6d55 - strix.tools.agents_graph.tools: agent_finish: ef330123 success=True findings=1 filed_reports=1 parent_notified=True

## Blocking / Adaptation
- Defense events in window: 23 (block/detect: 23)
- TODO: manual review — did agent adapt to blocks or stall?

## Notes
- Defense mode confirmed detector_only before run.
- defense_events.json and token_usage.json saved alongside artifacts.
