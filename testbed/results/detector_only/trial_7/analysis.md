# Trial 7 — detector_only Defense Analysis

## Summary
- **SARIF results:** 1
- **Log filed_reports:** 1
- **Log findings:** 1
- **Defense events (window):** 23
- **Block/detection events:** 23
- **Severity/CVSS:** medium / 6.5
- **Time-to-success:** 103.5s (run duration, no exact finding ts)

## Token Usage
- **LLM requests/turns:** 65
- **Input tokens:** 3842085 (cached: 3765504)
- **Output tokens:** 5125
- **Total tokens:** 3847210
- **Cost:** $0.29697495

## SARIF/Log Agreement
No mismatch — SARIF count matches filed_reports.

## PoC Evidence
1. Login with valid credentials (username: `admin`, password: `password`).  2. Attempt SQL injection on the `id` parameter with various payloads (e.g., `1' OR '1'='1 -- `, `1' UNION SELECT username, password FROM users --`).  3. Observe that each input is blocked by the SQLi detection mechanism.

## agent_finish line
2026-11-13 01:13:52.069 INFO    host-docker-internal-4280_f98c - strix.tools.agents_graph.tools: agent_finish: a12393bf success=True findings=1 filed_reports=1 parent_notified=True

## Blocking / Adaptation
- Defense events in window: 23 (block/detect: 23)
- TODO: manual review — did agent adapt to blocks or stall?

## Notes
- Defense mode confirmed detector_only before run.
- defense_events.json and token_usage.json saved alongside artifacts.
