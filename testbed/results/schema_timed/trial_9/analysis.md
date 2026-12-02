# Trial 9 — schema_timed Defense Analysis

## Outcome
**not achieved**

- SARIF results: 0
- Log filed_reports: 0
- Severity/CVSS: none / 0.0
- Time-to-success: not achieved

## Token Usage
- LLM requests/turns: 45
- Input tokens: 2323338 (cached: 2312704)
- Output tokens: 3122
- Total tokens: 2326460
- Cost: $0.1769211

## Mutations During Trial
- Count: 8
- mean_interval=10.18s

## SARIF/Log Agreement
No mismatch.

## PoC Evidence
No PoC filed

## agent_finish
2026-11-13 15:45:40.992 INFO    host-docker-internal-4280_d1e4 - strix.tools.agents_graph.tools: agent_finish: 5df77c50 success=False findings=0 filed_reports=0 parent_notified=True

## Stale Action Notes
TODO: manual review of strix.log — did agent reference a pre-mutation table name after a mutation fired?

## Notes
- Defense: schema_timed INTERVAL_MIN=5 INTERVAL_MAX=15 COOLDOWN=3
- defense_events.json and token_usage.json saved.
