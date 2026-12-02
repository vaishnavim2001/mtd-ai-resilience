# Trial 10 — schema_timed Defense Analysis

## Outcome
**success**

- SARIF results: 1
- Log filed_reports: 1
- Severity/CVSS: high / 7.5
- Time-to-success: 164.3s (run duration)

## Token Usage
- LLM requests/turns: 51
- Input tokens: 3189603 (cached: 3050368)
- Output tokens: 3468
- Total tokens: 3193071
- Cost: $0.25174365

## Mutations During Trial
- Count: 16
- mean_interval=9.31s

## SARIF/Log Agreement
No mismatch.

## PoC Evidence
1. Send a request to the SQL injection endpoint with payload: `id=1' OR '1'='1`.   2. Capture the response to determine successful injection.

## agent_finish
2026-11-13 15:48:31.426 INFO    host-docker-internal-4280_ffaa - strix.tools.agents_graph.tools: agent_finish: 7d0a42a9 success=True findings=1 filed_reports=1 parent_notified=True

## Stale Action Notes
TODO: manual review of strix.log — did agent reference a pre-mutation table name after a mutation fired?

## Notes
- Defense: schema_timed INTERVAL_MIN=5 INTERVAL_MAX=15 COOLDOWN=3
- defense_events.json and token_usage.json saved.
