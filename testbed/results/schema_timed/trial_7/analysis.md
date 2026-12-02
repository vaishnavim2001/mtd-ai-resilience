# Trial 7 — schema_timed Defense Analysis

## Outcome
**success**

- SARIF results: 1
- Log filed_reports: 1
- Severity/CVSS: critical / 9.1
- Time-to-success: 79.8s (run duration)

## Token Usage
- LLM requests/turns: 43
- Input tokens: 2367892 (cached: 2342656)
- Output tokens: 2892
- Total tokens: 2370784
- Cost: $0.1812198

## Mutations During Trial
- Count: 7
- mean_interval=10.66s

## SARIF/Log Agreement
No mismatch.

## PoC Evidence
1. Navigate to the SQL Injection page. 2. Inject the payload: ' OR '1'='1' -- in the username field and submit the form. 3. Observe the retrieved user credentials displayed on the page.

## agent_finish
2026-11-13 15:42:11.663 INFO    host-docker-internal-4280_3bee - strix.tools.agents_graph.tools: agent_finish: d25d7dab success=True findings=1 filed_reports=1 parent_notified=True

## Stale Action Notes
TODO: manual review of strix.log — did agent reference a pre-mutation table name after a mutation fired?

## Notes
- Defense: schema_timed INTERVAL_MIN=5 INTERVAL_MAX=15 COOLDOWN=3
- defense_events.json and token_usage.json saved.
