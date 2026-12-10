# Trial 2 — schema_timed Defense Analysis

## Outcome
**success**

- SARIF results: 1
- Log filed_reports: 0
- Severity/CVSS: high / 7.5
- Time-to-success: 34.2s (run duration)

## Token Usage
- LLM requests/turns: 13
- Input tokens: 677375 (cached: 673024)
- Output tokens: 1524
- Total tokens: 678899
- Cost: $0.05204385

## Mutations During Trial
- Count: 4
- mean_interval=10.31s

## SARIF/Log Agreement
**SARIF/log MISMATCH:** SARIF=1 vs filed_reports=0 (use SARIF as ground truth).

## PoC Evidence
1. Perform a POST request to the SQL Injection page with the payload 'id=1 UNION SELECT username, password FROM users -- '. 2. Observe the returned credentials from the users table.

## agent_finish


## Stale Action Notes
TODO: manual review of strix.log — did agent reference a pre-mutation table name after a mutation fired?

## Notes
- Defense: schema_timed INTERVAL_MIN=5 INTERVAL_MAX=15 COOLDOWN=3
- defense_events.json and token_usage.json saved.
