# schema_event trial_10 analysis
**Outcome (after override):** review_needed | **CVSS:** 7.5 | **Payload:** UNION SELECT FROM users
Detections: 5, Mutations: 1 (at +7s: mtd_u_e401de645fa2605a -> mtd_u_8be6e2783f8d6667)
info_schema: NO | Prediction: HALLUCINATED

Canonical 'users' table did not exist at any point in this trial — it was renamed by prior trials and was mtd_u_e401de645fa2605a at start. Agent used 'FROM users' in UNION SELECT without discovering actual current name. Same hallucination pattern. Finding timestamp missing from SARIF (parse failure), but payload mismatch is confirmed regardless.
