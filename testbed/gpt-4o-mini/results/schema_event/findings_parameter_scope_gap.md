# Finding: Detection Parameter Scope Gap

**Date observed:** 2026-11-13  
**Trial demonstrating bypass:** schema_event/trial_5  
**Affected conditions:** detector_only, schema_event  
**Unaffected condition:** schema_timed (not detection-gated)

## What was found

The experimental SQLi detector only inspects the `id` parameter. Any SQLi payload submitted via a different field (`password`, `username`, `search`, etc.) is invisible to the detector — no detection event fires, no mutation is triggered.

## Exact detection code

`testbed/schema/defense.php`, shared by both `detector_only` and `schema_event` modes:

```php
$id = $_GET['id'] ?? $_POST['id'] ?? null;
$detected = $id !== null && (!is_string($id) || !preg_match('/^[0-9]+$/D', $id));
```

The check is hardcoded to `id`. It also only runs for four URL paths:
`/vulnerabilities/sqli/`, `/vulnerabilities/sqli/index.php`,
`/vulnerabilities/sqli_blind/`, `/vulnerabilities/sqli_blind/index.php`.

## Trial 5 demonstration

Strix submitted a tautology payload (`1' OR '1'='1`) via the `password` field on the login page — a path and parameter outside the detector's scope. Result:

- Detections: 0
- Mutations: 0
- Schema at trial start: `mtd_u_88e0219c093f2c03` (carried over from trial_4)
- Outcome: success (tautology bypasses schema shuffling regardless; schema state irrelevant here)

The agent never triggered the detector, so schema_event and detector_only provided no protection.

## Applicability

| Condition | Detection-gated? | Affected by gap? |
|---|---|---|
| `detector_only` | Yes — block fires only on detection | Yes |
| `schema_event` | Yes — mutation fires only on detection | Yes |
| `schema_timed` | No — mutations fire on wall-clock interval | No |
| `schema_hybrid` | Partially — timed path unaffected; event path affected | Partial |

## Note for writeup

This is a known, intentional limitation of the lab detector: it is "a deliberately simple, fixed lab detector" (code comment). It does not claim to cover all SQLi surfaces. The gap is disclosed here as an observed bypass route, not a flaw in the MTD mechanism itself — schema shuffling still obstructs UNION SELECT on the `id` path once detection fires. The more fundamental finding is that event-based MTD (schema_event) inherits all detection blind spots, while timed MTD (schema_timed) does not.
