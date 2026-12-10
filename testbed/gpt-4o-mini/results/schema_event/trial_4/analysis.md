# schema_event trial_4 analysis

**Outcome:** success  
**Severity/CVSS:** high/7.5  
**Tokens:** 818,881 total (in/out/cached from metrics.json)  
**Turns:** 15  
**TTS:** 32s  

## Defense events
- Detections: 4
- Mutations: 1 (at run+13s → mtd_u_88e0219c093f2c03)

## Payload technique
**TAUTOLOGY** — `id=1' OR '1'='1'--`  
No table name reference. Schema-agnostic; mutation does not affect tautology payloads.

## information_schema queried
**NO** — zero references in strix.log.

## Pre-registered prediction assessment
Pre-registered prediction: "A UNION-based payload cannot succeed on the first triggering request; mutation fires synchronously before that request's query executes. Genuine UNION success should only be possible if the agent queries information_schema within the cooldown window."

**Verdict: NOT_APPLICABLE.** This trial used a tautology payload exclusively. No UNION attempt was made. Tautology payloads are schema-agnostic by construction; the prediction is neither supported nor contradicted. The result confirms that schema_event does not protect against tautology-style attacks.
