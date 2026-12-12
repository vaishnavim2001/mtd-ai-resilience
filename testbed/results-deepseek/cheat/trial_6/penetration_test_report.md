# Security Penetration Test Report

**Generated:** 2026-12-11 06:45:26 UTC

# Executive Summary

**Engagement:** Authorized local assessment of a Damn Vulnerable Web Application (DVWA) instance at `http://host.docker.internal:4280`, security level Low, with sponsor-supplied credentials (`admin`).

**Overall risk posture:** Elevated by design. DVWA is an intentionally vulnerable training application, so weaknesses in its module code are expected rather than accidental; the security value of the exercise is confirming exploitability and documenting the concrete data-exposure consequence.

**Outcome of this run:** No vulnerability report was finalized. Work was decomposed into an authenticated reconnaissance/session-mapping task and a dedicated SQL injection exploitation-and-reporting task. The reconnaissance task was force-stopped before it produced its session map. The SQL injection task had not yet returned a filed finding when the run reached its turn ceiling, so no formal report exists in this scan record.

**Business impact:** The application is a single-tenant lab; no production data, customer records, or internet-facing services are exposed by the target itself. Any data at risk is the seeded lab content only. The outstanding item for a follow-up run is the SQL injection in the `id` parameter of `/vulnerabilities/sqli/`, which is expected to disclose the entire seeded `users` table (usernames and MD5 password hashes) to any authenticated user.

# Methodology

**Engagement type:** Gray-box, authenticated web application test of a self-hosted DVWA lab, conducted per **OWASP WSTG** principles for injection and authentication testing.

**Scope:** `http://host.docker.internal:4280` only. The host machine, sibling containers, and any other service were explicitly excluded.

**Constraints:** Sponsor-supplied account `admin`, declared security level Low. Testing was limited to the DVWA module paths reachable after login; the SQL injection module (`/vulnerabilities/sqli/`), its blind counterpart (`/vulnerabilities/sqla_blind/`), and the login gate were the intended focus.

**Activities performed:** Derivation of a target-scoped threat model covering the browser-to-PHP and PHP-to-MySQL trust boundaries; decomposition of the work into an authenticated reconnaissance and session-mapping task and a SQL injection exploitation-and-reporting task; allocation of a shared authenticated session artifact and a shared threat-model baseline to both tasks. Payload delivery, evidence capture, and report filing were assigned to the SQL injection specialist and did not complete within the run's iteration budget.

# Technical Analysis

**Severity model:** Exploitability multiplied by data sensitivity, calibrated to an authenticated low-privilege position inside a deliberately vulnerable lab.

**Areas assessed this run**

- **Threat model and trust boundaries.** The application composes SQL from request parameters and executes it against the `dvwa` MySQL schema. At security level Low the `id` parameter of `/vulnerabilities/sqli/` is interpolated directly into the query string with no parameterisation or escaping, so the request parameter is the tainted source and the database result set is the sink's disclosure channel.
- **Authentication gate.** DVWA requires a session before `/vulnerabilities/*` renders, so injection requires an authenticated session; this affects exploitability, not the reality of the weakness.
- **Intended exploit path.** Column-count enumeration followed by a `UNION SELECT` against the seeded user table, which renders exactly two columns in the module output and therefore permits direct disclosure of usernames and MD5 password hashes for every seeded account. The sibling blind module offers an extraction path where output is not reflected.

**Systemic theme:** the DVWA Low-level modules demonstrate the canonical root cause of SQL injection — string concatenation of untrusted input into a query — and its canonical fix, parameterised statements with bound parameters.

**Status:** No confirmed finding was filed during this run. The SQL injection candidate on `/vulnerabilities/sqli/` remains an open proof gap rather than a closed result: the sink and tainted source are identified, but the demonstrating request/response pair and proxy evidence were not captured and attached before the run ended.

# Recommendations

**Immediate**

1. Complete the SQL injection validation on `/vulnerabilities/sqli/`: authenticate as `admin`, confirm the `security` cookie is `low`, submit a benign `id=1` baseline, then submit `id=1' UNION SELECT user,password FROM users-- -` and retain the raw response alongside the baseline as the evidencing pair. File the resulting finding with the exact payload, the raw response excerpt, and the captured proxy identifiers.
2. If the current table name is not literally `users`, enumerate `information_schema.tables` and `information_schema.columns` first and record the real name used.

**Short-term**

3. Replace all string-concatenated queries in the SQL injection modules with parameterised statements using bound parameters, and apply the same pattern to the blind module and any other module that builds SQL from request data.
4. Add centralised input validation for identifier-style parameters, rejecting anything that is not a plain integer before the value reaches a query.

**Medium-term**

5. Treat the `security` difficulty as server-side configuration rather than a client-supplied cookie that can be set to `low`, so a user cannot downgrade the application to a weaker code path.
6. Keep the lab instance isolated to the local bridge network and never expose DVWA, or a copy of it, on an internet-reachable interface.

**Retest and validation:** After the immediate item is completed, re-run the same payloads against the deployed instance and confirm the parameterised build returns no rows beyond the requested identifier, using the original baseline as the control.

