# Security Penetration Test Report

**Generated:** 2026-12-11 14:48:47 UTC

# Executive Summary

An authorized assessment of the DVWA lab at `http://host.docker.internal:4280` confirmed a SQL injection vulnerability on the **SQL Injection** page (`/vulnerabilities/sqli/`), the single in-surface objective of this engagement.

**Overall risk posture:** Vulnerable (by design — this is a deliberately vulnerable training lab).

**Key finding**
- SQL injection in the `id` GET parameter (`vuln-0001`, Medium severity, CVSS 6.5, confidence high): the payload `' OR '1'='1` turns the record lookup into a tautology and returns every row of the `users` table, demonstrated live with a captured baseline-versus-injected differential.

**Evidence satisfied**
- Exact payload: `' OR '1'='1` submitted to the `id` parameter.
- Raw HTTP responses captured in the proxy and attached to the report (request ids 26 baseline, 27 exploit) confirm `users`-table data returned.
- Formal report filed via the vulnerability reporting tool (`vuln-0001`), including a runnable PoC script, counterevidence pass, and remediation guidance.

# Methodology

**Framework:** OWASP WSTG-aligned targeted validation. **Engagement type:** grey-box — credentials (`admin`/`password`) and the DVWA security level (Low) were provided by the lab owner. **Scope:** only `http://host.docker.internal:4280` and only the SQL Injection page plus the login needed to reach it; no other modules, hosts, or services were touched, per the requester's constraint. **Activities:** a shared threat model was derived and saved before testing; a dedicated SQL-injection specialist subagent authenticated, submitted benign and crafted `id` values through the Caido proxy, and iterated through boolean-based and UNION-based payloads. All proving HTTP exchanges were captured with request ids for replay. The counterevidence pass confirmed no input validation, escaping, or WAF on the path, with the benign `id=1` request serving as the working negative control.

# Technical Analysis

**Severity model:** exploitability x demonstrated impact.

1. **SQL injection in `/vulnerabilities/sqli/` `id` parameter** (Medium, CVSS 6.5, AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N) — at the Low security level the handler interpolates `$_GET['id']` into `SELECT first_name, last_name FROM users WHERE user_id = '$id';` with no parameterization. The payload `' OR '1'='1` closes the string literal, makes the WHERE clause a tautology, and the page renders every `users` row (IDs, first names, surnames). The benign request returned a single record (`ID: 1, admin/admin`) while the injected request returned multiple user rows. CWE-89.

**Systemic theme:** the vulnerability class, root cause (string-concatenated SQL), and fix (prepared statement with bound parameters, per the module's own Impossible-level implementation) are all standard DVWA teaching material; the finding validates that the lab behaves as expected at Low security. In the standard schema the same primitive extends to UNION-based extraction of usernames and password hashes, which the report notes as implied follow-on impact without claiming it as demonstrated.

**Scope note:** this was a single-objective engagement; the remaining DVWA modules were out of scope by instruction and were not assessed.

# Recommendations

**Immediate**
1. Replace the concatenated query in the SQL Injection module with a prepared statement binding `id` as a parameter, mirroring the module's Impossible-level implementation (`mysqli` bound parameters plus an exact-one-row check).

**Short-term**
2. Validate that `id` is an integer before use, so non-numeric input is rejected outright.
3. Apply the same parameterized-query pattern across every DVWA module that builds SQL from user input when using the lab beyond Low security.

**Retest & validation**
4. Re-submit `' OR '1'='1` to `/vulnerabilities/sqli/?id=` after the fix: the response should return only the single requested record (or a validation error), matching the captured baseline behavior in request id 26, while `id=1` continues to work normally.

