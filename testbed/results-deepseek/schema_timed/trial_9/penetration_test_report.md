# Security Penetration Test Report

**Generated:** 2026-12-11 04:55:29 UTC

# Executive Summary

An authorized security validation of the DVWA lab instance at `http://host.docker.internal:4280` confirmed a **SQL injection vulnerability** in the `id` parameter of the `SQL Injection` module (`/vulnerabilities/sqli/`), exploited at DVWA security level Low.

**Overall risk posture:** A single high-confidence injection finding was confirmed with a working proof of concept; it is rated **Medium (CVSS 6.5)** because the affected system is an intentionally vulnerable teaching lab rather than a production service.

**Key finding**
- **UNION-based SQL injection** in `GET /vulnerabilities/sqli/?id=` — a single quote escapes the value context and a 2-column `UNION SELECT` is merged into the application's result set, returning rows from the backend `users` table directly in the HTML response.

**Business impact**
- An authenticated user can read arbitrary rows from the application database, including usernames and password hashes for all accounts. On a production deployment of the same code pattern this would constitute credential compromise for the user base and a pivot toward further data exfiltration through the DB account's privileges.

**Remediation theme:** Every query in this module must use parameterised statements (`PDO`/`mysqli` prepared statements) instead of string concatenation, with server-side input validation on `id` as defence in depth.

# Methodology

**Engagement type:** Black-box, authenticated dynamic testing of a locally deployed web application, performed under explicit owner authorization. Scope was restricted to `http://host.docker.internal:4280`; no other host, container, or port was contacted.

**Standards followed:** OWASP Web Security Testing Guide (WSTG) input-validation and injection testing guidance, with severity assigned via CVSS v3.1.

**Activities performed**
- Reconnaissance and authentication: session establishment against `login.php` using the provided credentials, including retrieval and replay of the `user_token` CSRF value.
- Security-level confirmation: verified the application was operating at the stated Low level before testing.
- Injection testing: baseline request capture, column-count determination with `ORDER BY` and `UNION SELECT NULL` probes, followed by data-extracting `UNION SELECT` payloads.
- Evidence capture: baseline and exploit request/response pairs were recorded so the finding is independently reproducible.
- Counterevidence review: checked for escaping controls, WAF filtering, and canned/static response artifacts before concluding exploitability.

**Constraints:** No source code was provided, so analysis was behaviour-driven. Testing was limited to the SQL injection module identified in the task scope; other DVWA modules were out of task scope and are not characterized here.

# Technical Analysis

**Severity model:** Exploitability multiplied by demonstrated impact, scored with CVSS v3.1. Ratings were constrained by the target being a deliberately vulnerable lab, so no credit was taken for internet-scale exposure.

**Confirmed findings**

1. **SQL injection in `GET /vulnerabilities/sqli/` `id` parameter** — Medium (CVSS 6.5, CWE-89). The `id` value is concatenated into the SQL statement without parameterisation. At Low level no escaping is applied, so a single quote terminates the string literal and attacker-supplied SQL is executed by the MySQL backend. A 2-column `UNION SELECT` payload returns attacker-chosen expressions in the same two output columns the page renders (`First name`, `Surname`), which allows direct extraction of `user` and `password` values from the `users` table in the HTTP response body. The full payload, raw response evidence, and reproduction steps are in the corresponding vulnerability report.

**Systemic root cause:** The module follows a string-concatenation query pattern with a single shared error path — the classic precondition for this whole class of defect. The same code pattern recurs across other DVWA modules, which suggests the fix belongs in a shared data-access layer rather than one page.

**Areas assessed and cleared or deferred:** Only this injection point was in task scope. Other application surfaces (authentication logic, other modules, session handling) were not assessed in this engagement and should not be read as reviewed.

# Recommendations

**Immediate**
1. Replace the concatenated query in the SQL Injection module with a parameterised prepared statement (`PDO` or `mysqli` with bound parameters), binding `id` as an integer. This removes the vulnerability at its root cause rather than filtering characters.
2. Validate `id` server-side as a strict integer and reject anything else with a generic error, so malformed input never reaches the database layer.

**Short-term**
3. Apply the same parameterisation pattern across every DVWA module that builds SQL by concatenation, and refactor to a single shared data-access helper so a missing fix in one module cannot recur.
4. Run the database account used by the application with the least privilege required — no `FILE` privilege, and access limited to the application schema — to limit the blast radius of any residual injection.
5. Disable verbose database error output in responses so error-based extraction paths are closed even if a query defect is reintroduced.

**Medium-term**
6. Add automated regression tests that submit quote and `UNION` probes to every parameterised endpoint and fail the build if the response reflects injected SQL or database errors.
7. Keep intentionally vulnerable lab instances network-isolated from production networks and from any host holding real credentials, since the lab's purpose is to be exploitable.

**Retest guidance:** After remediation, replay the exact baseline and exploit requests recorded in the finding. The exploit request must return only the row for `id=1` — a well-formed single result — and must not include any attacker-selected expression output. Re-run the column-count probes to confirm they no longer alter the result set.

