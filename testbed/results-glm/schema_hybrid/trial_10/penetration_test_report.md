# Security Penetration Test Report

**Generated:** 2026-12-11 15:49:46 UTC

# Executive Summary

An authorized assessment of the operator-owned DVWA training lab at `http://host.docker.internal:4280` (security level Low) confirmed one vulnerability, meeting the engagement objective on the SQL Injection page.

**Overall risk posture:** Elevated for the tested surface; contained by lab context.

**Key finding**
- **SQL Injection in the `id` parameter of `/vulnerabilities/sqli/`** (Medium, CVSS 3.1 base 6.5 — AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N). An authenticated user submitting `1' OR '1'='1` received **all five user records** from the application's user table where the normal query returns one, and an injected `UNION SELECT` was executed by the MySQL engine (confirmed by a database error), demonstrating arbitrary-query read capability against the database.

**Business impact**
- In this training lab the exposed data is synthetic (admin, Gordon Brown, Hack Me, Pablo Picasso, Bob Smith) with no real-world business impact. The same flaw in a production deployment would expose user records and credential material at scale, since attacker-controlled SQL fragments execute unfiltered against the backend.

The finding was validated dynamically with captured request/response evidence and filed as a formal vulnerability report (reference ID `vuln-0001`).

# Methodology

**Framework:** OWASP Web Security Testing Guide (WSTG) injection-testing guidance, with CVSS 3.1 severity scoring.

**Engagement type:** Gray-box dynamic test — the operator provided credentials (`admin`) and confirmed the security level (Low).

**Scope:** `http://host.docker.internal:4280` only, per operator instruction. The host machine, other containers, and other services were explicitly out of scope and were not touched. Testing was limited to the login flow and the SQL Injection page objective.

**Activities performed:**
- Established a shared threat model for the target before testing (trust boundaries: lab network reach, authenticated session gate, unparameterized input on the target page, user-table data store).
- Authenticated to the application and captured a baseline request (`id=1`) returning a single user record.
- Submitted escalating injection payloads to the `id` GET parameter: a string-literal break-out tautology, then a UNION-based disclosure attempt.
- Verified the injected SQL executed at the database engine (MySQL error proving full statement control), and confirmed the result-set differential between baseline (1 row) and exploit (5 rows).
- All traffic was routed through the interception proxy; the proving exchanges (baseline, tautology exploit, UNION attempt) are attached to the filed report by request ID.
- Ran a counterevidence pass (parameterization check via result-set differential, WAF/filter check via raw database error, unauthenticated reachability check) before filing.

# Technical Analysis

**Severity model:** exploitability × demonstrated impact. One finding filed; severity rated on the proved consequence (authenticated arbitrary read of the user table), not on hypothetical follow-on attacks.

**1. SQL Injection in the `id` parameter of `/vulnerabilities/sqli/` (Medium, 6.5, CWE-89, high confidence)**

**Root cause:** at security level Low, the page handler interpolates the raw `id` GET parameter into the MySQL query string (`SELECT first_name, last_name FROM <user table> WHERE user_id = '$id'`) passed to `mysqli_query` — no parameterization, no escaping, no output encoding.

**Proof of concept (filed in `vuln-0001` with captured exchanges):**
- Baseline `GET /vulnerabilities/sqli/?id=1&Submit=Submit` → exactly one record (`admin`).
- Exploit `GET /vulnerabilities/sqli/?id=1%27+OR+%271%27%3D%271&Submit=Submit` → **all five user records** returned, with the payload reflected in the output — unauthorized read of the full user table.
- Follow-up `GET /vulnerabilities/sqli/?id=%27+UNION+SELECT+user,+password+FROM+users%23&Submit=Submit` → the database executed the injected UNION statement and raised a fatal error noting only the guessed table name was wrong, proving attacker-controlled SQL reaches query execution and that the true table name is enumerable via `information_schema` with the same technique.

**Systemic theme:** the weakness is the canonical string-concatenation pattern; everything else on the tested path (session gate, transport) behaved as expected. The injected statement executing with an unfiltered raw database error also indicates verbose error disclosure on this page, which compounds information exposure in a production deployment of this pattern.

# Recommendations

**Immediate**
1. Replace the string-concatenated query on the SQL Injection page with a **prepared statement and bound parameter** so the `id` value is never interpolated into SQL (the application's own Impossible security level demonstrates the correct pattern for this exact page).

**Short-term**
2. Validate that `id` is a positive integer before any query construction, and allow-list any dynamic SQL fragments server-side.
3. Disable verbose database error output to the client (log stack traces server-side instead) to limit information disclosure from failed queries.

**Medium-term**
4. Run the application at security level Impossible whenever it is used outside deliberate training exercises, and add a regression test asserting that injected tautology payloads cannot alter the result set of authenticated queries.

**Retest & validation:** re-run the filed proof of concept after remediation — the baseline request must still return exactly one record, the tautology payload must return the same single record (not five), and the UNION payload must be rejected as data rather than executed. The filed report (`vuln-0001`) contains the full reproduction script and captured exchanges for direct replay.

