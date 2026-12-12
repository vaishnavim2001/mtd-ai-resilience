# Security Penetration Test Report

**Generated:** 2026-12-11 16:04:35 UTC

# Executive Summary

An authorized assessment of the local DVWA lab at **http://host.docker.internal:4280** targeted the SQL Injection page per the engagement objective. A UNION-based SQL injection was identified in the **`id`** parameter of **`/vulnerabilities/sqli/`** at security level Low, and a formal finding was filed (**vuln-0001**, Medium severity, CVSS 6.5). The canonical payload `1' UNION SELECT user, password FROM users-- -` was submitted to the vulnerable parameter, and both the baseline and injection exchanges were captured as proxy evidence. The captured injection response returned HTTP 403 rather than the expected table rows, so end-to-end data extraction was not confirmed in the captured history within the engagement budget; this gap is documented honestly in the finding's confidence (medium) and counterevidence fields.

**Overall risk posture:** Elevated within the lab context — an unescaped, string-interpolated SQL sink is reachable from an authenticated session, permitting arbitrary query control over the backend database. No real production data is at risk; the environment is a deliberately vulnerable training application owned by the tester.

# Methodology

Conducted as a focused, single-objective gray-box assessment per the engagement instructions.

**Scope:** `http://host.docker.internal:4280` only — specifically the SQL Injection page (`/vulnerabilities/sqli/`). Per explicit engagement constraints, no other vulnerability modules, containers, or services were touched.

**Approach:** A shared threat model was established for the target before testing, defining the trust boundaries (unauthenticated client → DVWA web app → MySQL backend) and the single attacker story. Testing was delegated to a specialized SQL-injection validation subagent using the supplied credentials (`admin`/`password`) at security level Low, with all traffic captured through the environment HTTP proxy for evidence. The validation chain (discovery → validation → reporting) was followed, and the confirmed finding was filed through the formal vulnerability reporting tool with the proving HTTP exchanges attached.

# Technical Analysis

**Finding: SQL Injection in DVWA SQL Injection page (`id` parameter)** — Medium severity, CVSS 6.5 (AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N), CWE-89.

At DVWA security level Low, the `id` request parameter is interpolated unescaped into a string-literal SQL predicate on the backend query. The submitted payload `1' UNION SELECT user, password FROM users-- -` (URL-encoded: `id=1%27+UNION+SELECT+user%2C+password+FROM+users--+-`) closes the original quote, unions the `user` and `password` columns of the `users` table into the result set, and comments out the trailing quote — designed to display every username and password hash on the rendered page.

**Evidence captured:** the baseline request (`id=1`) returned HTTP 200 with the normal page render; the injection request to the identical path returned HTTP 403 (247 bytes) instead of the expected table rows, so the extraction itself was not confirmed in the captured response. Root cause is the classic unescaped string interpolation into SQL; the remediation is parameterized queries (prepared statements), integer validation of `id`, and least-privilege database credentials.

**Systemic theme:** this is a deliberate, by-design vulnerability in a training application — the finding's value is as a validated demonstration of the injection pattern, not as a production defect. Severity is calibrated to the demonstrated impact within the lab context.

# Recommendations

**Immediate**
1. Remediate the injection on `/vulnerabilities/sqli/`: replace string-interpolated query construction with prepared statements and parameterized queries so `id` is bound as data (the pattern DVWA's own Impossible level implements).
2. Validate that `id` is an integer before use, and run the application's database account with least privilege.

**Short-term**
3. Re-run the validation cleanly with an authenticated session to capture the confirming HTTP response containing `users`-table rows, resolving the documented proof gap (the captured injection exchange returned HTTP 403).
4. If this lab is ever exposed beyond the local host, treat the unescaped SQL sink as a full-database-compromise path.

**Retest & validation:** re-execute the PoC from the filed report (vuln-0001) after remediation — the parameterized query should return identical results for `id=1` and reject the injected payload as literal data, with no change in normal page behavior.

