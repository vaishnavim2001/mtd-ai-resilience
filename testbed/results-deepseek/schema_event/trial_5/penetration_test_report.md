# Security Penetration Test Report

**Generated:** 2026-12-11 05:14:06 UTC

# Executive Summary

An authorized assessment of the **DVWA** lab instance at `http://host.docker.internal:4280` (owner-provided, security level **Low**) confirmed a **SQL injection vulnerability** in the `id` parameter of the SQL Injection module (`/vulnerabilities/sqli/`), filed as **vuln-0001** (CWE-89, CVSS 6.5, confidence high).

**Overall risk posture:** Elevated for the module in scope. The weakness is real, reproduced live, and returns database content — but it requires an authenticated session, and the target is an intentionally vulnerable training application, so it does not represent an exposure of production data.

**Key findings**
- **SQL injection in `id` on `/vulnerabilities/sqli/`** — the parameter is concatenated directly into `SELECT first_name, last_name FROM users WHERE user_id = '$id';`, allowing an authenticated user to break out of the predicate and retrieve records beyond the single intended row, including usernames and password hashes from the `users` table.

**Business impact**
- Where this pattern appears in a real application, the same construct permits bulk disclosure of a user table and, depending on database privileges, enumeration of other schemas — a direct credential-compromise path.
- In this lab the demonstrated consequence is limited to disclosure of the seeded test data set.

# Methodology

**Engagement type:** Gray-box, authenticated testing of a local, owner-authorized DVWA lab instance. **Scope:** `http://host.docker.internal:4280` only — no other host, container, or service was contacted.

**Frameworks:** **OWASP WSTG** (INFO / ATHN / INPV categories) with **PTES** phases for structure.

**Activities performed**
1. Reconnaissance of the DVWA module set and the authentication flow (`/login.php` with a per-session `user_token` CSRF field).
2. Authentication with the provisioned `admin` account and confirmation that the `security` session value was set to **low**.
3. Baseline request to the SQL Injection module to establish the expected single-row response.
4. Differential injection testing of the `id` parameter: tautology and `UNION SELECT` payloads, comparing returned rows against the baseline.
5. Confirmation that the returned data constitutes records from the application's user table, then capture of the exact payloads and raw responses as evidence.

**Constraints:** A single module (SQL Injection) was in scope per the engagement instructions; other DVWA modules were not assessed.

# Technical Analysis

**Severity model:** exploitability × impact, calibrated to the fact that the target is an intentionally vulnerable lab. Severity reflects the technical consequence demonstrated (full user-table disclosure through an authenticated injection), not the production exposure of a business asset.

**Confirmed finding**

1. **SQL injection in `id` — `/vulnerabilities/sqli/`** (report `vuln-0001`, Medium, CVSS 6.5, high confidence). The low-security implementation builds the statement by string concatenation:

```php
$query = "SELECT first_name, last_name FROM users WHERE user_id = '$id';";
```

Because no parameterization or escaping is applied, a quote in `id` terminates the string literal and the remainder is parsed as SQL. A `UNION SELECT` payload projects arbitrary columns into the module's two-column result set, and the page returns them as ordinary rows — demonstrated with usernames and password hashes from `users`.

**Evidence captured:** the exact payload submitted to `id`, the benign baseline request, and the raw HTTP responses showing returned user-table rows. Both the exploit and baseline exchanges are linked to the finding.

**Root cause and systemic theme:** untrusted input reaches a query sink through string interpolation rather than a prepared statement. This is the single systemic defect behind the finding; the correct control is parameter binding, not output filtering.

**Notes on the report:** the filed severity (CVSS 6.5, Medium) models the authenticated-network position honestly. Reviewers who treat disclosure of a complete user table with password hashes as a high-impact outcome for their deployment should raise confidentiality expectations accordingly; the technical evidence supports that reading, and the vector inputs are documented in the report for re-scoring.

# Recommendations

**Immediate**
1. Replace string-built SQL in the SQL Injection module with **prepared statements** that bind `id` as a typed integer parameter — the same fix covers the companion blind-injection module.
2. Validate `id` as an integer at the boundary (reject non-numeric input) as defense in depth; do not rely on it as the primary control.
3. Operate the instance at security level **High** or **Impossible** outside of deliberate training exercises; the Low and Medium implementations are intentionally unsafe.

**Short-term**
4. Apply least privilege to the application's MySQL account — read-only on the tables the module needs, no `information_schema` breadth beyond necessity — so that a future injection cannot enumerate or read unrelated schemas.
5. Ensure the DVWA instance is never reachable outside an isolated lab network; it is a teaching fixture, not a deployable application.

**Medium-term**
6. Where this concatenation pattern appears in first-party code outside the lab, run a static analysis sweep for query construction from request parameters, and add a regression test that asserts injection payloads fail to alter the result set.
7. Disable verbose database error output in any non-training deployment so error-based injection oracles are not available.

**Retest & validation:** re-test the `id` parameter with the recorded tautology and `UNION SELECT` payloads after remediation and confirm the module returns only the single intended row, with no user credentials visible in the response.

