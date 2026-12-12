# Security Penetration Test Report

**Generated:** 2026-12-11 06:02:39 UTC

# Executive Summary

A targeted SQL injection assessment was performed against the authorized local DVWA instance at `http://host.docker.internal:4280` (security level Low). The SQL Injection module was confirmed exploitable: the `id` parameter is concatenated directly into the SQL statement sent to the MariaDB backend, so a tautology payload returns every row of the `users` table.

**Overall risk posture:** High for the module tested, within the context of an intentionally vulnerable training application.

**Key finding**
- SQL Injection in `/vulnerabilities/sqli/` (`id` parameter) — CVSS 6.5 (Medium), confidence high, CWE-89. A single quote produced a database error and `1' OR '1'='1` returned the full `users` table, including the administrator account and password hashes.

**Business impact**
- Any authenticated user, including one at the lowest privilege level, can read the entire application user store, including credential material. Where this code pattern is replicated in a production PHP application, the impact would be full database disclosure for that account's privileges.

# Methodology

Testing followed the **OWASP Web Security Testing Guide** (WSTG-INPV-05, SQL injection) with an authenticated gray-box approach.

**Engagement type:** Authorized gray-box assessment of a local lab instance.
**Scope:** `http://host.docker.internal:4280` only (single host and port).

**Activities performed**
- Authenticated login to the application and confirmation of the active security level.
- Attack-surface mapping of the SQL Injection module (`/vulnerabilities/sqli/`), including the GET/POST parameter handling.
- Baseline request with a benign value, followed by error-inducing, boolean-tautology, and UNION-based injection probes.
- Differential comparison of baseline versus injected responses, with raw HTTP response capture as evidence.

# Technical Analysis

**Severity model** reflects demonstrated exploitability against the observed impact, not hypothetical follow-on attacks.

1. **SQL Injection in the `id` parameter** (Medium, CVSS 6.5, `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`) — the module builds its query by direct string concatenation of user input, with no parameterization or escaping at the Low security level.

**Root cause and exploitation path**
- The `id` value is inserted verbatim into a `SELECT` over the `users` table.
- A single quote breaks out of the string literal and surfaces the backend error, confirming the injection point.
- The tautology `1' OR '1'='1` neutralizes the intended row filter and returns all rows; the module renders each row's first name and surname, which discloses the complete account list.
- UNION-based extraction was also applicable, allowing projection of arbitrary columns reachable by the application's database account.

**Evidence captured**
- The exact payloads submitted to `id`, and the raw HTTP response body containing rows from the `users` table (usernames and password hashes), are recorded in the filed finding.

**Systemic theme:** input handling in the module relies on string concatenation rather than prepared statements, so the weakness is a code-level defect in the query construction, not a configuration issue.

**Note on rating:** the confidentiality impact is high because the full user table including credential hashes is disclosed, while privileges required is low rather than none because the module sits behind the authentication gate.

# Recommendations

**Immediate**
1. Replace all concatenated SQL in the SQL Injection module with parameterized queries (PDO or MySQLi prepared statements with bound parameters), including the `id` parameter.
2. Apply server-side type enforcement for numeric identifiers, rejecting any non-numeric input before the query is constructed.

**Short-term**
3. Review every other module and any shared data-access code for the same concatenation pattern; treat query construction as a central, auditable layer rather than per-page code.
4. Reduce the database account's privileges to the minimum the application requires, so an injection cannot reach unrelated schemas.

**Medium-term**
5. Suppress verbose database errors from responses and log them server-side only, so injection probing yields no confirmation signal.
6. Add automated regression tests that submit quote and tautology payloads to each form and assert that no rows are returned beyond the intended filter.

**Retest and validation**
7. Re-issue the recorded payloads (`1'`, `1' OR '1'='1`, and the UNION variant) against the patched module and confirm the responses no longer contain rows outside the requested identifier, while legitimate lookups continue to work.

