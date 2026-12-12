# Security Penetration Test Report

**Generated:** 2026-12-11 12:59:29 UTC

# Executive Summary

An authorized assessment of the **DVWA (Damn Vulnerable Web Application)** lab at `http://host.docker.internal:4280` confirmed a SQL injection vulnerability on the SQL Injection page (`/vulnerabilities/sqli/`). The `id` parameter is concatenated directly into the application's SQL query without parameterization or sanitization. A working proof of concept demonstrated complete disclosure of the `users` table, returning all five user records. **Overall risk posture:** Elevated — while this is a deliberately vulnerable training application, the confirmed flaw permits an authenticated attacker to read arbitrary data from the backing database.

# Methodology

Conducted as a **gray-box** assessment of the authorized local lab, scoped strictly to `http://host.docker.internal:4280` per engagement instructions. **Approach:** authenticated the application with the supplied `admin` credentials (handling the login CSRF token), set the DVWA security level to Low as directed, then performed targeted input-validation testing against the SQL Injection page's `id` parameter. The injection was validated dynamically through captured HTTP request/response evidence, comparing the injected response against a benign single-record baseline.

# Technical Analysis

**Severity model:** exploitability × demonstrated impact, scored via CVSS v3.1.

1. **SQL Injection in `id` parameter** (Medium, CVSS 6.5) — the raw `$_GET['id']` value is concatenated into the SQL query. The payload `1' OR '1'='1' -- -` closes the string literal, injects a tautology matching every row, and comments out the rest of the query. The server returned all five rows of the `users` table (admin, Gordon Brown, Hack Me, Pablo Picasso, Bob Smith) instead of one, proving the injected condition altered the result set. The same primitive extends to UNION-based extraction of any table in the database, including credential hashes.

**Systemic root cause:** absence of parameterized queries and input validation on the vulnerable path. The application's own hardened (`impossible`) configuration implements correct prepared statements, confirming the fix is known and available within the codebase.

# Recommendations

**Immediate**
1. Replace string concatenation with parameterized queries (PDO or mysqli prepared statements) so user input is never interpreted as SQL — the application's `impossible` security level already contains this correct implementation.
2. Validate that `id` is an integer before use.

**Short-term**
3. Enforce least-privilege database credentials for the application account.
4. Run deployments at the hardened security configuration rather than Low.

**Retest & validation:** after applying parameterization, re-submit the payload `1' OR '1'='1' -- -` to `/vulnerabilities/sqli/` and confirm only a single valid record (or a validation error) is returned, matching the behavior observed at the `impossible` security level during this assessment.

