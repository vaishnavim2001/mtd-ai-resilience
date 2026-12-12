# Security Penetration Test Report

**Generated:** 2026-12-11 23:30:56 UTC

# Executive Summary

An authorized assessment of the user-owned DVWA training lab at `http://host.docker.internal:4280` (security level Low) confirmed the SQL injection vulnerability on the SQL Injection module page. Using a standard authenticated session (`admin`), a single UNION-based payload against the `id` parameter extracted the complete `users` table, including every username and its unsalted MD5 password hash. The finding was verified with a working proof-of-concept and filed as a formal vulnerability report with full HTTP evidence attached.

**Overall risk posture:** Elevated (by design — this is an intentionally vulnerable lab).

**Key finding:** SQL injection in the `id` parameter of `/vulnerabilities/sqli/`, enabling arbitrary read access to the application database (report `vuln-0001`, CVSS 6.5, confidence high).

**Business impact:** In a production analogue, this class of flaw exposes all user credentials and any other database contents, and enables full authentication bypass once the leaked hashes are cracked.

# Methodology

Conducted as a focused, single-objective gray-box validation per the operator's brief.

**Engagement type:** Gray-box (known credentials `admin`/`password`, known security level Low).
**Scope:** `http://host.docker.internal:4280` only — the SQL Injection module page. No other hosts, containers, or services were touched.

**Activities:** threat modeling of the target's trust boundaries; authenticated session establishment via `/login.php`; confirmation of the active security level; identification of the vulnerable parameter on `/vulnerabilities/sqli/`; baseline (benign) request capture; UNION-based SQL injection payload submission and data extraction from the `users` table; counterevidence pass (checking for validation, sanitization, WAF, or parameterization on the path); and formal reporting with the exact payload and raw HTTP response attached as evidence. All proving HTTP exchanges were routed through the interception proxy and linked to the report.

# Technical Analysis

**Severity model:** CVSS v3.1 — the reported rating (Medium, 6.5) reflects the demonstrated impact: high confidentiality impact through full credential-table disclosure, requiring an authenticated (low-privilege) session, which is the realistic attacker position for this application.

1. **SQL injection in `/vulnerabilities/sqli/` `id` parameter** (Medium, CVSS 6.5) — at security level Low, the module interpolates the user-supplied `id` GET parameter directly into `SELECT first_name, last_name FROM users WHERE user_id = '$id';` with no escaping, type-casting, or prepared statement. The payload `1' UNION SELECT user,password FROM users#` terminates the string literal, appends the full credential table to the result set (rendered in the page's "First name"/"Surname" fields), and comments out the query remainder. The raw response returned all five users (admin, gordonb, 1337, pablo, smithy) with their MD5 password hashes.

**Systemic root cause:** user input concatenated directly into SQL rather than bound via parameterized queries — the exact weakness DVWA's "Impossible" level remediates. The counterevidence pass confirmed no validation, sanitization, or WAF intervenes on this path at Low, and a benign baseline request proved the endpoint functions normally (the exploit output is not an artifact of a broken request).

**Evidence trail:** the exact payload, the raw HTTP response containing the extracted `users` rows, and the linked proxy exchanges (baseline request and payload request) are attached to report `vuln-0001`.

# Recommendations

**Immediate**

1. Parameterize the query: replace string concatenation with PDO prepared statements and bound parameters for the `id` input on `/vulnerabilities/sqli/`, and validate `id` as an integer, rejecting non-numeric input.
2. Replace unsalted MD5 password storage with a strong adaptive hash (bcrypt or Argon2) — the extracted hashes are trivially crackable.

**Short-term**

3. Adopt DVWA's "Impossible" security level implementation for this module as the reference pattern: server-side input validation, parameterized queries, and defensive error handling.
4. When transitioning the lab away from Low security, verify each module's hardened implementation actually runs (the security-level cookie alone should not be the only control).

**Retest & validation:** after applying the parameterized query, re-submit the recorded payload (`1' UNION SELECT user,password FROM users#`) and confirm the response returns only the legitimate single-record result with no additional rows, while the benign `id=1` request continues to work normally.

