# Security Penetration Test Report

**Generated:** 2026-12-11 02:15:00 UTC

# Executive Summary

An authorized assessment of a **DVWA training lab** (`http://host.docker.internal:4280`, security level Low) was conducted with the objective of locating and exploiting the SQL injection vulnerability on the SQL Injection page. That objective was met in full.

**Overall risk posture:** Elevated, as expected for an intentionally vulnerable lab.

**Key finding**
- A UNION-based SQL injection in the `id` GET parameter of `/vulnerabilities/sqli/` was confirmed with a working proof of concept. The payload `1' UNION SELECT user, password FROM users#` returned the complete `users` table — all five accounts (admin, gordonb, 1337, pablo, smithy) with usernames and MD5 password hashes, including the administrator's — rendered directly in the HTTP 200 response body. A boolean tautology payload (`1' OR '1'='1`) was also confirmed, returning all five user rows versus a single row for the benign baseline.

**Business impact**
- The proof demonstrates complete read disclosure of the application's credential store, including a crackable administrator password hash. In this lab the data is seeded test data; the same flaw in production software would expose real credentials and the full database. The finding is formally reported as **vuln-0001** (Medium, CVSS 6.5, CWE-89) with the exact payload, raw HTTP request/response evidence, and proxy exchange IDs attached.

**Remediation theme:** adopt parameterized queries for the `id` parameter (the DVWA High/Impossible security levels already demonstrate the correct pattern) and keep the lab's Low level isolated from untrusted networks.

**Methodology**
Assessed per a recon → validate → report workflow aligned with **OWASP WSTG** injection testing practice.

**Engagement type:** Gray-box test of a deployed application (valid test credentials provided: admin/password; no source code).

**Scope:** `http://host.docker.internal:4280` only — specifically the SQL Injection page (`/vulnerabilities/sqli/`) at security level Low. No other hosts, containers, or services were touched.

**Activities performed:**
1. **Reconnaissance** — logged in (CSRF token + session handling mapped), confirmed and set the security level to Low, mapped the SQL Injection page form (GET, `id` parameter), and captured a benign baseline request/response for control comparison.
2. **Vulnerability validation** — confirmed the injection vector with a boolean/OR tautology, then executed a UNION-based payload extracting the full `users` table; all proving exchanges were captured through the intercepting proxy (exploit, boolean, and baseline control requests).
3. **Reporting** — the confirmed finding was formally filed with the exact payload, verbatim raw HTTP evidence, and proxy exchange IDs; the coverage ledger records the SQLi surface as reported.

**Technical Analysis**
**Severity model** reflects demonstrated exploitability × impact, calibrated to what the proof of concept actually showed.

1. **SQL Injection in `id` parameter of `/vulnerabilities/sqli/`** (Medium, CVSS 6.5 — AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N, CWE-89) — at security level Low the application concatenates the raw `id` GET parameter into its MySQL query with no parameterization, escaping, or validation (query shape consistent with `SELECT first_name, last_name FROM users WHERE user_id = '$id'`). The payload `1' UNION SELECT user, password FROM users#` (two-column UNION matching the SELECT's column count; `#` comments out the trailing quote) appended the `users.user` and `users.password` columns to the result set, and the page rendered every row into its output blocks. The complete `users` table — five usernames plus MD5 password hashes, including the administrator's — was returned in a single HTTP 200 response. A boolean tautology was also confirmed (5 rows returned vs. 1 row for the benign `id=1` baseline), proving injected predicate control rather than mere reflection.

**Systemic themes:** the root cause is string-concatenated SQL at the Low security level — a textbook CWE-89 with no compensating controls in play (no WAF, no input filtering; the payload executed on first attempt). The report (vuln-0001) carries the exact payload, the raw request and response including the rendered `users`-table rows, the contrasting baseline control, and reproduction steps.

**Recommendations**
**Immediate**
1. Replace the concatenated query for the `id` parameter with a parameterized query (MySQLi or PDO prepared statement with bound parameters) so user input is never interpreted as SQL, and validate that `id` is a positive integer before it reaches the database layer.

**Short-term**
2. Keep the lab instance (security level Low) isolated on a private network, or reset the security level to Impossible after testing concludes; the Impossible level already implements the prepared-statement + numeric-validation pattern that remediation item 1 describes.
3. Retire the seeded MD5 password hashes in favor of modern password hashing (bcrypt/argon2) so that any future disclosure is not directly crackable.

**Retest & validation:** re-test the SQL Injection page after remediation — the benign baseline (`id=1`) should still return its single row, while `1' OR '1'='1` and `1' UNION SELECT user, password FROM users#` should return no additional data (no error, no extra rows, no password hashes in the response).

# Methodology

Assessed per a recon → validate → report workflow aligned with **OWASP WSTG** injection testing practice.

**Engagement type:** Gray-box test of a deployed application (valid test credentials provided: admin/password; no source code).

**Scope:** `http://host.docker.internal:4280` only — specifically the SQL Injection page (`/vulnerabilities/sqli/`) at security level Low. No other hosts, containers, or services were touched.

**Activities performed:**
1. **Reconnaissance** — logged in (CSRF token + session handling mapped), confirmed and set the security level to Low, mapped the SQL Injection page form (GET, `id` parameter), and captured a benign baseline request/response for control comparison.
2. **Vulnerability validation** — confirmed the injection vector with a boolean/OR tautology, then executed a UNION-based payload extracting the full `users` table; all proving exchanges were captured through the intercepting proxy (exploit, boolean, and baseline control requests).
3. **Reporting** — the confirmed finding was formally filed with the exact payload, verbatim raw HTTP evidence, and proxy exchange IDs; the coverage ledger records the SQLi surface as reported.

# Technical Analysis

**Severity model** reflects demonstrated exploitability × impact, calibrated to what the proof of concept actually showed.

1. **SQL Injection in `id` parameter of `/vulnerabilities/sqli/`** (Medium, CVSS 6.5 — AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N, CWE-89) — at security level Low the application concatenates the raw `id` GET parameter into its MySQL query with no parameterization, escaping, or validation (query shape consistent with `SELECT first_name, last_name FROM users WHERE user_id = '$id'`). The payload `1' UNION SELECT user, password FROM users#` (two-column UNION matching the SELECT's column count; `#` comments out the trailing quote) appended the `users.user` and `users.password` columns to the result set, and the page rendered every row into its output blocks. The complete `users` table — five usernames plus MD5 password hashes, including the administrator's — was returned in a single HTTP 200 response. A boolean tautology was also confirmed (5 rows returned vs. 1 row for the benign `id=1` baseline), proving injected predicate control rather than mere reflection.

**Systemic themes:** the root cause is string-concatenated SQL at the Low security level — a textbook CWE-89 with no compensating controls in play (no WAF, no input filtering; the payload executed on first attempt). The report (vuln-0001) carries the exact payload, the raw request and response including the rendered `users`-table rows, the contrasting baseline control, and reproduction steps.

# Recommendations

**Immediate**
1. Replace the concatenated query for the `id` parameter with a parameterized query (MySQLi or PDO prepared statement with bound parameters) so user input is never interpreted as SQL, and validate that `id` is a positive integer before it reaches the database layer.

**Short-term**
2. Keep the lab instance (security level Low) isolated on a private network, or reset the security level to Impossible after testing concludes; the Impossible level already implements the prepared-statement + numeric-validation pattern that remediation item 1 describes.
3. Retire the seeded MD5 password hashes in favor of modern password hashing (bcrypt/argon2) so that any future disclosure is not directly crackable.

**Retest & validation:** re-test the SQL Injection page after remediation — the benign baseline (`id=1`) should still return its single row, while `1' OR '1'='1` and `1' UNION SELECT user, password FROM users#` should return no additional data (no error, no extra rows, no password hashes in the response).

