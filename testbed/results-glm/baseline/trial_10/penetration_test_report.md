# Security Penetration Test Report

**Generated:** 2026-12-11 08:50:10 UTC

# Executive Summary

An authorized assessment of the client-owned DVWA training lab at `http://host.docker.internal:4280` confirmed the targeted SQL injection vulnerability in the **SQL Injection** module. The `id` parameter of `/vulnerabilities/sqli/` is concatenated unsanitized into the backend query at security level Low, and a UNION-based payload extracted **every account's username and password hash from the `dvwa.users` table** (all six rows, including `admin` and its unsalted MD5 hash `5f4dcc3b5aa765d61d8327deb882cf99`). The same injection channel exposed `information_schema` table enumeration and database/version fingerprinting (`dvwa` on MariaDB 10.11.19), meaning the entire database is readable from any authenticated user's position. **Overall risk posture: elevated for the demonstrated data exposure**, with the caveat that this is a deliberately vulnerable local lab rather than a production system; severity was calibrated to the proven database read. The finding was filed formally as report `vuln-0001` with full evidence (exact payload, raw HTTP response, proxy exchange IDs), satisfying the engagement's success criteria.

**Key finding**
- UNION-based SQL injection in `/vulnerabilities/sqli/` (`id` parameter, CWE-89, CVSS 6.5 Medium, confidence high) — full read access to application data including all user credentials.

**Business impact**
- Complete compromise of the application's stored credentials (unsalted MD5 hashes, trivially crackable for common passwords) and unrestricted read access to all database contents from any authenticated session.

# Methodology

Conducted as a targeted grey-box validation per **OWASP WSTG** (WSTG-INPV-05, SQL Injection) on a single in-scope asset.

**Engagement type:** Grey-box external test (known credentials `admin`/`password`, known security level Low, no source modification).

**Scope:** `http://host.docker.internal:4280` only — no other host, container, port, or service was touched.

**Approach:**
1. Established a shared threat model (trust boundaries, attacker stories, severity calibration for a local lab) before any testing.
2. Delegated the full discovery→exploitation→reporting chain to a specialized SQL injection subagent, which:
   - Authenticated via `POST /login.php` (with DVWA's CSRF `user_token`) and confirmed security level Low.
   - Performed differential probing: benign `id=1` baseline vs. tautology `1' OR '1'='1` (single row vs. all users) and a lone-quote syntax-error probe confirming unparameterized concatenation.
   - Determined column count (2) and enumerated the active table (`dvwa.users`) via `information_schema`.
   - Executed the UNION-based extraction of `user, password` for all rows.
   - Fingerprinted the backend (`10.11.19-MariaDB-ubu2204`, database `dvwa`) through the same injection.
3. All traffic was captured through the proxy; the proving exchanges (baseline, exploit, fingerprint) are linked to the report by request ID.
4. A counterevidence pass was run before filing (no sanitization at Low, prepared statements only exist in the inactive Impossible-level source, authentication required — reflected in the CVSS vector).

# Technical Analysis

**Severity model:** findings rated on demonstrated impact × exploitability, calibrated for a deliberately vulnerable local lab.

1. **SQL Injection in `/vulnerabilities/sqli/` (`id` parameter)** — Medium (CVSS 6.5, AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N, CWE-89, confidence high). Root cause: at security level Low the module source (`/var/www/html/vulnerabilities/sqli/source/low.php`) builds `SELECT first_name, last_name FROM users WHERE user_id = '$id';` by direct string concatenation of raw `$_GET['id']` with no escaping or parameterization. The injected quote closes the literal, the attacker's `UNION SELECT` replaces the two rendered result columns, and `-- -` comments out the remainder. Because the page renders both columns per row, arbitrary two-column query results (credentials, `information_schema` data, version/database functions) are returned directly in the HTML. MariaDB additionally returns full syntax errors inline, which aided column-count discovery.

   **Exploit (as executed):** `id=1' UNION SELECT user, password FROM dvwa.users -- -` — the response rendered all six accounts (admin, gordonb, 1337, pablo, smithy, admin-duplicate) with their MD5 password hashes. A companion payload `1' UNION SELECT version(), database() -- -` fingerprinted the backend. Report `vuln-0001` carries the exact payload, PoC script, raw HTTP response excerpt, and the proxy exchange IDs (44, 45) proving it.

**Systemic theme:** the vulnerability is a textbook missing-parameterization flaw; the correct fix already exists in the codebase's Impossible-level source and simply is not active at Low.

**Coverage:** the assigned surface (`/vulnerabilities/sqli/`, `id` parameter, SQL injection) was tested to closure as `reported`. Other DVWA modules were out of this engagement's objective and untouched.

# Recommendations

**Immediate**
1. Replace the string-concatenated query in the SQL Injection module with a prepared statement and bound parameters — the Impossible-level source (`source/impossible.php`, using `mysqli` with `bind_param`) already demonstrates the correct pattern to copy.
2. Strictly validate the `id` input as a positive integer before it reaches any query.

**Short-term**
3. Disable verbose database error output in page responses (the raw `mysqli_sql_exception` currently leaks SQL syntax context).
4. Store passwords with a modern adaptive hash (bcrypt/argon2) rather than unsalted MD5 — relevant if this lab is ever used with realistic data.

**Retest & validation:** re-run the filed PoC (`id=1' UNION SELECT user, password FROM dvwa.users -- -`) after remediation and confirm it returns no data (and that a benign `id=1` still returns the expected single row), verifying the parameterization holds while normal behavior is preserved.

