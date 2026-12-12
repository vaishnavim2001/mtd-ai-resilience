# Security Penetration Test Report

**Generated:** 2026-12-11 05:08:41 UTC

# Executive Summary

An authorized assessment of the DVWA instance at `http://host.docker.internal:4280` confirmed **in-band SQL injection** in the `id` parameter of the SQL Injection module (`/vulnerabilities/sqli/`) at security level **Low**.

**Overall risk posture:** Elevated for the application, with the caveat that the target is a deliberately vulnerable training lab holding seeded fixture data.

**Key finding**
- UNION-based SQL injection in `id` returned attacker-chosen database content — DBMS version, current schema, the full table inventory, and the full column inventory identifying the credential columns of the deployment's user table (renamed to `mtd_u_e016b64c719d9e4b`).

**Business impact**
- Any user able to log in can read arbitrary data from the backend MariaDB instance, including the application's username/password-hash columns, through a single HTTP request. No modification was performed.

**Required evidence (filed as a formal report)**
- Exact payload: `id=-1' UNION SELECT @@version, database()-- -` and the `information_schema.tables` / `information_schema.columns` equivalents.
- Raw HTTP responses confirming returned data, contrasted against the `id=1` baseline.
- Filed through the vulnerability reporting tool with the supporting proxy exchanges attached.

# Methodology

Black-box web application assessment of a single in-scope host and port, following **OWASP WSTG** injection testing practices.

**Scope:** `http://host.docker.internal:4280` only. No other host, container, or service was contacted, and no destructive or denial-of-service statement was issued.

**Approach:** A threat model was established first to fix the trust boundaries and the sink of interest. Testing then proceeded through the normal application flow: authenticate with the provided lab credentials via `/login.php` (including the `user_token` CSRF field), verify the active security level through `/security.php` and the `security` cookie, establish a benign baseline request, and then exercise the `id` parameter with UNION-based payloads. Column count was determined before crafting the UNION, and `information_schema` was used to enumerate the live schema because the deployment's user table had been renamed relative to stock DVWA.

**Evidence handling:** Every request was captured through the assessment proxy so the exploit and the baseline control could be attached to the finding as replayable exchanges.

# Technical Analysis

**Severity model** reflects demonstrated exploitability multiplied by demonstrated impact, with the authenticated-session precondition reflected in the privileges metric.

1. **SQL injection in `id`** (Medium, CVSS 6.5, CWE-89) — the module interpolates the parameter directly: `$query = "SELECT first_name, last_name FROM users WHERE user_id = '$id';";` at the Low handler. No escaping, casting, or parameter binding is applied, so a closing quote escapes the string literal and `UNION SELECT` maps attacker expressions onto the two displayed columns. The trailing `-- -` comments out the remainder of the original query and the leading `-1` suppresses the legitimate row.

**Confirmed exploitation chain**
- Authentication with the documented lab credentials, then security level confirmed as `low` from both the form rendering and the cookie.
- Baseline `id=1` returned only the application's own `admin/admin` row.
- `id=-1' UNION SELECT @@version, database()-- -` returned `10.11.19-MariaDB-ubu2204` and `dvwa`.
- `information_schema.tables` and `information_schema.columns` payloads returned the complete schema inventory and identified `user_id, first_name, last_name, user, password, avatar, last_login, failed_login, role, account_enabled` as the credential table's columns.

**Systemic themes**
- Raw DBMS exceptions are rendered to the client, leaking absolute source paths and line numbers; this is what confirmed the vulnerable statement directly.
- Defence relies entirely on the security level, and the sibling blind module shares the same root cause, so a lower-level-only fix would leave a parallel sink.

**Not demonstrated:** per-row extraction of every password hash in a single response (the credential columns were enumerated but the full dump was not completed), and no integrity- or availability-impacting statement was issued.

# Recommendations

**Immediate**
1. Replace the concatenated query with a parameterized prepared statement that binds `id` as a typed integer, and cast/reject non-numeric input before it reaches the data layer.
2. Apply the identical fix to the blind SQL injection module and to `login.php`, which share the same concatenation pattern, and re-test at every security level.

**Short-term**
3. Run the application's database connection under a least-privilege account restricted to the operations the modules require, so a future injection cannot enumerate `information_schema` or reach other schemas.
4. Stop rendering raw DBMS exception text to clients; return a generic error and log details server-side.

**Medium-term**
5. Add regression tests that submit metacharacters such as a single quote to every SQL-backed parameter and assert that no rows are returned and no error text is emitted.
6. Introduce a centralized data-access layer so query construction cannot be re-implemented ad hoc in individual modules.

**Retest & validation**
7. Re-run the UNION payloads and the `information_schema` enumeration against the patched build and confirm they return no injected rows; verify the legitimate `id=1` lookup still returns the expected record so the fix does not break functionality.

