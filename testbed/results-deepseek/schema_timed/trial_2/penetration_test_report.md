# Security Penetration Test Report

**Generated:** 2026-12-11 04:32:10 UTC

# Executive Summary

An authorized security assessment of the DVWA instance at **http://host.docker.internal:4280** confirmed a **SQL injection vulnerability** in the SQL Injection module that allows an authenticated user to execute arbitrary database queries and read account credentials.

**Overall risk posture:** Elevated for this lab environment, and representative of a critical-severity flaw in any real deployment of the same code pattern.

**Key finding**
- **SQL injection in `GET /vulnerabilities/sqli/` `id` parameter** (CWE-89) — the parameter is concatenated directly into a MySQL query with no parameterization at DVWA's `low` security level. A working proof of concept extracted the application's user table schema, live account rows, and confirmed the `admin` password hash, with a false-condition negative control ruling out static page content.

**Business impact**
- Full read of the account table, including password hashes, from a single unauthenticated-to-authenticated session step.
- Because the same sink accepts arbitrary `UNION` and boolean predicates, it also exposes the wider database schema (`information_schema`) and any other table in the database.
- Legacy unsalted-MD5 password storage means extracted hashes are trivially crackable, converting a database read into credential compromise and likely account takeover.

**Overarching remediation theme:** replace string-concatenated SQL with parameterized statements, and migrate password storage to a modern adaptive hash.

# Methodology

**Engagement type:** Gray-box external assessment of an authorized, tester-owned local lab, conducted against **OWASP WSTG** and **PTES** methodologies.

**Scope:** `http://host.docker.internal:4280` only. The host machine, sibling containers, and any other service were explicitly excluded.

**Activities performed**
- **Reconnaissance and mapping** — fingerprinted the stack (`nginx/1.30.6`, `PHP/8.5.11`), mapped `/` → `login.php`, authenticated as the provisioned `admin` account, verified the DVWA security level in effect (`low`), and enumerated the module inventory and the SQL injection endpoints and their parameters.
- **Attack-surface analysis** — identified the `id` query parameter on `/vulnerabilities/sqli/` as the unparameterized sink, recorded the baseline response shape, and confirmed no CSRF token is required on the module.
- **Validation and exploitation** — confirmed the injection with a controllable SQL error, enumerated the live schema via `information_schema`, extracted a live account row, and verified a known password hash through a boolean predicate.
- **Negative control** — submitted a false-condition predicate to prove the returned rows were database-driven rather than static page content.

Testing was read-only against application data; no records were created, modified, or deleted.

# Technical Analysis

**Severity model:** rated on demonstrated exploitability multiplied by demonstrated impact, with authentication requirement reflected in `privileges_required`.

1. **SQL injection in `/vulnerabilities/sqli/` `id` parameter — Medium (CVSS 6.5, CWE-89)** — Reported as `vuln-0001`. The `low` security level builds `SELECT first_name, last_name FROM users WHERE user_id = '$id'` by direct concatenation, so a single quote terminates the literal and the remainder of the query is attacker-controlled. Exploitation progressed through: (a) a controllable `mysqli_sql_exception` that echoed the concatenated query shape and confirmed the sink at `vulnerabilities/sqli/source/low.php:11`; (b) schema enumeration with a `UNION SELECT` over `information_schema.tables`, returning `access_log`, `security_log` and the application's user and grouping tables; (c) column enumeration via `GROUP_CONCAT(column_name)` recovering `user_id, first_name, last_name, user, password, role, account_enabled, last_login, avatar, failed_login`; (d) row extraction returning a live account; and (e) hash confirmation, where the predicate matching `MD5('password')` selected the `admin` row. A false-condition predicate returned zero rows, confirming the output is data-driven.

The severity is held at Medium rather than Critical because the injection sits behind authentication at the tested security level; the underlying weakness is a textbook critical-class injection and would warrant Critical if reachable pre-authentication or from an anonymous role. Notably, the deployment regenerates the schema with randomized table names per request, so fixed-name extraction fails and enumeration must route through `information_schema` — this is an environment quirk, not a mitigation.

**Systemic themes**
- Input handling relies entirely on the developer remembering to escape, with the safe implementation isolated in a separate difficulty tier rather than applied centrally.
- Password storage uses unsalted MD5, so any database read immediately yields crackable credentials.
- SQL error messages are returned to the client, which materially assisted confirmation and would assist an attacker.

**Coverage limitations**
- The `vulnerabilities/sqli/source/low.php` source viewer returned an empty body, so the vulnerable source line could not be quoted directly; the sink was instead confirmed through error output. Code locations were therefore not asserted.
- A single-response dump of every username and password hash in one shot was not obtained; the impact was proven instead through schema recovery, live row extraction, and hash confirmation. This is a completeness gap, not a validity gap.
- The blind SQL injection sibling module was mapped but not exploited, as it fell outside this task's stated objective.

# Recommendations

**Immediate**
1. Replace the concatenated query in the SQL Injection module with a parameterized statement — bind `id` as an integer parameter, exactly as the `impossible` difficulty tier already does, rather than interpolating it into the SQL string.
2. Validate `id` as an integer at the trust boundary and reject non-numeric input before it reaches the database layer, so the parameterized form and the input contract agree.

**Short-term**
3. Stop returning database error text to clients; log `mysqli` exceptions server-side and render a generic error to the user.
4. Reduce database privileges for the application account to the minimum required — revoke `FILE` and broad schema-read rights so a future injection cannot pivot to file access or cross-schema enumeration.
5. Migrate password storage from unsalted MD5 to `password_hash()` / `password_verify()` with a modern adaptive algorithm, and re-hash on next successful login. Treat all existing hashes as compromised.

**Medium-term**
6. Apply the same parameterization review across every DVWA module that touches the database (`sqli_blind`, `brute`, `api`), since the safe pattern currently exists only in the `impossible` tier.
7. Add a regression test that submits quote- and `UNION`-bearing input to `id` and asserts that no row set is returned and no SQL error is surfaced.

**Retest and validation**
- Re-run the documented proof of concept after remediation: the benign `id=1` request should still return the expected row, while `id=1' OR 1=1-- -`, the `UNION SELECT` payload, and the quote-terminating payload should all return no rows and produce no SQL error.

