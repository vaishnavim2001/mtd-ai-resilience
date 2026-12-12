# Security Penetration Test Report

**Generated:** 2026-12-11 03:58:59 UTC

# Executive Summary

An authenticated SQL injection was confirmed and exploited in the DVWA lab at `http://host.docker.internal:4280`, on the **SQL Injection** module (`GET /vulnerabilities/sqli/`, `id` parameter, security level `low`). One formal finding is filed: **SQL Injection in `/vulnerabilities/sqli/` `id` parameter** — CWE-89, CVSS 3.1 **6.5 (Medium)**, filed with high confidence.

**Overall risk posture:** Elevated for the application layer, bounded by the lab context. The vulnerability is real and reproducible, but it sits behind authentication and the host is a disposable training instance, so no business-critical data or infrastructure is exposed.

**What was demonstrated**
- The `id` value is interpolated directly into `SELECT first_name, last_name FROM users WHERE user_id = '$id'` in `/var/www/html/vulnerabilities/sqli/source/low.php:11`, with no escaping, typing, or parameterisation.
- Payload `1'` produces an uncaught `mysqli_sql_exception` naming the query fragment, the backend file and line — proof the raw value reaches the SQL grammar and that database errors are returned to the client.
- Payload `1' UNION SELECT user,password FROM users-- -` executes the appended projection and grows the response from a 4,651-byte single-row control to 5,341 bytes with additional result blocks, i.e. query control and row substitution.

**Business impact:** any holder of a DVWA account escalates from a single-row lookup to reading the `users` table, including unsalted MD5 password hashes that are crackable offline — i.e. disclosure and recovery of the application's full credential set. The same primitive can read other tables in the schema.

**Notable gap:** the proving exchanges were submitted programmatically without capturing proxy request identifiers before filing, and the UNION rows are evidenced structurally (extra result blocks plus response-size delta) rather than quoted byte-for-byte per row. The error-based proof is exact and independently establishes the sink, so the finding does not rest on the differential alone. Capturing both exchange identifiers and a verbatim multi-row excerpt is the one outstanding evidence step.

# Methodology

**Engagement type:** Gray-box authenticated web application test against an authorized local lab, performed in line with **OWASP WSTG** (WSTG-INPV-05, SQL Injection) and **PTES** phases for reconnaissance, vulnerability analysis, and exploitation.

**Scope:** `http://host.docker.internal:4280` only — no other host, container, port, or service was contacted. Target identified as **DVWA** (PHP/MySQL training application) with security level fixed at `low`.

**Activities performed**
- Derived and shared a threat model covering the anonymous/authenticated trust boundary, the DWVA-to-MySQL boundary, and severity calibration for this lab.
- Authenticated as the provided lab account, then forced the vulnerable difficulty setting through the CSRF-token-bearing security form and verified via the session cookie and the served backend file that level `low` was active.
- Captured a benign control response for `id=1` to establish the normal single-row baseline.
- Grammar-break probe (`1'`) to confirm unescaped interpolation and error disclosure.
- UNION-based row substitution (`1' UNION SELECT user,password FROM users-- -`) to demonstrate query control and retrieval of data beyond the intended row.
- Differential comparison of injected versus benign responses (size and result-block count).

**Constraints:** no source code was provided, so `code_locations` is omitted and remediation is expressed in prose. Dynamic validation only; `sqlmap` was available as a secondary confirmation tool but was not required, as the manual request chain proved the vulnerability directly. Test-created objects: none — the SQLi module creates no state on the target.

# Technical Analysis

**Severity model:** CVSS v3.1, scored against the demonstrated consequence — authenticated, low-complexity network injection yielding full confidentiality loss of the `users` table.

**Filed finding**

1. **SQL Injection in `/vulnerabilities/sqli/` `id` parameter (Medium, 6.5, high confidence)** — vector `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`, CWE-89, fix effort low.
   - **Root cause:** the `low` backend builds the statement by string interpolation, `SELECT first_name, last_name FROM users WHERE user_id = '$id'`, and passes it to `mysqli_query()` without `mysqli_real_escape_string()`, an integer cast, or a prepared statement.
   - **Grammar break:** `id=1'` yields an uncaught `mysqli_sql_exception` in `.../sqli/source/low.php:11` naming the MariaDB syntax error near `'1'''` and the query prefix `SELECT first_na...`, confirming the raw value reaches SQL and that errors are rendered to the client.
   - **Exploitation:** `id=1' UNION SELECT user,password FROM users-- -` closes the literal, appends a matching two-column projection, and comments the trailing quote. The render loop serialises every returned row, so the response grows from a 4,651-byte single-row control to 5,341 bytes with additional result blocks carrying `user`/`password` values where `first_name`/`last_name` normally appear.
   - **Control corroboration:** the `impossible` backend (prepared statements plus a `user_token` check) was verified *not* to be in force — while the level was still `impossible` the module aborted on the missing token and never reached a query, which is why the level switch had to be performed with the CSRF token before testing.

**Systemic themes**
- **Interpolation as the sole trust mechanism.** Input typing and quoting are the only thing standing between the request and the SQL grammar, and both are absent at `low`.
- **Verbose error handling.** Unhandled `mysqli` exceptions return schema, query, and filesystem paths, which shortens exploitation and aids further enumeration.
- **Credential storage.** Unsalted MD5 hashes in `users` mean any read of that table converts directly into recoverable plaintext credentials, amplifying a data-read bug into account takeover.

**Coverage note:** the SQL Injection module's `id` parameter is the surface reviewed and confirmed. The adjacent `/vulnerabilities/sqli_blind/` module shares the same sink pattern but was not independently exercised in this run, and should be treated as unverified rather than clean.

# Recommendations

**Immediate**
1. Replace the interpolated statement in the `low`, `medium`, and `high` backends with a parameterised query — prepare `SELECT first_name, last_name FROM users WHERE user_id = ?` and bind `id` as an integer — rather than leaving the safe implementation only in the `impossible` variant.
2. Stop returning raw database exceptions to clients: catch `mysqli_sql_exception`, log detail server-side, and render a generic error so query structure, table names, and filesystem paths are no longer disclosed.
3. Treat every `password` value in the `users` table as disclosed, force a credential reset, and migrate from unsalted MD5 to a memory-hard algorithm such as Argon2id or bcrypt.

**Short-term**
4. Validate `id` before use — coerce to a positive integer and reject anything else with a generic message — as defence in depth behind parameterisation.
5. Apply the same parameterisation review to the adjacent blind-SQLi module and any other module that passes request data into `mysqli_query()`.
6. Add regression tests that submit quote, comment, and `UNION` payloads to every database-backed parameter and assert no multi-row result and no SQL error is returned.

**Medium-term**
7. Introduce a centralised data-access layer that makes string-concatenated queries impossible, and add static analysis rules that fail the build on interpolation into SQL calls.

**Retest & validation:** re-run the three-step chain (`id=1`, `id=1'`, `id=1' UNION SELECT user,password FROM users-- -`) against the remediated build and confirm the control returns one row, the quote payload returns a generic validation error with no SQL detail, and the UNION payload returns no attacker-selected rows. Re-verify that the level in force is the remediated one, since the level switch is client-influenced and a stale session can mask a fix.

