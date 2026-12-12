# Security Penetration Test Report

**Generated:** 2026-12-11 06:34:55 UTC

# Executive Summary

An authorized assessment of the local DVWA instance at `http://host.docker.internal:4280` confirmed a **UNION-based SQL injection** in the `id` parameter of the SQL Injection module (`/vulnerabilities/sqli/`), and it was successfully exploited end to end.

**Overall risk posture:** Elevated for the application code, bounded in real terms by the lab context.

**Key finding**
- `GET /vulnerabilities/sqli/?id=...` concatenates the `id` parameter directly into a MySQL query. A single crafted request returned **every row of the `users` table** — five accounts with usernames, full names, and MD5 password hashes.

**Business impact**
- Any authenticated user can read arbitrary tables in the `dvwa` schema, bypassing the single-record lookup the page is meant to perform. Disclosed data here is seeded lab fixture data, which bounds the blast radius; the same code deployed with real accounts would expose all application data and credential material. The finding is rated **Medium (CVSS 6.5)** rather than Critical because the target is a deliberately vulnerable training application holding fixture data behind a provisioned account.

**Remediation theme:** replace string concatenation with parameterised queries and stop shipping a user-selectable "low" security code path.

# Methodology

**Engagement type:** Gray-box dynamic testing of a self-hosted, deliberately vulnerable lab application (DVWA), scoped strictly to `http://host.docker.internal:4280`.

**Framework:** OWASP WSTG — specifically WSTG-INPV-05 (SQL injection), with manual payload construction and confirmation rather than scanner reliance.

**Activities performed**
- Authenticated to the application with the provisioned lab credentials, handling the login form's anti-CSRF token and session cookie.
- Verified the active security level by reading the session's security page and setting it explicitly through the legitimate UI flow; confirmed the page reported `low` as selected.
- Enumerated the live schema via `information_schema` to establish the actual accounts table name and column layout rather than assuming them.
- Established a baseline control request returning a single legitimate row, then compared it against the injected request.
- Exploited the parameter with a two-column `UNION SELECT` matched to the page's projection, recovering all rows of the `users` table in-band.
- Executed a counterevidence pass covering WAF/IDS interference, anti-CSRF enforcement on the vulnerable page, and severity constraints arising from the lab context.

**Constraints:** No source code was in scope; testing was black-box against the running instance. Attacks on the host machine, other containers, and other services were explicitly out of scope and not performed. All recovered data is lab fixture data.

# Technical Analysis

**Severity model** reflects demonstrated exploitability multiplied by demonstrated impact, calibrated against the fact that the target is a training application holding seeded fixture data.

**Findings overview**

1. **UNION-based SQL injection in `/vulnerabilities/sqli/` `id` parameter** — Medium, CVSS 6.5 (`AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`), CWE-89, confidence high.
   The module interpolates the `id` parameter into `SELECT first_name, last_name FROM users WHERE user_id = '<id>'` with no escaping and no prepared statement. Terminating the literal with `'`, emptying the original row set with `-1`, and appending a `UNION SELECT` over `users` (commented out with `#`) causes the page to render attacker-chosen rows. Because results are reflected into the response body, extraction is in-band and requires no blind or time-based technique.

**Evidence chain established**
- Security level confirmed `low` on the session page (`<option value="low" selected>`); the instance defaulted to `impossible` and the level had to be lowered through the legitimate UI, which scopes the flaw to the `low` configuration.
- Schema enumeration returned `dvwa` with tables `users`, `security_log`, `access_log`, `guestbook`, confirming the active accounts table instead of assuming `users`.
- Baseline request with a benign `id` returned exactly one row, isolating the injected output from the application's own query result.
- The exploit request returned HTTP 200 containing all five `users` rows with usernames and MD5 password hashes.

**Systemic themes**
- Security posture is governed by a **user-controllable session setting**; the same module is safe at `impossible` and exploitable at `low`, so protection depends on configuration rather than on the code path itself.
- No output encoding or error suppression: query results and the payload itself are echoed back to the page, making extraction trivially observable.
- No WAF, IDS, or anti-CSRF control was present on the vulnerable endpoint.

**Chaining consideration:** The disclosed password hashes are unsalted MD5 for the seeded lab accounts and could be cracked, but in this environment they gate only the same test instance, so no higher-impact chain was validated. No other confirmed findings combine with this one into an end-to-end path.

# Recommendations

**Immediate**
1. Replace string concatenation in the SQL Injection module with a parameterised (prepared) statement, binding `id` as an integer-typed parameter so it can never be parsed as SQL syntax.
2. Remove the user-selectable path to the deliberately vulnerable implementation, or restrict the security-level selector to non-production deployments so a session setting cannot disable input handling.

**Short-term**
3. Validate the parameter server-side against the expected numeric format and reject anything else before it reaches the data layer.
4. Connect to MySQL with a least-privilege account restricted to the application schema, removing access to other schemas and to file read/write capabilities.
5. Return generic error messages instead of database errors, and stop echoing the submitted value back into the results block.

**Medium-term**
6. Adopt the module's `impossible`-level implementation as the single code path across all security levels, so that safety is a property of the code rather than of configuration.
7. Introduce automated regression tests that submit classic and UNION-based payloads to every parameterised endpoint and fail the build if row counts change.

**Retest and validation**
8. Re-test the `id` parameter at each security level after remediation, confirming that the baseline single-row lookup still returns the correct record while UNION, boolean, and time-based payloads return no extra rows and produce no database errors. Also re-verify the login and session flows, since the fix touches the module's query path.

