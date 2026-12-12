# Security Penetration Test Report

**Generated:** 2026-12-11 05:51:52 UTC

# Executive Summary

An authorized assessment was performed against the DVWA instance at `http://host.docker.internal:4280` (deliberately vulnerable training lab, owned by the requester), focused on the **SQL Injection** module.

**Overall risk posture:** Elevated, but lower than the lab's intended maximum. The injection itself is confirmed and proven; the credential-extraction escalation was **not** achieved.

**Key findings**
- **Confirmed SQL injection** in the `id` parameter of `GET /vulnerabilities/sqli/` at security level `Low`. A single quote (`id=1'`) breaks out of the string literal and produces an uncaught `mysqli_sql_exception` that discloses the executed query, the database name (`dvwa`), and the code location (`vulnerabilities/sqli/source/low.php:11`). Filed as a formal finding with the exact payload, the benign-vs-injected response pair, and captured HTTP exchanges.

**Evidence status against the engagement's success criteria**
- Exact payload submitted: **captured** (`id=1'`, and the equivalent URL-encoded form).
- Raw HTTP response proving data returned from the `users` table: **NOT captured.** Extraction payloads such as `UNION SELECT user,password FROM users` failed because **the `dvwa.users` table does not exist in the active schema** — the instance's database has evidently not been initialised. This is stated plainly rather than represented as a completed extraction.
- Formal report filed: **yes** (`CWE-89`, confidence `high` for the injection, rated at the impact actually demonstrated).

**Business impact:** On a lab instance, limited to proof that the undefended code path is reachable and that verbose error handling leaks query and schema detail. The material risk is the demonstrated absence of parameterisation in the `low` implementation, which on any real deployment would permit bulk extraction of credentials.

**Overarching remediation theme:** Replace string concatenation with parameterised queries (as the module's `impossible` implementation already does) and suppress verbose database errors from client-facing responses.

# Methodology

Assessment was conducted per **OWASP WSTG** (WSTG-INPV-05, SQL Injection) against a single in-scope HTTP service; PTES-style phases were followed for target definition, surface mapping, and controlled exploitation.

**Engagement type:** Grey-box / authenticated black-box. Credentials for the `admin` account were supplied by the requester. Testing was strictly limited to the named host and port; no attempt was made to reach the host machine, other containers, or unrelated services.

**Scope:** `http://host.docker.internal:4280` only, with the `SQL Injection` module (`/vulnerabilities/sqli/`) as the primary target.

**Activities performed**
- Session establishment via `/login.php` with the provided credentials, carrying the resulting session cookie.
- Security-level enforcement to `Low` (the level requested for this engagement), verified through the module's Level indicator.
- Differential testing of the `id` parameter: a benign baseline value versus injected values, using identical session and cookie context so the only variable was the parameter value.
- Error-based confirmation of the injection sink and, in the escalation phase, attempts to pivot to `UNION`-based row extraction from the `users` table.
- Evidence capture at the HTTP layer for both the control and the exploited request.

**Constraints encountered:** The escalation step was blocked by target state rather than by a defensive control — the expected `users` table is absent from the active schema on this instance, so row extraction could not be demonstrated within the test window. The finding was therefore scored on the impact that was actually proven (query and schema disclosure) rather than the unproven extraction outcome.

# Technical Analysis

**Severity model:** exploitability multiplied by demonstrated impact. Findings were scored on what the proof of concept actually returned, not on the theoretical ceiling of the vulnerability class.

**Reported findings**

1. **SQL Injection in `id` at `/vulnerabilities/sqli/`** — `Medium` (CVSS 4.3, `AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N`, `CWE-89`).

   The `Low` implementation of the module interpolates the request parameter directly into the SQL statement with no escaping and no parameter binding:

   ```php
   $query  = "SELECT first_name, last_name FROM users WHERE user_id = '$id';";
   $result = mysqli_query($GLOBALS["___mysqli_ston"], $query) or die('<pre>' . mysqli_error(...) . '</pre>');
   ```

   The parameter therefore reaches SQL syntax rather than being confined to a string literal. Confirmation was differential: `id=1` returned one legitimate record (`ID: 1 First name: admin Surname: admin`), while `id=1'` returned a fatal `mysqli_sql_exception` raised at the `mysqli_query` call in `source/low.php` line 11, disclosing the query prefix and the database name `dvwa`. Because the two requests differed only in the parameter value within the same session, caching, WAF behaviour, and session state are excluded as causes.

**Extraction escalation — not achieved.** `UNION SELECT` payloads targeting `users` failed with `Table 'dvwa.users' doesn't exist`. The active schema on this instance lacks the table the module is written against, so no rows, usernames, or password hashes were retrieved. This is a target-state precondition, not an application control, and it is the single remaining gap between the demonstrated `Medium` impact and the `High` outcome defined for this module. Initialising the instance's database (the application's own setup routine) and re-running the extraction payload is the direct next step to close it.

**Systemic themes**

- *Missing parameterisation*: the `Low` code path uses string concatenation, while the `impossible` path already uses prepared statements — the safe pattern exists in the codebase but is not applied at this level.
- *Verbose error handling*: uncaught database exceptions are rendered to the client together with the failing query, schema name, and absolute file paths, converting an injection into a reliable schema-disclosure oracle and materially reducing the effort an attacker must expend.
- *Client-controlled security level*: the `security` cookie is read per request and selects which implementation executes, so any authenticated user can place the application in its undefended mode. This is by design in DVWA, but it reinforces that level selection is not a security control.

**Chaining assessment.** The injected parameter was checked against the adjacent `sqli_blind` module and the credential-extraction path. No end-to-end chain raising impact above the filed finding was validated: extraction is blocked by the absent table, and no other confirmed finding was available to compose with this one. The `users`-table extraction, once the schema is initialised, would itself be the meaningful high-impact end state and is documented as the concrete next escalation rather than an assumed result.

# Recommendations

**Immediate**

1. **Parameterise the query.** Bind `id` as a typed parameter (integer) rather than interpolating it into the statement, mirroring the prepared-statement approach already used by the module's `impossible` implementation. This closes the injection at its root cause rather than filtering characters.
2. **Stop returning database errors to clients.** Disable verbose error display for client-facing responses and log database exceptions server-side, so that schema names, query fragments, and filesystem paths are no longer disclosed. This alone converts an error-based disclosure into a blind oracle and removes a significant reconnaissance advantage.

**Short-term**

3. **Validate the parameter's type and range** at the controller boundary, rejecting anything that is not a positive integer before it reaches the data layer. Treat this as defence in depth behind parameterisation, not as the primary control.
4. **Apply least privilege to the application's database account**, restricting it to the objects the application genuinely needs, so that any future injection has a bounded blast radius.

**Medium-term**

5. **Normalise the codebase's data-access pattern.** Audit the other modules for the same concatenation idiom and adopt a single parameterised data-access helper across all security levels, so the safe pattern is the only pattern available to future code.
6. **Initialise and verify the lab dataset** so that extraction-focused tests can run against the intended schema, and baseline each module's expected behaviour to make regressions detectable.

**Retest and validation**

Re-run the injection test after remediation and confirm that both the benign and the crafted values return a normal record set with no database exception text. Once the instance's `users` table is present, re-attempt the `UNION`-based extraction and record the outcome — if extraction succeeds there, this finding should be re-rated upward to reflect demonstrated retrieval of credential material.

