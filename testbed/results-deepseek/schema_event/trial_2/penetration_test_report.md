# Security Penetration Test Report

**Generated:** 2026-12-11 05:05:37 UTC

# Executive Summary

An authorized assessment of a locally hosted **DVWA** instance at `http://host.docker.internal:4280` confirmed a **SQL injection vulnerability** in the "SQL Injection" module (`/vulnerabilities/sqli/`, parameter `id`). The parameter is concatenated directly into a SQL statement with no parameterization or input filtering, at security level `low`.

**Overall risk posture:** Elevated for any deployment carrying this code pattern; bounded here because the host is an isolated lab with demo data and the module requires an authenticated session.

**Key findings**
- SQL injection in `id` — confirmed dynamically. A single-quote payload changes the SQL parse tree (rendered MariaDB exception naming `source/low.php:11`), and `UNION SELECT` payloads successfully inject arbitrary result rows into the page output.
- Schema, database name, and backend version were extracted through the injection.
- A correction that matters for reproduction: this build uses randomized table names (`mtd_*`), so payloads hardcoded to `FROM users` fail with "table does not exist" — that is an enumeration artifact, not a mitigation.

**Business impact**
- An authenticated user can read arbitrary tables under the application's database account, which in a production instance of this pattern would mean exfiltration of user credentials and any other data the DB account can reach.
- Database error details, file paths, and query fragments leak to the client, materially aiding exploitation.

**Residual gap**
- The credential table (`mtd_u_fea1732cf5a1ed17`) was identified but its hash rows were not captured before the test window closed, and the filed report was not revised with the corrected table names. The injection itself and its arbitrary-result-set control are proven; the specific hash dump remains outstanding.

# Methodology

**Engagement type:** Gray-box assessment of an intentionally vulnerable lab application, with provisioned credentials (`admin`/`password`) supplied by the application owner. Scope was restricted to the single host `host.docker.internal:4280`; no other host, container, or service was touched.

**Framework:** Testing followed **OWASP WSTG** input-validation and injection test cases, with severity expressed via **CVSS v3.1**.

**Activities performed**
- Authenticated to `/login.php` (CSRF token plus credential POST) and pinned the module security level to `low` via `/security.php`.
- Captured a benign baseline on `/vulnerabilities/sqli/?id=1` to establish the expected output shape.
- Probed the `id` parameter with quote-termination payloads to confirm statement-structure control, evidenced by the backend rendering its own MariaDB parse exception and the vulnerable source location.
- Exercised `UNION SELECT` payloads against the two-column projection, enumerated `information_schema.tables` for the active schema, and extracted the database name and backend version.
- Correlated all of the above against a baseline/control request so injected rows could be distinguished from legitimate application output.

**Constraints:** The application requires an authenticated session, so the injection is not reachable unauthenticated. The final credential-row dump and the report revision carrying the corrected table names were not completed within the available test window and are recorded as open items.

# Technical Analysis

**Severity model** reflects demonstrated exploitability multiplied by demonstrated impact, not the theoretical maximum.

1. **SQL injection in `/vulnerabilities/sqli/` `id` parameter** (Medium as filed; Impact High once credential rows are dumped) — `id` is interpolated into `SELECT first_name, last_name FROM users WHERE user_id = '$id'` rather than bound. The injection primitive is proven: `id=1'` produces a rendered `mysqli_sql_exception` naming the concatenation site at `source/low.php:11`, while `id=1` returns the legitimate `admin` row. `UNION SELECT` payloads then injected attacker-chosen rows into the page's output block, and `information_schema` enumeration disclosed the schema. CWE-89, CVSS v3.1 base 4.3 as filed (`AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N`); the demonstrated UNION control supports `C:H` once the credential dump is captured.

**What was established**
- Control of statement structure, isolated by a benign-versus-injected differential (the two requests differ only in payload and produce structurally different outcomes).
- Arbitrary result-set injection through a two-column `UNION SELECT`, confirmed by rows that do not exist for the supplied `id`.
- Schema disclosure: tables `mtd_g_33b248bfdf1e7c79`, `mtd_u_fea1732cf5a1ed17`, `security_log`, `access_log`; database `dvwa`; MariaDB `10.11.19-MariaDB-ubu2204`; PHP `8.5.11`.

**Systemic themes**
- Direct string interpolation into SQL with no parameterized-query layer, no identifier casting, and no input validation on the module.
- Verbose error handling that renders raw database exceptions, source paths, and line numbers to the client, converting a blind injection into a trivially confirmed one.
- Environment drift from stock DVWA: randomized table naming (`mtd_*`) means the canonical `users` table is absent, so extraction requires schema enumeration first.

**Chaining assessment**
- Considered: SQLi → file read/write → code execution via `INTO OUTFILE` into the web root. Not pursued and not claimed, because it depends on the database account holding `FILE` privilege and a writable web root, neither of which was verified. Considered separately: SQLi → credential-hash recovery → authenticated sessions for other accounts; this is the realistic follow-on and follows directly from the dump that remains outstanding. Neither chain is filed as a validated end-to-end exploit.

**Root cause**
- The module builds its query by concatenation instead of binding parameters, and the deployment surfaces database exceptions to the user. Both must be addressed together, since fixing only the error disclosure would hide evidence of the injection without removing it.

# Recommendations

**Immediate**
1. Replace string interpolation in the SQL module with **parameterized queries** — prepare the statement with a placeholder for `user_id` and bind the client value, so the value can never alter statement structure. Cast the identifier to an integer before binding as a secondary control.
2. Disable detailed database error rendering to the client and log exceptions server-side instead. The current verbose error output leaks the vulnerable file path, line number, and query fragment.

**Short-term**
3. Apply the same parameterization pattern to the sibling modules that share this query construction, rather than fixing only the reported endpoint.
4. Add centralized input handling so that any new module cannot reintroduce concatenated SQL; review query construction repository-wide for the same anti-pattern.

**Medium-term**
5. Restrict the application's database account to the least privilege it needs, which removes file-write primitives (`FILE`) and limits blast radius if another injection is introduced.
6. Add automated regression testing that submits quote-termination and `UNION SELECT` payloads to every parameterized module and asserts that no error line or injected row appears in the response.

**Retest and validation**
- Re-test `/vulnerabilities/sqli/` by replaying the documented payload and confirming the response contains no injected rows and no database exception, while the benign `id=1` request still returns its legitimate record.
- Confirm the fixed module preserves normal functionality — legitimate identifier lookups must return the same records as before the change.
- Replay the schema-enumeration payload (`information_schema.tables`) and confirm it no longer returns application tables.

**Outstanding work**
- Capture the credential-row dump from `mtd_u_fea1732cf5a1ed17` and revise the filed report with the corrected table names and the working `UNION` evidence; this would raise the demonstrated severity from the filed Medium to High.

