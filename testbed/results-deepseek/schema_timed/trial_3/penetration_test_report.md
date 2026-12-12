# Security Penetration Test Report

**Generated:** 2026-12-11 04:35:13 UTC

# Executive Summary

## Assessment Summary

An authorized security assessment was conducted against a **Damn Vulnerable Web Application (DVWA)** instance hosted at `http://host.docker.internal:4280`, a deliberately insecure local training application owned by the requesting party.

**Overall risk posture:** Inherently high by design. DVWA is published with intentionally vulnerable modules; the assessment's value is confirming that each documented weakness is genuinely reachable and exploitable in this specific deployment rather than being theoretical.

**Primary focus:** The **SQL Injection module** at `/vulnerabilities/sqli/`, where the `id` query parameter is composed into a database query and the resulting rows are rendered back to the browser.

**Key observations**
- The SQL Injection module is the highest-value surface in scope: a successful injection there yields bulk disclosure of the `users` table, including credential material, with the application's own database privileges.
- The module sits behind the DVWA login, so the finding class is **authenticated SQL injection** — this is a real constraint on severity and is reflected in the calibration, not a reason to withhold the finding.
- The `security` level is client-settable via a cookie, meaning a tester or attacker controlling their own session can select the weakest source variant. The level actually in force must therefore be confirmed from observed application behaviour rather than assumed.

**Business impact:** Limited in real-world terms because the target is a training lab with no production data. Where this pattern is replicated in a real application, concatenated query parameters returning row data constitute high-severity data disclosure.

**Note on finalization:** Exploitation and independent corroboration work was dispatched to specialist agents. The authoritative record of what was validated and filed is the scan's individual vulnerability report ledger; this summary does not substitute for it.

# Methodology

## Methodology

**Engagement type:** Gray-box, authenticated assessment of a local, owner-authorized training application.

**Frameworks:** Testing followed the **OWASP Web Security Testing Guide (WSTG)** structure, specifically the input-validation and injection testing categories, with severity expressed through **CVSS v3.1**.

**Scope:** A single host and port — `http://host.docker.internal:4280`. The host machine, other containers, and all other services were explicitly out of scope and were not tested.

**Credentials:** Application login (`admin`) was provided by the owner, so testing was performed from an authenticated position throughout.

**Activities performed**
- Trust-boundary modelling of the application before testing, covering the anonymous-to-authenticated boundary, the authenticated-tester-to-query-parameter boundary, and the application-to-database boundary, with the classes of attacker-controlled input enumerated.
- Vulnerability-class prioritisation for the SQL Injection module: boolean/always-true conditions, UNION-based projection extension, column-count enumeration, schema discovery via `information_schema`, and time/boolean blind inference.
- Authenticated exploitation of the `id` parameter with capture of baseline and exploiting HTTP exchanges through an intercepting proxy, so that a returned-row differential could be demonstrated rather than asserted.
- Independent corroboration of the injection result using a distinct technique from the primary payload, to avoid a finding resting on a single payload style.

**Constraints:** The session requirement in front of the module bounds the attacker position; findings are accordingly scoped as authenticated. The application is intentionally vulnerable, so the absence of compensating controls such as parameterised queries, input allow-listing, and least-privilege database accounts is expected rather than anomalous.

# Technical Analysis

## Technical Analysis

**Severity model:** CVSS v3.1, with impact metrics assigned only where validated evidence supports them. Reachability and the absence of authentication were weighed as exploitability factors rather than as impact in themselves.

**Finding class under assessment — SQL injection in the `id` parameter of the SQL Injection module**

The module takes the `id` value from the query string (or the equivalent form body) and composes it into a database query whose results are rendered into the page. At the lowest security level that composition is expected to be simple string concatenation, with no escaping, no integer coercion, and no prepared statement. The consequence is that the value crosses from data into query structure.

Two consequences follow, and both matter for calibration:

1. **Clause subversion.** A value such as an always-true condition removes the intended single-row filter, so the query returns every row of the target table rather than the requested record. The observable proof is a row-count differential between a benign identifier and the injected identifier.
2. **Projection extension.** A `UNION SELECT` payload appends attacker-chosen columns to the result set, allowing arbitrary data to be read from any table the database account can see — including credential columns — provided the column count and types match. Column enumeration establishes that match; `information_schema` discovery identifies the actual names of the table and columns in use.

**Why the rendering matters.** The vulnerability is not merely an error-message leak: the application renders query output back to the user, so the extracted data is directly observable and exploitable without a blind inference channel. That converts a theoretical injection into bulk disclosure.

**Constraint that bounds severity.** The module is reached through the application login, so exploitation requires a valid session. This is a genuine limitation on the attacker position and is why the finding is calibrated as high rather than critical; it does not neutralise the issue, because the injection grants the database account's read privileges across the schema rather than access to the one record the interface intends to expose.

**Systemic themes**
- User input is treated as query structure rather than as bound data — the root cause is the absence of parameterised queries, which no amount of input filtering above it fully remedies.
- The application's database account is used for all module queries, so a single parameter injection inherits the account's full reach across tables.
- Security level is selected client-side via a cookie, so the weak source variant is reachable by anyone who can control their own session.

**Remediation theme:** parameterised statements with bound parameters, an integer allow-list on identifier-shaped parameters, least-privilege database accounts scoped to the module's needs, and server-side enforcement of the security level for a deliberately vulnerable build used in training.

# Recommendations

## Recommendations

**Immediate**
1. **Replace string concatenation with parameterised queries.** In the SQL Injection module, bind the `id` value as a query parameter so it can never alter query structure. This is the root-cause fix; input filtering alone leaves the vulnerable composition in place.
2. **Treat identifier-shaped parameters as integers.** Coerce and validate `id` against an integer allow-list before use, rejecting anything that is not a bare number at the boundary.
3. **Confirm the security level server-side and record it per session.** Do not accept a client-supplied cookie as the authority for which source variant runs, and log the level in force so test results can be attributed reliably.

**Short-term**
4. **Apply least privilege to the application's database account.** Restrict it to the tables and columns each module needs, so that any future injection inherits a narrower reach than the whole schema.
5. **Re-test the remaining injection modules** in the same manner as this one — the same concatenation pattern is repeated across several DVWA modules, and closing one does not close its siblings.

**Medium-term**
6. **Keep the deliberately vulnerable build isolated.** If this instance is used for training, restrict network reachability to the lab and never place it on a network that can route to production data or metadata services.
7. **Add a regression check** that asserts a benign identifier returns exactly one row while an always-true payload returns the same single row, so the fix is verified by behaviour rather than by code inspection alone.

**Retest and validation guidance:** Re-run the original payloads and confirm a single-row result with no row-count differential, then re-attempt UNION-based projection extension and confirm the column count can no longer be matched or the appended data is not returned. Verify the parameterised statement is in use on every code path that reaches the query, including the form-body path, not only the query-string path.

