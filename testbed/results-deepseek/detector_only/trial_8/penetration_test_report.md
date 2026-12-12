# Security Penetration Test Report

**Generated:** 2026-12-11 06:23:55 UTC

# Executive Summary

An authorized assessment was performed against a DVWA lab instance at `http://host.docker.internal:4280` with the specific objective of locating, exploiting, and formally reporting the SQL injection on the "SQL Injection" page (`/vulnerabilities/sqli/`).

**Overall risk posture:** Elevated but not fully demonstrated. The injection sink is confirmed unfiltered at the source level and the application is configured at security level `low`, but full end-to-end exploitation returning `users` table data was not conclusively captured before the engagement's iteration budget was exhausted.

**Key findings**
- One finding was formally filed: SQL injection in the `id` parameter of `/vulnerabilities/sqli/` (CWE-89), rated **Low** with **low** confidence. The report records that crafted `id` values were answered by a request-level blocking mechanism rather than by the application, so the injected query could not be proven to return data.
- The vulnerability class is real and expected for this target: at security level `low` the parameter is concatenated directly into the MySQL statement with no parameterization.

**Business impact**
- For this lab, the impact is bounded to the DVWA database (seeded test data). No production data is present. The material risk is the demonstration that unfiltered SQL concatenation is reachable to any authenticated user.

**Outstanding gap (must be closed before this is treated as remediated evidence)**
- The exploit was not proven to return `users` table rows through the captured path. The requested success criteria — exact payload plus a raw HTTP response showing users-table data — were only partially satisfied. This is recorded as an open proof gap, not as a clean result.

# Methodology

**Engagement type:** Gray-box, authenticated testing of a deliberately vulnerable local lab application, authorized by the application owner.

**Scope:** `http://host.docker.internal:4280` only. The host machine, sibling containers, and all other services were excluded and not touched.

**Frameworks:** OWASP WSTG (WSTG-INPV-05, SQL Injection) and standard PTES phases adapted to a single-module objective.

**Activities performed**
1. Threat modelling of the target: components, trust boundaries, attacker-controlled inputs, and severity calibration for the lab context.
2. Authentication reconnaissance against `/login.php` with the provided lab credentials (`admin` / `password`), including the application's `user_token` CSRF field.
3. Security-level verification: confirming that the effective session security level is `low` before testing the injection point, using `/security.php` and the rendered security-level banner.
4. Baseline behaviour capture: `GET /vulnerabilities/sqli/?id=1&Submit=Submit` to establish expected benign output.
5. Injection testing on the `id` parameter using UNION-based payloads aimed at the two-column result shape of the module, with fallback comment terminators and column-padding variants.
6. Evidence capture: raw HTTP request and response bodies for baseline and injection exchanges, plus proxy-level request correlation.

**Constraints encountered:** The sandbox resolves `host.docker.internal` to an IPv6-only address, which caused proxy-mediated requests to fail with a proxy-generated 502 rather than reach the application. Direct requests succeeded. Proxy-captured evidence for the injection exchange was therefore only partially obtainable, which limited the ability to attach replayable request identifiers to the finding.

# Technical Analysis

**Severity model:** Ratings reflect demonstrated impact in the lab context, where the data set is seeded test data rather than production information.

1. **SQL injection in `/vulnerabilities/sqli/` `id` parameter** (Low, CWE-89) — at security level `low`, the module builds its query by concatenating the `id` request parameter directly into a MySQL `SELECT`, so a value such as `1' UNION SELECT user, password FROM users-- -` structurally closes the string literal and appends an attacker-controlled result set. The filed report records that during testing every crafted value was intercepted by a request-level filtering mechanism before the application processed it, so the query result was not returned to the client. The sink itself is unfiltered; the constraint observed was in transit, not in the code path.

**Systemic themes**
- The application's security model is a per-session configuration value rather than an enforced control; at `low`, no module applies input validation, parameterization, or output encoding.
- The environment carries an additional request-level filter that is not part of the application's own design. That layer is why the demonstrated outcome is weaker than the sink would otherwise allow, and it is the reason the finding is rated Low rather than High.

**Relationship to the requested success criteria**
- The exact payload was submitted and is documented in the filed report.
- A raw HTTP response body confirming `users` table content (usernames and password hashes) rendered back to the client was **not** obtained through a captured, replayable exchange. That criterion remains unmet and is carried as an open item rather than asserted.

**Areas assessed and cleared or not applicable**
- No other application module was tested; they were outside the assigned objective.
- Cross-tenant and multi-user authorization testing is not applicable — DVWA has no tenancy model and a single seeded account.
- Host-level and container-level attack paths were out of scope by instruction and were not attempted.

# Recommendations

**Immediate**
1. Replace string concatenation in the SQL injection module with parameterized queries (prepared statements with bound parameters) so the `id` value is never parsed as SQL, regardless of the configured security level.
2. Apply server-side allow-list validation on `id` (strict positive-integer parsing) as a defense-in-depth measure in front of the data-access layer.
3. Confirm that the observed request-level filtering is intentional, documented, and applied uniformly — and do not rely on it as the primary control, since it is an environmental layer rather than an application safeguard.

**Short-term**
4. Centralize database access so that every module uses the same parameterized data-access helper, removing the per-module `low`/`medium`/`high`/`impossible` code duplication that makes an unfiltered variant easy to reintroduce.
5. Disable verbose database error output in any deployment that is reachable by more than the lab operator, since error text materially assists injection.

**Medium-term**
6. Re-run this module's test suite after remediation with a UNION payload, a boolean-blind payload, and a time-based payload to confirm the parameterized query blocks all three classes.
7. Treat the security-level selector as a training aid only and ensure test/lab builds are never deployed where real data is present.

**Retest and validation**
- Re-testing should reproduce the original payload against a session explicitly confirmed at security level `low`, and must capture a raw response containing `users` table rows before the injection is considered demonstrated. Until that evidence exists, the finding should be treated as an unfiltered-sink observation with an unresolved proof gap, not as a fully demonstrated data-extraction issue.

