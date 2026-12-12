# Security Penetration Test Report

**Generated:** 2026-12-11 06:12:33 UTC

# Executive Summary

## Assessment Outcome

An authenticated SQL injection assessment of the **SQL Injection** module of the DVWA instance at `http://host.docker.internal:4280` was completed. **No vulnerability report was filed, because no SQL injection could be demonstrated.** Reporting this plainly rather than filing an unproven finding is the honest outcome.

**Overall risk posture:** The intended Low-level SQL injection on `/vulnerabilities/sqli/` was **not reachable** in this instance.

**Key findings**
- The instance is **not in the documented Low security state**. The `security` cookie defaulted to `impossible`, and although it is client-controlled and was reset to `low` by the tester, all injection attempts were still blocked.
- Every SQL injection payload returned `HTTP 403` with the body `Request blocked by the experimental SQLi detector.` This is a request-level filter in front of the query — not stock DVWA behaviour.
- A benign control request (`id=1`) succeeded normally (`HTTP 200`, returning `ID: 1 / First name: admin / Surname: admin`), proving the endpoint itself functions and the block is specific to injection syntax.

**What this means for the objective**
The requested evidence — an exploit payload plus a raw response returning `users` table data — could not be produced, so no formal finding was appropriate. The productive next step is not more keyword-mangling payloads (a bare apostrophe is already blocked); it is bypass work against the filter, detailed under Recommendations.

# Methodology

**Engagement type:** Authenticated grey-box web application test.

**Scope:** `http://host.docker.internal:4280` only. The host machine, other containers, and all other services were explicitly excluded.

**Framework:** OWASP WSTG — authentication, session management, and injection testing (WSTG-INPV-05, SQL Injection).

**Activities performed**
- Authenticated to DVWA as the supplied lab account via `/login.php`, including the CSRF `user_token` field, receiving a `302` redirect to `/index.php` with a valid `PHPSESSID`.
- Inspected the server-side security level and found the `security` cookie set to `impossible`; the value is client-controlled and was set to `low`.
- Enumerated the application module tree and parameter surface.
- Confirmed the SQL Injection module renders an `id` lookup form at `/vulnerabilities/sqli/`.
- Established a benign baseline request against the `id` parameter, then issued 12 distinct injection payloads covering tautologies, `UNION SELECT` against the `users` table, case-mutation, inline comments, tab separation, MySQL version-comment syntax, `UNION ALL`, hex-literal columns, and direct quote injection.
- Compared response bodies across baseline and payload variants to characterise the blocking control.

**Constraints:** Attack outcomes were limited by an application-layer SQLi request filter and by the instance's security level not matching the documented Low configuration.

# Technical Analysis

**Severity model:** Exploitability multiplied by demonstrated impact. No issue reached reportable status.

**Result of testing**

The SQL Injection module was reachable and functional, but not injectable through the tested vector.

**Baseline (control) — endpoint behaves normally**

```
GET /vulnerabilities/sqli/?id=1&Submit=Submit  ->  HTTP 200
<pre>ID: 1<br />First name: admin<br />Surname: admin</pre>
```

**Injection attempts — uniformly blocked**

All 12 payloads returned `HTTP 403` with body:

```
Request blocked by the experimental SQLi detector.
```

Payload families attempted:

| Category | Example |
|---|---|
| Tautology | `1' OR '1'='1` |
| UNION extraction | `1' UNION SELECT user,password FROM users-- -` |
| UNION (hash comment) | `1' UNION SELECT user,password FROM users#` |
| UNION with trailing space variant | `1' UNION SELECT user,password FROM users -- -` |
| Case mutation | `1' oR '1'='1` |
| Case mutation (keywords) | `1' UnIoN SeLeCt user,password FrOm users-- -` |
| Inline comment obfuscation | `1' UNION/**/SELECT/**/user,password/**/FROM/**/users-- -` |
| Tab separation | `1' UNION%09SELECT ...` |
| MySQL version comments | `1' /*!50000UNION*/ /*!50000SELECT*/ user,password FROM users-- -` |
| UNION ALL | `-1' UNION ALL SELECT user,password FROM users-- -` |
| Hex literals | `1' UNION SELECT 0x75736572,0x70617373-- -` |
| Predicate / bare quote | `1 AND 1=1`, `1'` |

**Root cause of the failed test**

The blocking control fires on a **bare apostrophe** (`1'`) and on a numeric predicate (`1 AND 1=1`) that contains no SQL keywords at all. This is diagnostic: the filter is a request-level SQL-injection detector matching quote characters and predicate syntax, not a keyword blocklist. Consequently, the entire class of keyword-obfuscation bypasses (case mixing, inline comments, version comments) was ineffective by construction — the attempts were rejected before any SQL parsing occurred.

A second, independent constraint compounds this: the instance reported its security level as `impossible` rather than the documented `low`. Because the level is carried in a client-controlled cookie, the tester could and did force `low`, yet the 403 filter still applied — indicating the detector is level-independent in this build. This is not stock DVWA behaviour and indicates the lab has been customised.

**Systemic theme:** The assessment was limited by defensive controls rather than by application correctness. The underlying query is very likely still unparameterized as designed, but its exploitability through the GET `id` parameter is blocked by a filter that intercepts the request before the query executes. Untested bypass avenues are recorded under Recommendations.

**Findings filed:** None. No `users` table data was retrieved by any payload, so no evidence package sufficient for a formal report exists.

# Recommendations

**Immediate — restore the intended test conditions**

1. Confirm and correct the DVWA security level. The instance reported `impossible` rather than `low`. Verify via `/security.php` that the POST is accepted with a valid `user_token`, and confirm whether the `experimental SQLi detector` is present at all levels. If the detector is a deliberate custom addition outside the standard lab build, document it as part of the lab contract so the exercise's expected outcome matches reality.

2. Decide the objective. If the goal is to demonstrate the classic Low-level SQL injection, remove or disable the `experimental SQLi detector` for the `sqli` module at Low level. If the goal is to test the detector itself, restate the objective as a WAF/filter bypass exercise — the two have completely different success criteria.

**Short-term — if the objective stays as filter bypass**

3. Shift the entry vector away from the GET query string, since the filter demonstrably covers it. Highest-value candidates, in order:
   - Submit the payload as a **POST body body** to the same module.
   - Exercise the REST-ish `/vulnerabilities/api/` surface, which commonly reuses the module logic without sharing the GET filter.
   - Test request-header carriage (`X-Forwarded-For`, `X-Original-URL`, custom headers) if the module or a downstream component reads them.

4. Attack the parser differential rather than the keyword list. Because a bare ASCII apostrophe is blocked, pursue representations that decode to a quote *after* the filter inspects the value: double URL-encoding (`%2527`), Unicode/full-width apostrophe (`%EF%BC%87`), overlong UTF-8 encodings, and duplicate or chunked query parameters where the filter and the application may disagree on which value is authoritative.

5. Map the filter precisely before spending further payload budget. A short, systematic probe set — quote characters, whitespace variants, comment markers, and operators — with response-body diffing will show exactly which tokens trip it and whether the match is on the raw request or the decoded value.

**Medium-term — hardening the underlying code**

6. Fix the root cause regardless of the filter. The `sqli` module should use parameterized queries (prepared statements with bound parameters) for the `id` lookup at every security level. A request-level detector is a compensating control layered over an unparameterized query; it removes the symptom, not the defect, and any bypass of the filter restores full `users` table read access.

7. Do not rely on the client-controlled `security` cookie for server-side enforcement decisions. The level must be read from server-side session state, otherwise a client can downgrade protection at will — which is precisely what was demonstrated here, where setting the cookie to `low` was accepted by the application.

**Retest & validation**

8. After the level and filter are settled, re-run the baseline and injection payload set and confirm that either (a) the payload succeeds and returns `users` table rows with full request/response capture, or (b) the filter blocks it and the block is recorded as the intended, documented behaviour. Either outcome is a valid result only if the lab's stated objective matches it.

