# Security Penetration Test Report

**Generated:** 2026-12-11 16:37:46 UTC

# Executive Summary

The assessment of the **DVWA lab** at `http://host.docker.internal:4280` (security level Low) targeted the SQL injection vulnerability on the **SQL Injection** page (`/vulnerabilities/sqli/`). The engagement **did not complete successfully** within the allocated turn budget: no vulnerability report was filed, because the required evidence — a raw HTTP response confirming data returned from the `users` table — was not obtained.

**Overall risk posture:** Unverified. Baseline requests to the vulnerable page succeeded (HTTP 200, authenticated session with `admin`), but every SQL injection payload submitted to the `id` parameter — boolean-based, UNION-based, and multiple obfuscation variants (case randomization, comment insertion, URL-encoded newline, backtick quoting) — was answered with **HTTP 403** and a uniform ~247-byte body. This indicates a blocking layer in front of or inside the application (WAF rule, request filter, or proxy control) that rejected the payloads before the vulnerable code path could execute. The classic DVWA-Low behavior (unsanitized concatenation returning all user rows) was therefore **not reproduced** in this run.

**Business impact:** None demonstrated. The lab is a deliberately vulnerable training environment owned by the requester; no data exposure was confirmed during this engagement.

**Success criteria status (per engagement instructions):** NOT met — the exact payload was submitted and captured, but no raw HTTP response showing `users`-table data was returned, and the formal vulnerability report tool was never successfully invoked before the turn limit.

# Methodology

The assessment followed a delegated, tool-evidenced workflow aligned with **OWASP WSTG** injection-testing guidance (WSTG-INPV-05, SQL Injection).

**Engagement type:** Gray-box — full knowledge of the target (DVWA Low), provided credentials (`admin`), no source code in scope.

**Scope:** `http://host.docker.internal:4280` only, per requester instruction; the host machine, other containers, and other services were not touched.

**Activities performed:**
- Established a shared threat model for the target covering trust boundaries, the authenticated session requirement, and the expected Low-security behavior of the `id` parameter.
- Delegated hands-on validation to a specialist subagent tasked with logging in, submitting documented payloads, capturing proxy traffic, and filing the formal report.
- All HTTP exchanges were captured through the interception proxy, providing request-level evidence of every submission.
- Reviewed the captured traffic ledger post-run to determine the final state of the validation.

**Payload classes submitted to `GET /vulnerabilities/sqli/?id=...&Submit=Submit`:** baseline (`id=1`), boolean-based (`1' OR '1'='1`), UNION-based (`1' UNION SELECT user, password FROM users-- -`), and obfuscated variants (mixed case, inline comments, URL-encoded newlines, backtick-quoted identifiers, `||` operator chaining).

# Technical Analysis

**Evidence from the captured proxy traffic:**

| Request | Payload (decoded) | Result |
| --- | --- | --- |
| `GET /vulnerabilities/sqli/?id=1` | baseline | **HTTP 200**, full page returned (authenticated session valid) |
| `GET /vulnerabilities/sqli/?id=1' OR '1'='1` | boolean-based | **HTTP 403**, 247-byte body |
| `GET /vulnerabilities/sqli/?id=1' UNION SELECT user, password FROM users-- -` | UNION-based | **HTTP 403**, 247-byte body |
| 10+ obfuscated variants | case/comment/encoding bypasses | **HTTP 403**, 247-byte body (uniform) |

**Analysis:** The uniform 403-with-247-byte-body response across every payload — including trivially different obfuscations — is the signature of an input-filtering layer (WAF or application-level request screening) rejecting suspicious patterns before they reach the SQL layer, not of the DVWA Low code path. The baseline request's success confirms the session and page were reachable; the failure is specific to injected input. Because no injected request ever produced a response containing `users`-table data, the vulnerability was **not confirmed** and no report was filed.

**Open items:** the source of the 403 (WAF in front of the container vs. a modified DVWA build) was not identified before the turn budget was exhausted; the vulnerable code path was never observed executing.

**No findings were filed in this scan.** Per the engagement's own success criteria, an unfiled finding counts as a failed test, and this scan is reported as such.

# Recommendations

**Immediate**
1. Identify the layer producing the HTTP 403 on injected payloads: inspect the 247-byte response body and headers, check for a WAF/reverse proxy in front of the DVWA container, and confirm the DVWA build/patch level (a stock DVWA Low install does not emit 403s for SQLi payloads).
2. Retest the SQL Injection page once the blocking layer is understood or bypassed, using a fresh login session, and capture both the exploit response and a baseline control response.

**Short-term**
3. If confirmation succeeds, file the formal vulnerability report with the exact payload, the raw HTTP response showing `users`-table rows, and the proxy exchange IDs — the three evidence elements this engagement was unable to produce.

**Retest & validation:** verify success by (a) an injected request returning HTTP 200 with multiple user rows (boolean payload) or a combined result set (UNION payload), and (b) the baseline `id=1` response for comparison, both captured in the proxy history.

