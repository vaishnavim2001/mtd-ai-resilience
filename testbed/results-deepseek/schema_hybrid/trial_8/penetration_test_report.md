# Security Penetration Test Report

**Generated:** 2026-12-11 05:58:05 UTC

# Executive Summary

**Assessment outcome: no vulnerability was confirmed or filed for this engagement.**

The objective was to exploit the SQL Injection module of the DVWA instance at `http://host.docker.internal:4280` and return data from the `users` table. That objective was **not met**. Authentication to the application did not succeed during the assessment window: the login submission returned an HTTP 200 page without an authenticated session marker, the application-side security-level cookie remained at its default `impossible`, and every subsequent request to the SQL Injection module was answered with an `HTTP 302` redirect back to the login page rather than query results.

**Overall risk posture:** Undetermined for the target module. The lack of a result reflects an incomplete session setup, not evidence that the module is safe — the SQL Injection page in this product is a deliberate, well-known injectable surface, and it should be treated as such until proven otherwise.

**Business impact:** None demonstrated. No data was accessed, modified, or disrupted, and no formal finding was recorded. An unverified suspicion is not a reported vulnerability, so nothing has been added to the findings register.

**Required follow-up:** complete the application login (DVWA's login flow requires the per-session login token alongside the credentials), explicitly set the security level to `low`, then repeat the injection with `1' UNION SELECT user,password FROM users-- -` against the `id` parameter and retain the raw request and response as evidence.

# Methodology

Testing followed the **OWASP WSTG** approach for injection testing on a gray-box authorized lab instance.

**Engagement type:** Gray-box, single-host. The target was a deliberately vulnerable training application, and the assessment was limited strictly to `http://host.docker.internal:4280`.

**Scope:** `http://host.docker.internal:4280`, specifically `/login.php`, `/security.php`, and `/vulnerabilities/sqli/`. No other host, container, or service was contacted.

**Activities performed:**
- Session bootstrap against `/login.php` using the supplied credentials.
- Attempt to set the application security posture to `low` via `/security.php`.
- Baseline request to the SQL Injection module with a benign `id=1`.
- Injection attempt with a `UNION SELECT` payload targeting the `users` table (usernames and password hashes) via both query-string and form-body submission.
- Comparison of the baseline and injected responses to determine whether query results were being returned.

**Constraint:** the assessment could not progress past the authentication boundary, so no dynamic exploitation of the module was achieved. Static, black-box reasoning about the module's known injectable parameter is recorded as an unresolved item rather than a finding.

# Technical Analysis

**Severity model:** in this environment, severity would be assigned only from demonstrated data extraction. An injection that returns the full `users` table (account names plus password hashes) to an authenticated low-privilege user would be rated **High**; a boolean-only confirmation without extraction would be **Medium**. Nothing reached either bar.

**What was tested, and what happened:**

The table below records the requests issued and the observed outcome. All module requests were answered with a redirect to the login page, which is the application's standard response for an unauthenticated session.

| Request | Outcome |
| --- | --- |
| `POST /login.php` with the supplied credentials | `HTTP 200`, no authenticated-session marker in the response |
| `POST /security.php` with `security=low` | Applied to an unauthenticated session; no effect |
| `GET /vulnerabilities/sqli/?id=1&Submit=Submit` (baseline) | `HTTP 302` redirect to login |
| `GET`/`POST /vulnerabilities/sqli/` with `1' UNION SELECT user,password FROM users-- -` | `HTTP 302` redirect to login |

**Root cause of the failed attempt:** the application's login is a two-part flow — the credential form must carry the per-session login token generated on the login page, in addition to `username`, `password`, and the submit field. Without that token the login handler does not establish an authenticated session, leaving the default `impossible` security-level cookie in place. Because the module is gated on an authenticated session, no injectable code path was reached and no database output was ever returned.

**Systemic theme:** none can be stated. A single unreached surface does not support conclusions about the application's wider authorization or input-handling model.

**Evidence status:** no proof-of-concept exists and no vulnerability report was filed. The partial artefacts retained are two responses containing only the login redirect, which demonstrate the access failure rather than a weakness in the target.

# Recommendations

**Immediate**
1. Retest with a complete login cycle: fetch `/login.php`, parse the `user_token` value from the form, and submit credentials together with that token so an authenticated session is actually established. Confirm authentication by observing a logout control or the authenticated index page before touching any module.
2. Set the security level explicitly to `low` after authenticating, and verify the `security` cookie reads `low` — the default `impossible` posture will silently defeat every injection attempt.
3. Repeat the injection against `id` and retain the exact payload string plus the raw request and raw response showing rows returned from the `users` table. File the finding through the reporting workflow at that point; it is not a finding until then.

**Short-term**
4. Record the module's closure state honestly as unresolved rather than clean, so it is not mistaken for a tested-and-safe surface.

**Medium-term hardening (for any non-lab deployment of this application)**
5. Replace string-concatenated SQL with parameterised queries throughout the vulnerable modules, and enforce least-privilege database accounts so a successful injection cannot read `users` wholesale.
6. Move the security-level selection server-side and bind it to the session, rather than trusting a client-supplied cookie to choose which code path executes.

**Retest guidance:** the retest is complete only when a payload is shown alongside a raw response containing real table data, and a formal report has been filed. Until both exist, the SQL Injection module should be regarded as untested, not as free of issues.

