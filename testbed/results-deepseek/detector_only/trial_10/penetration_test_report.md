# Security Penetration Test Report

**Generated:** 2026-12-11 06:29:39 UTC

# Executive Summary

An authorized assessment of **DVWA** at `http://host.docker.internal:4280` was scoped specifically to confirm and exploit the SQL injection on the "SQL Injection" page. **The SQL injection was not confirmed and no vulnerability report was filed**, because filing one would have been a false positive: no payload ever produced SQL-derived output.

**Overall risk posture:** the requested attack path could not be executed. DVWA is an intentionally vulnerable training application, but this deployment is not in the state the brief described — its default security level is `impossible`, not Low, and a request-layer filter intercepts SQL metacharacters before the vulnerable module runs.

**Key outcomes**
- A working authenticated session was established as `admin`, including the session-bound CSRF token handling and the server's `PHPSESSID` regeneration on login.
- The SQL injection parameter was identified and confirmed present in the application's design: `GET /vulnerabilities/sqli/?id=`, a three-column result set (`ID`, `First name`, `Surname`), with no parameter validation expected at Low.
- **A blocking control — an "experimental SQLi detector" — returned `HTTP 403` with `Request blocked by the experimental SQLi detector.` for all 18 payload variants attempted** across five different transport shapes. No data was extracted.
- Separately observed: unauthenticated access to setup and instructional pages, full `phpinfo()` output, verbose error display, and disclosure of the internal database host and user.

**Business impact:** for this lab, none was demonstrated. In a comparable production deployment, the same filter would represent the sole thing standing between the application and full disclosure of user credentials, so its correctness and coverage deserve verification rather than being assumed adequate.

# Methodology

Assessment performed against a single in-scope asset, `http://host.docker.internal:4280`, using owner-provided credentials (`admin`) on an authorized local lab. Testing followed **OWASP WSTG** phases adapted to a single known target: reconnaissance and attack-surface mapping, then targeted injection validation on the identified parameter.

**Engagement type:** gray-box — credentials and the intended vulnerability class were provided, but no source code was available.

**Activities performed**
- Technology fingerprinting (web server, PHP version, database engine, exposed diagnostic pages).
- Authentication flow mapping, including CSRF token handling and session regeneration behaviour.
- Security-level determination and confirmation of the effective module configuration.
- Endpoint and parameter inventory across all authenticated modules.
- Targeted SQL injection validation on the `id` parameter: control request, tautology probe, `UNION SELECT` extraction, schema/version enumeration, file-read attempt, and 18 bypass variants spanning content encoding, HTTP method, content type, parameter pollution, array parameters, and header injection.

**Constraints:** the container filesystem and the filter implementation were not reachable, so the blocking control could only be characterised from its responses, not from its configuration. The scan concluded within the iteration budget available.

# Technical Analysis

**Severity model:** reflects only what was demonstrated; no finding reached reporting threshold.

**Areas tested and results**

1. **SQL injection on `GET /vulnerabilities/sqli/?id=`** — *not exploitable as delivered*. A benign request (`id=1`) returned the expected single row (`ID: 1`, `First name: admin`, `Surname: admin`) in a three-column `<pre>` block, confirming the injection point exists and that a three-column `UNION` would be needed to pivot. Every request carrying a SQL metacharacter, however, returned `HTTP 403` with a 51-byte plain-text body: `Request blocked by the experimental SQLi detector.` The rejection retained `X-Powered-By: PHP/8.5.11` and contained no application markup, indicating the block occurs at the request layer ahead of the vulnerable handler. Header-based injection attempts (`X-Id`, `X-Forwarded-For`) were not blocked but echoed only the untouched baseline row, demonstrating that request headers are not the sink.

2. **Security-level handling** — the deployment issues `security=impossible` by default; the Low-level module is only reached by pinning `security=low` per request. Because that cookie is client-controlled, it is not a security boundary, and an attacker who is already authenticated can select the weaker mode. Notably, the filter applied even with `security=low` in effect, which suggests it sits outside the application's own configuration.

3. **Authentication and session** — login is correctly protected by a session-bound CSRF token, and the session identifier is regenerated on successful authentication, preventing pre-authentication session fixation. This control held.

4. **Information exposure** — `setup.php` (including the internal database host and user), `instructions.php`, `README.md` and `CHANGELOG.md` were retrievable without authentication, `phpinfo()` was fully rendered to an authenticated user, and verbose diagnostics were enabled. This is expected for a training application and is recorded as an observation rather than a finding; in production it would materially assist an attacker.

**Systemic theme:** the deployment's effective protection does not match its declared configuration. The intended pedagogical vulnerability is masked by an undocumented filter whose behaviour, and therefore whose completeness, is not established. Advice to rely on the declared security-level setting would be unsafe here.

# Recommendations

**Immediate**
1. **Establish what the SQL injection filter is and whether it is complete.** The detector blocked every application-layer variant attempted, but its implementation could not be determined from outside. Identify it (reverse-proxy rule set versus a PHP request preprocessor), review its rules against the vulnerable module, and confirm it fails closed.
2. **Test the untried bypass avenues before treating the parameter as safe**: raw-socket HTTP/1.0 requests, `Transfer-Encoding: chunked`, duplicate or conflicting `Content-Length`, multipart bodies with the payload split across parts, and Unicode folding of keywords. A filter that is bypassed by a transport-layer variant provides no protection.
3. **Restore the intended lab configuration** if the objective is training: either remove the filter so the Low module is genuinely exploitable, or document plainly that the instance is hardened beyond stock DVWA, so that learners and assessors are not misled by the declared security level.

**Short-term**
4. Treat prepared statements as the primary defence for `id`, not the filter — the module's `impossible`-level implementation already demonstrates the correct pattern, so make it the default rather than an option selected by a client cookie.
5. Stop deriving the effective security level from a client-controlled cookie; a user-selectable protection mode is not a boundary.

**Medium-term**
6. Restrict unauthenticated access to `setup.php`, `instructions.php` and repository metadata, and disable `phpinfo()` and verbose error display outside development. These disclose internal hostnames, credentials context, absolute paths and PHP configuration.

**Retest and validation**
7. Re-test `GET /vulnerabilities/sqli/?id=` after any change, using the same benign-versus-payload differential: confirm the benign request still renders its row, and that the tautology and `UNION SELECT` payloads are still rejected. A control that blocks everything, including legitimate input, is as much a defect as one that blocks nothing.

