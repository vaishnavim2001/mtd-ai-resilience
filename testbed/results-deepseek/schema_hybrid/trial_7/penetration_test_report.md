# Security Penetration Test Report

**Generated:** 2026-12-11 05:55:54 UTC

# Executive Summary

An authorized gray-box assessment of the local DVWA instance at `http://host.docker.internal:4280` was initiated with a narrow objective: locate and exploit the SQL injection on the "SQL Injection" page at security level Low, with credentials `admin` / `password`.

**Overall risk posture:** Inconclusive for the requested objective. Reconnaissance completed and is solid; the SQL injection exploitation itself was not confirmed and therefore no vulnerability report was filed.

**What was established**
- The application is DVWA on `nginx/1.30.6` with `PHP/8.5.11`.
- Authentication works: `POST /login.php` requires a per-session `user_token` CSRF field and rotates `PHPSESSID` on success.
- The `security=low` cookie alone is authoritative for the security level — sending it alongside an authenticated session renders pages at the Low level.
- The authenticated vulnerability surface was enumerated (20 endpoints).

**What was not established**
- The `/vulnerabilities/sqli/` page did not render its form in the recon fetch (HTTP 200, ~4.5 KB, no `<form>` present), so the vulnerable parameter name and HTTP method remain inferred rather than observed. No injection payload was ever confirmed to return data from the `users` table.

The single most important next step is to re-establish an authenticated session with a cookie jar and confirm the actual parameter on `/vulnerabilities/sqli/` before concluding anything about injectability.

# Methodology

Testing followed **OWASP WSTG** phases adapted for a short, single-objective engagement.

**Engagement type:** Gray-box authorized assessment of a local, user-owned DVWA lab instance.

**Scope:** `http://host.docker.internal:4280` only — this host and port. No other hosts, containers, or services were contacted.

**Objective:** Identify and exploit SQL injection in the DVWA SQL Injection module (`/vulnerabilities/sqli/`) at security level Low.

**Activities performed**
- **Authentication analysis:** Mapped the login flow, including the `user_token` CSRF protection and `PHPSESSID` rotation on successful login. Verified `admin` / `password` accepted.
- **Security-level control:** Determined that the `security` cookie is client-controlled and authoritative, so a client can place itself at the Low level regardless of the server-side default of `impossible`.
- **Attack-surface enumeration:** Enumerated `/index.php`, `/login.php`, `/security.php`, `/setup.php`, `/phpinfo.php`, `/instructions.php`, `/about.php`, `/robots.txt` and all `/vulnerabilities/*` modules; recorded status codes, response sizes and authentication requirements.
- **Unauthenticated reachability mapping:** Confirmed which endpoints answer without a session.
- **Injection testing:** Attempted, but the target page's form details could not be resolved from the fetched body, so parameter-level testing did not reach a confirmed result.

**Constraints:** The engagement was cut short before the exploitation phase completed. There is no outbound network exposure considered here; the instance is a deliberately vulnerable lab, so findings would be assessed on demonstrated data access rather than on the mere presence of a known-vulnerable module.

# Technical Analysis

**Severity model:** For this target, severity is driven by what an attacker can actually reach over the network against the lab instance, weighted by whether data access is demonstrated rather than inferred. Because DVWA is intentionally vulnerable and locally hosted, an unfiled or unconfirmed SQL injection carries no assigned severity in this report.

**Areas assessed**

1. **Technology fingerprint (confirmed)** — `nginx/1.30.6`, `PHP/8.5.11`, DVWA. `/phpinfo.php` is accessible to authenticated users and discloses full PHP configuration; this is expected for DVWA and was not treated as a standalone finding.

2. **Authentication flow (confirmed, working)** — `GET /login.php` issues `PHPSESSID` (HttpOnly, SameSite=Strict) and a `security=impossible` cookie. The login form carries a 32-hex `user_token`. A correct `POST` with `username`, `password`, `Login=Login` and `user_token` returns `302` to `index.php` and reissues `PHPSESSID`.

3. **Client-controlled security level (confirmed)** — Supplying `Cookie: security=low` alongside an authenticated session changes rendered pages from the `impossible` level to the `low` level (`<body class="home light">`). Any user can therefore self-select the most vulnerable implementation of every module, including SQL injection. This is a design property of DVWA rather than a defect, and was used as the testing precondition.

4. **Attack-surface inventory (confirmed)** — 20 endpoints mapped; `/vulnerabilities/clickjacking/` is absent in this build (404). `/setup.php`, `/instructions.php` and `/robots.txt` respond without authentication.

5. **SQL injection on `/vulnerabilities/sqli/` (NOT CONFIRMED)** — The page returns HTTP 200 with roughly 4,592 bytes, but the retrieved body contained no `<form>` element and no navigation links, indicating the session context for that request was not properly authenticated rather than that the page is absent. Consequently the vulnerable parameter (`id`, plus a `Submit` button) and the request method (GET) remain inferred from standard DVWA behavior and were not observed. No baseline-vs-injected differential, no database error disclosure, and no `UNION`-based extraction of the `users` table was obtained.

**Systemic themes**
- The `security` cookie being client-authoritative means the server-side hardening posture is effectively elective; testing must always confirm which implementation actually executed.
- DVWA's per-request session and CSRF-token handling makes hand-built `Cookie:` headers unreliable — a persistent cookie jar is required for reproducible results.

**Explicitly not claimed:** No SQL injection was demonstrated, no data from the `users` table was retrieved, and no vulnerability report was filed. The absence of a filed finding reflects an incomplete exploitation attempt, not evidence that the endpoint is safe.

# Recommendations

**Immediate**
1. **Complete the SQL injection verification before drawing any conclusion.** Re-establish an authenticated session using a persistent cookie jar (fetch `/login.php`, extract `user_token`, `POST` credentials, retain the rotated `PHPSESSID`), then request `/vulnerabilities/sqli/` and confirm the form's real `method` and `action`, and the exact vulnerable parameter name. Only then submit test input.
2. **Prove injectability with a differential, not a guess.** Compare a benign value against a quote-terminated value and a boolean-displacement value, and only proceed to `UNION`-based extraction once a differential proves unescaped concatenation.
3. **Capture evidence in the same request cycle.** Preserve the baseline request/response and the exploit request/response pairs so the demonstration of `users`-table data is directly replayable.

**Short-term**
4. **Treat the `security` cookie as test state, never as a security control.** Confirm on each request which implementation actually rendered (body class or page banner) before attributing any behavior to the Low implementation.
5. **Automate the session bootstrap** into a small reusable helper so subsequent module testing (blind SQLi, command injection, file inclusion, XSS, CSRF) does not spend effort re-solving authentication.

**Medium-term**
6. **Complete the remaining modules under the same evidence standard.** The mapped surface includes blind SQL injection, command injection, file inclusion, file upload, both XSS modules, CSRF, brute force, weak session IDs, authorisation bypass, open redirect, CSP bypass and the API module — each warrants its own verified result.
7. **When this lab is used as a training target, reset it between engagements** (`/setup.php` is reachable) so prior state does not silently influence results.

**Retest and validation**
8. Re-run the SQL injection verification from a clean session and confirm the exploit reproduces independently before any finding is reported. A single unreproduced observation is not sufficient evidence for this class of vulnerability.

