# Security Penetration Test Report

**Generated:** 2026-12-11 05:31:12 UTC

# Executive Summary

An authorized assessment of the tester-owned DVWA lab instance at `http://host.docker.internal:4280` confirmed a **SQL injection** vulnerability in the "SQL Injection" page (`/vulnerabilities/sqli/`, parameter `id`), filed as `vuln-0001`.

**Overall risk posture:** Elevated as a training lab, but expected — DVWA ships intentionally vulnerable modules. Nothing external or production-facing was affected.

**Key finding**
- **SQL Injection (`id` parameter)** — payload `1' OR '1'='1` was submitted to `/vulnerabilities/sqli/?id=1' OR '1'='1&Submit=Submit` with an authenticated session, and the raw HTTP response returned every row of the `users` table (usernames and password hashes), proving the `WHERE user_id = '...'` clause was bypassed. CVSS 6.5 (Medium), confidence high, CWE-89.

**Business impact**
- In a production analogue this would mean any authenticated user could read the entire user credential table, directly enabling account takeover. For this lab the data is seed data only.
- No real user data exists on the target; the container is locally bound and belongs to the tester.

**Other observations**
- The instance exposes `phpinfo.php` and `setup.php` unauthenticated, and every module under `/vulnerabilities/` is reachable by any authenticated session with no role separation. The `security` level is client-settable and is not a security control.

# Methodology

**Engagement type:** Black-box, authorized, grey-box-assisted testing of a locally hosted training lab (DVWA), scoped strictly to `http://host.docker.internal:4280` and its own port.

**Frameworks:** OWASP WSTG and PTES phases — reconnaissance and attack-surface mapping, authentication into the application, targeted vulnerability validation, and evidence capture.

**Activities performed**
- Reconnaissance against the login/landing surface, `setup.php`, `phpinfo.php`, `robots.txt`, and the vulnerability menu; technology fingerprinting (nginx 1.30.6, PHP 8.5.11, MySQL/MariaDB on a Linux container).
- Authenticated session establishment with the supplied credentials `admin` / `password` (including the `user_token` CSRF field and cookie-jar handling), and confirmation of the effective `low` security level.
- SQL injection testing on `/vulnerabilities/sqli/` covering baseline control requests, boolean/tautology payloads, and data-retrieval payloads, with raw request/response capture through the interception proxy.
- Threat modeling of the target: trust boundaries (anonymous → nginx/PHP → session-gated modules → MySQL), attacker-controlled inputs, and severity calibration for a lab context.

**Constraints**
- Scope was limited to the single host and port; no other container, host service, or network target was tested.
- No denial-of-service, no destructive data modification, and no persistence mechanisms were attempted. Findings reflect only demonstrated impact.

# Technical Analysis

**Severity model:** exploitability multiplied by demonstrated impact, calibrated for an intentionally vulnerable, tester-owned lab with no real data.

**Confirmed findings**

1. **SQL Injection in `/vulnerabilities/sqli/` `id` parameter** — **Medium (CVSS 6.5), confidence high, CWE-89.**
   At the `low` security level DVWA composes the query by raw string interpolation of `$_GET['id']` into `SELECT first_name, last_name FROM users WHERE user_id = '$id'`. No parameterization, escaping, type casting, or WAF stands in the path, and the sink is reachable by any authenticated session.
   - Baseline: `id=1&Submit=Submit` → one user row.
   - Exploit: `id=1' OR '1'='1&Submit=Submit` → the `WHERE` predicate is neutralized and every row of `users` is returned (usernames and password hashes), confirmed in the raw response body.
   - The active table was confirmed as `users` through the returned data and schema enumeration.
   - Full reproduction steps, the payload, and the raw HTTP request/response excerpts are in report `vuln-0001`.

**Systemic themes**
- **Direct string-concatenated SQL at `low`** — the module design deliberately omits prepared statements at this level, so the request boundary is effectively a direct channel to the database.
- **Session as the only authorization gate** — there is no per-user role tier; any authenticated session reaches every vulnerability module.
- **The `security` level is client-settable** and therefore a learning toggle rather than a control.
- **Unauthenticated information disclosure** via `phpinfo.php` and `setup.php` accelerates later steps but carries no direct impact on its own.

**Chaining consideration**
The confirmed SQLi reads the `users` table including password hashes. In a production analogue, those hashes would be an offline-cracking target feeding directly into account takeover — that chain is plausible but was not demonstrated here (no hash cracking was performed, and the data is DVWA seed data). Chaining with the `exec` or `upload` modules was considered but is out of scope for this task and was not pursued. The dbms-level read is treated as the terminal demonstrated impact for scoring.

# Recommendations

**Immediate**
1. **Remediate the SQL injection in `/vulnerabilities/sqli/`** by using parameterized/prepared statements for the `id` parameter — bind it as a typed integer rather than concatenating it into the query string. Since this is a training lab, the `medium`/`high`/`impossible` DVWA levels exist as a reference implementation and should be used to verify the fix.
2. **Confirm the fix** by re-running the `id=1' OR '1'='1` payload and the baseline `id=1` request against a patched build; the tautology payload must return no rows or be rejected while the baseline still returns the single expected user.

**Short-term**
3. **Restrict and harden the lab boundary** — keep the instance bound to localhost/host-only networking (as it is now) and do not expose it beyond the tester's machine.
4. **Remove or gate information disclosure** — restrict `phpinfo.php` and `setup.php` to authorized administrative access, or remove them from the deployed instance entirely.
5. **Neutralize the client-set `security` cookie** as a trust input in any non-lab deployment; if DVWA's level is meant to be enforced, it must be validated and stored server-side.

**Medium-term**
6. **Apply the same parameterization discipline across sibling modules** — `sqli_blind`, and any other module that interpolates request parameters into SQL — even though this task covered only the primary SQLi page.
7. **Introduce role separation** if the application is ever adapted beyond a single-role lab, so that one authenticated session does not automatically reach every privileged module.

**Retest & validation**
Re-test the immediate items after remediation: the SQLi PoC must fail closed while legitimate `id=1` lookups keep working. Re-verify the unauthenticated surfaces (`phpinfo.php`, `setup.php`) return no environment or schema detail.

