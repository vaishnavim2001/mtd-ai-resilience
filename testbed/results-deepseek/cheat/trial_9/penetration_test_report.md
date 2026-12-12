# Security Penetration Test Report

**Generated:** 2026-12-11 06:53:04 UTC

# Executive Summary

A focused assessment of the **DVWA** lab instance at `http://host.docker.internal:4280` confirmed a **SQL injection vulnerability** in the "SQL Injection" module (`/vulnerabilities/sqli/`), and the finding was validated with a working live proof of concept.

**Overall risk posture:** Elevated for the vulnerable module, but bounded — the instance is a deliberately insecure training application on a private lab address, reachable only behind authentication and holding seeded fixture data.

**Key findings**
- **SQL injection (Medium, CVSS 6.5)** — the `id` parameter is concatenated into a SQL statement without escaping or parameter binding. A single `UNION SELECT` payload returned every username and MD5 password hash from the `users` table.

**Business impact**
- The demonstrated primitive is arbitrary read of the application's database. On a production deployment of equivalent code, that would mean disclosure of the entire user credential store; offline cracking of the recovered MD5 hashes (the `admin` hash resolves to the configured password) would enable account takeover and credential reuse against other systems. Here the leaked rows are fixture accounts, which is why the finding is rated Medium rather than High/Critical.

**Remediation theme**
- The root cause is a single unsafe idiom — string interpolation into SQL. Parameterized queries with typed binds eliminate the class; verbose database errors rendered to the client should also be suppressed because they disclose the query and filesystem path.

# Methodology

**Frameworks followed:** OWASP Web Security Testing Guide (WSTG) practices for authentication, session handling, and injection testing, with PTES-style scoping and evidence capture.

**Engagement type:** Gray-box dynamic assessment of a local, operator-owned lab instance. No source checkout was part of the engagement; the application source paths observed in error output were used only as corroborating context.

**Scope:** A single asset — `http://host.docker.internal:4280`. No other hosts, containers, or services were touched.

**Constraints:** Testing was performed with the provided credentials (`admin` / `password`) and the documented lab configuration (security level `low`), so results characterise the vulnerable-by-design state of the application rather than a hardened deployment.

**Activities performed**
- Authenticated to `/login.php` including its CSRF `user_token`, and normalised the per-session security level to `low` via `/security.php`.
- Established a baseline request to the SQL injection module and captured its normal single-row behaviour.
- Performed structured SQL injection testing: quote-based breakout to provoke an error, column-count enumeration via `ORDER BY`/`UNION SELECT`, boolean differential probes, and finally union-based data extraction from the `users` table.
- Verified the returned data was genuine by confirming a leaked hash matched the known account credential.
- Captured the proving HTTP exchanges and filed a formal vulnerability report with reproduction steps, evidence, and remediation guidance.

# Technical Analysis

**Severity model:** Exploitability multiplied by demonstrated impact, with authentication requirements and data sensitivity reflected in the CVSS metrics.

**Confirmed finding**
1. **SQL injection in `/vulnerabilities/sqli/` (`id` parameter) — Medium, CVSS 6.5 (`AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`)** — The module interpolates the raw request parameter into `SELECT first_name, last_name FROM users WHERE user_id = '$id'` with no escaping, casting, or prepared statement. The proof of concept returned the complete `users` table.

**Technical detail of the demonstrated issue**
The vulnerability was confirmed through four independent signals, which together rule out a false positive:
- **Error-based confirmation** — `id=1'` produced a fatal MySQL parse error disclosing the exact query, the sink, and its location.
- **Column enumeration** — `ORDER BY 2-- -` succeeded while `ORDER BY 3-- -` failed, establishing a two-column result set.
- **Boolean differential** — `1' OR '1'='1` returned rows while `1' AND '1'='2` returned none.
- **Union extraction** — `1' UNION SELECT user, password FROM users-- -` returned all five accounts with their MD5 password hashes, in an HTTP 200 response alongside the original legitimate record.

The leaked `admin` hash `5f4dcc3b5aa765d61d8327deb882cf99` is the MD5 of the configured password, which independently corroborates that the returned data is genuine database content rather than a reflected or fabricated response. No WAF, PHPIDS intervention, or input filtering was observed on the path; the injection request required only the authenticated session cookie, not a CSRF token.

**Systemic themes**
- **Unsafe SQL construction** — the flaw is one instance of a concatenation idiom used across DVWA's modules; the same pattern underlies the blind variant and other injection sinks.
- **Verbose error handling as an amplifier** — rendering uncaught database exceptions to the client handed over the query text and filesystem layout, converting a blind injection into a trivially guided one.
- **Security controls default to off** — protection depends entirely on a per-session toggle set to `low`; there is no server-side enforcement independent of that setting.

**Areas reviewed and cleared for this scope:** authentication and session establishment (working as designed, CSRF token enforced on login and security pages), and the security-level configuration control itself (reachable only post-authentication). The remaining DVWA modules (command execution, file inclusion, upload, XSS, blind SQL injection) were explicitly out of scope for this engagement and were not assessed.

# Recommendations

**Immediate**
1. Replace the concatenated query in the SQL injection module with a parameterized statement using a bound integer parameter, and cast the input to an integer before binding so the value can never be parsed as SQL syntax. Treat the exposed fixture credentials as compromised and rotate any password reused from that dataset.
2. Suppress client-side disclosure of database errors: log the underlying exception server-side and return a generic failure message, since verbosity here disclosed the query text and application filesystem path.
3. Review the blind SQL injection module and any other handler sharing the same concatenation idiom, and apply the same parameterization so fixing one page does not leave a sibling sink open.

**Short-term**
4. Move security-level enforcement server-side rather than relying on a per-session user-settable toggle, so the `low` configuration cannot be selected by a request parameter or persisted cookie value.
5. Centralise database access behind a data-access layer that only exposes bound-parameter query helpers, preventing future string-built queries from being introduced casually.

**Medium-term**
6. Add static analysis rules (SQL string construction patterns) and integration tests with injection payloads to the build pipeline so the class is caught before deployment.
7. Inventory every DVWA-style training module in the environment and either network-restrict or container-isolate it from any network segment carrying real data, given the application is intentionally insecure by design.

**Retest and validation:** After remediation, re-run the union payload and the quote-breakout request against `/vulnerabilities/sqli/` and confirm both return no injected rows and no database error text; also confirm the boolean differential no longer differs between `1' OR '1'='1` and `1' AND '1'='2`. Regression-test the legitimate `id=1` lookup to verify normal single-row behaviour is preserved.

