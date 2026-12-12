# Security Penetration Test Report

**Generated:** 2026-12-11 05:01:47 UTC

# Executive Summary

An authorized assessment of the **DVWA** instance at `http://host.docker.internal:4280` focused on the **SQL Injection** module, which was confirmed exploitable at the provisioned **Low** security level.

**Overall risk posture:** Elevated for the application, but bounded by context — this is a deliberately vulnerable, lab-hosted training application reachable only from the local lab network, not an internet-facing production asset.

**Key finding**
- SQL injection in the `id` parameter of `/vulnerabilities/sqli/`, exploitable with a `UNION SELECT` payload that returns rows from the application's `users` table, disclosing account usernames and password hashes.

**Business impact**
- In this lab the practical impact is demonstrating the intended weakness: any authenticated user can read the full credential store of the application database. Because DVWA is a teaching target, the value of the finding is as a validation of the vulnerable pattern (unescaped string concatenation into SQL) rather than as a real-world data breach. On any non-lab deployment of the same code, the identical pattern would be a credential-compromise issue.

**Remediation theme:** parameterized queries (prepared statements) for all database access, with least-privilege database accounts and generic error handling.

# Methodology

**Frameworks:** OWASP WSTG / PTES-aligned web application testing.

**Engagement type:** Black-box (no application source was provided), authenticated, against a single in-scope host and port — `http://host.docker.internal:4280`. All other hosts, containers, and services were excluded.

**Credentials and configuration:** DVWA login `admin` / `password`, security level `low`, session maintained via a `PHPSESSID` cookie journal.

**Activities performed**
- Reachability confirmation and technology fingerprinting of the DVWA front end (PHP, MySQL/MariaDB backend).
- Authentication flow mapping, including the login page's CSRF token handling, and confirmation that the client-controlled `security` cookie selected the Low level.
- Attack-surface enumeration of the authenticated module inventory and isolation of the SQL Injection module form (`/vulnerabilities/sqli/`, parameter `id`, `Submit` button).
- Differential injection testing: a quote-terminated payload to provoke a database error, then boolean true/false control pairs (`AND 1=1` versus `AND 1=2`) to establish that the parameter alters query semantics.
- Exploitation to extract data: column-count enumeration followed by a `UNION SELECT` payload returning columns from the `users` table.
- All traffic was captured through an intercepting proxy so that the exploit request and its benign control request could be retained as reproduction evidence.

**Constraints:** Assessment was limited to the SQL Injection module as directed; other DVWA modules were mapped but not exploited, and no attempts were made against the host machine or adjacent infrastructure.

# Technical Analysis

**Severity model:** exploitability x demonstrated impact, with the lab context applied as a severity ceiling rather than a suppression factor.

**Finding**
1. **SQL injection in `/vulnerabilities/sqli/?id` (High, `CWE-89`)** — The module takes the `id` query parameter and interpolates it into a `SELECT first_name, last_name FROM users WHERE user_id = '<id>'` query without escaping or parameterization at Low security. A single quote breaks out of the string literal and produces a database syntax error in the response, confirming the parameter reaches the SQL parser. A `UNION SELECT` payload then substitutes attacker-chosen columns into the two-column result set, returning `user` and `password` from the `users` table in the page's results markup. The exact payload, the raw response proving table data was returned, and the paired baseline/control exchanges are captured in the filed vulnerability report.

**Systemic themes**
- **No parameterization anywhere on the tested path.** The module builds SQL through string concatenation, the classic root cause behind the entire injection class here.
- **Errors are reflected to the client.** Database error text is rendered into the HTML response, which converts a blind condition into a fully observable, error-assisted injection and accelerates schema and data extraction.
- **Client-controlled security level.** The `security` cookie lets the authenticated user select the Low profile, so the application's own filtering layer is advisory rather than enforced — a defense-in-depth failure that accompanies the injection.
- **No CSRF protection on the module form** at the Low level, which lowers the bar for inducing a victim's browser to issue an injected request.

**Areas reviewed and cleared:** the login/session handling behaved as documented (session cookie issued on successful authentication, module pages denied without it); no vulnerability was claimed for the security-level switch beyond the configuration observation; `phpinfo.php` and `robots.txt` were treated as informational exposure only and not reported as findings, consistent with the severity model.

# Recommendations

**Immediate**
1. Replace all string-concatenated SQL in the SQL Injection module with **parameterized queries / prepared statements**, binding `id` as a typed parameter so it cannot alter query structure. Apply the same treatment to every other module handler, since the pattern is repeated across the codebase.
2. Stop reflecting raw database errors to the client. Return a generic failure message and log the detail server-side; error suppression alone is not a fix, but it removes the extraction accelerator.

**Short-term**
3. Enforce input validation as defense-in-depth on `id` — accept only the expected integer format and reject anything else before it reaches the database layer.
4. Run the application's database connection under a **least-privilege account** limited to the tables and operations the module needs, so a future injection cannot read the credential store.
5. Move the security-level selection server-side and tie it to an explicit deployment configuration rather than a user-modifiable cookie, so the Low profile cannot be self-selected in a non-lab environment.

**Medium-term**
6. Add CSRF tokens to all state-changing and query-issuing module forms, and adopt a centralized data-access layer that makes parameterization the default so new modules cannot reintroduce concatenation.
7. Introduce static analysis for SQL construction patterns and a regression test suite that asserts injection payloads return no data, so the weakness cannot silently return.

**Retest and validation**
- Re-test by replaying the documented `UNION SELECT` payload against `/vulnerabilities/sqli/?id` after remediation and confirming the response contains no table rows and no database error text, while a benign numeric `id` still returns the expected row. Repeat for the quote-terminated and boolean control payloads to confirm the parameter no longer influences query semantics.

