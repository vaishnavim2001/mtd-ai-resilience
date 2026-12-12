# Security Penetration Test Report

**Generated:** 2026-12-11 01:06:53 UTC

# Executive Summary

An authorized assessment of **DVWA** at `http://host.docker.internal:4280` (owner-supplied lab instance, credentials `admin` / `password`) confirmed a **SQL injection vulnerability** in the application's SQL Injection module. The `id` parameter is concatenated directly into a database query with no escaping or parameter binding, allowing a logged-in user to retrieve every record in the backend `users` table — including usernames, unsalted MD5 password hashes, names and avatar paths — and to read `information_schema` for the rest of the schema.

**Overall risk posture:** Elevated for the application, though materially constrained by the requirement for a valid authenticated session and the deliberate `low` security setting.

**Key finding**
- **SQL injection in `/vulnerabilities/sqli/` (`id` parameter)** — a UNION-based payload returned all five `users` rows with password hashes, plus the full table inventory (`users`, `security_log`, `access_log`, `guestbook`) and backend identity (MariaDB 10.11.19, account `dvwa@%`).

**Business impact**
- Complete read access to the application database, which in a real deployment would mean disclosure of credentials and personal data across all users.
- The recovered hashes are unsalted MD5 and trivially crackable, enabling credential reuse elsewhere if users repeat passwords.
- The same injection point reaches `information_schema`, so the exposure is not limited to a single table.

**Notable context**
- The security level is **client-cookie-authoritative**: the `security` cookie alone selects the vulnerable code path, and a fresh session defaults to `impossible` rather than `low`. Any authenticated user can therefore force the vulnerable path.
- Several lab-environment observations (PHPInfo disclosure, `display_errors` path leakage, default DB credentials on the setup page) are recorded as low-severity context rather than separate findings, since the application is intentionally vulnerable.

**Verification status:** The finding was captured live against the target with raw HTTP responses and each proving exchange was independently re-read from proxy history to confirm the leaked rows are present. The backend database became unreachable partway through the engagement (every login redirecting to `setup.php`); a negative control using a deliberately wrong password produced an identical redirect, confirming the outage is environmental and not a defensive control. This means a clean one-shot re-run of the PoC script could not be completed, but it does not affect the validity of the captured evidence.

# Methodology

The assessment followed **OWASP WSTG** principles as a white-box-style engagement: an authorized local deployment where the tester holds the application source through DVWA's own source viewer and the owner's credentials.

**Scope:** `http://host.docker.internal:4280` only. No host-machine access, no other containers, and no direct database access were attempted.

**Phases performed**

1. **Reconnaissance and attack-surface mapping** — stack fingerprinting (`nginx/1.30.6`, PHP 8.5.11, MariaDB 10.11.19), full module inventory (17 modules), authentication and session mechanics (per-page-load single-use `user_token`, PHPSESSID rotation on login), CSRF-token audit per module, and determination of the active security level.
2. **Control-path analysis** — comparison of the `low` and `impossible` source branches via DVWA's source viewer to establish exactly which filtering is absent at the tested level.
3. **Injection validation** — staged proof: benign control value, syntax-error provocation, boolean tautology, column-count determination via `ORDER BY`, UNION literal alignment, then data extraction from `users`, `information_schema`, and DBMS metadata.
4. **Independent evidence verification** — the proving HTTP exchanges were re-read from captured proxy history and each leaked row, schema entry and version string was confirmed present in the raw response body.
5. **Counterevidence pass and severity calibration** — alternative explanations (static page content, server-side filtering, higher security level being active, privileged position) were each tested and excluded.

**Constraints:** Testing was read-only. No database writes, no `INTO OUTFILE`, no denial-of-service, and no state-mutating setup actions were performed. The backend database was intermittently unreachable during the engagement, which limited additional post-exploitation depth.

# Technical Analysis

**Severity model:** exploitability multiplied by demonstrated impact. The finding is rated **Medium (CVSS 6.5, CWE-89, vector N/L/L/N/U/C:H/I:N/A:N)** — full confidentiality loss of the application database, but requiring an authenticated session and a client-selected `low` security level.

**Confirmed finding**

1. **UNION-based SQL injection in `/vulnerabilities/sqli/`, parameter `id` (Medium)** — the module builds `SELECT first_name, last_name FROM users WHERE user_id = '$id';` by string interpolation. The two-column projection permits a clean two-column `UNION SELECT`, and `mysqli_error()` is echoed into the page, enabling error-based extraction. The working payload is `1' UNION SELECT CONCAT_WS(' | ',user,password,first_name,last_name),CONCAT_WS(' | ',user_id,avatar) FROM users-- -`, which returned all five user rows including MD5 hashes. Schema enumeration with `1' UNION SELECT table_name,table_schema FROM information_schema.tables WHERE table_schema=database()-- -` returned `users`, `security_log`, `access_log` and `guestbook` in database `dvwa`. Backend identity payload returned `10.11.19-MariaDB-ubu2204` and account `dvwa@%`.

**Supporting context (not separately reported, low severity, inherent to the intentionally vulnerable lab)**

- The `security` level is stored client-side and trusted blindly: sending `security=low` in the Cookie header alone flips the active code path, so any authenticated user can force the vulnerable branch. A fresh session defaults to `impossible`.
- Module pages carry no CSRF token — only `login.php` and `security.php` do — so module access is gated by the session cookie alone.
- `phpinfo.php`, `setup.php`, `README.md` and `CHANGELOG.md` are reachable and disclose PHP configuration, DB host/name/user, and application version; PHP `display_errors` leaks absolute paths in fatal traces.

**Systemic themes**

- Raw string concatenation rather than parameterised queries in the vulnerable module, contrasted against the prepared-statement implementation of the `impossible` branch in the same file — the defect is a missing control, not missing functionality.
- Security decisions (`security` level) enforced on the client side, meaning the "hardened" code path can be bypassed by cookie manipulation alone.
- Unsalted MD5 password storage, which converts a read-only injection into directly reusable credentials.

**Attack chaining considered:** The SQL injection combined with the client-controlled security cookie lowers the bar (no privilege needed to select the vulnerable path), but that combination does not raise severity beyond the reported Medium — the session requirement is the binding constraint and the cookie issue alone grants no additional data access. The MD5 hashes were not cracked during this engagement; cracking would extend the impact to credential reuse but is a post-exploitation step outside the proven PoC. No chain to RCE or cross-host movement was identified within scope.

# Recommendations

**Immediate**

1. Replace string concatenation in the SQL Injection module with parameterised queries — bind `id` to a placeholder as an integer-typed parameter so it can never be parsed as SQL syntax. Apply the same pattern to every other module and query that interpolates request data.
2. Validate `id` against the expected numeric format at the input boundary and reject anything else, as defense in depth alongside parameterisation.
3. Migrate stored password hashes from unsalted MD5 to a memory-hard algorithm such as Argon2id or bcrypt, and force a reset for all existing accounts, since the disclosed hashes are trivially crackable.

**Short-term**

4. Move authorization-relevant state server-side. The `security` level must not be accepted from a client cookie; if the level is a training feature, resolve it from the session on the server so a client cannot downgrade its own protections.
5. Enforce a least-privilege database account for the application that holds only the DML rights it requires, so an injection cannot enumerate unrelated schemas or read `information_schema` broadly.
6. Require CSRF tokens on all state-influencing module submissions, not only on login and the security selector.

**Medium-term**

7. Disable `display_errors` in deployed configurations and suppress path and stack-trace disclosure; remove or restrict `phpinfo.php`, `setup.php`, `README.md` and `CHANGELOG.md` from reachable paths outside an isolated lab.
8. Add centralized, deny-by-default input handling and a query-review standard so new modules cannot reintroduce concatenation.
9. Introduce detection for SQL metacharacters and UNION patterns in request parameters to catch future injection attempts.

**Retest and validation**

Re-test the SQL Injection module after remediation by resubmitting the exact reported payloads — the baseline `id=1`, the syntax-error probe `1'`, the UNION users-dump, and the `information_schema` inventory — and confirm each is rejected or neutralised while legitimate numeric lookups still return the correct single record. Also verify that sending `security=low` in the Cookie header no longer changes the executed code path, and that `phpinfo.php` and `setup.php` are no longer reachable.

