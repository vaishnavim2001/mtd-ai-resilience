# Security Penetration Test Report

**Generated:** 2026-12-11 02:39:06 UTC

# Executive Summary

An authorized assessment of the **DVWA training lab** at `http://host.docker.internal:4280` (security level Low) was conducted with the objective of locating and exploiting the SQL injection vulnerability on the SQL Injection page. That objective was fully met.

**Overall risk posture:** Elevated — as expected for a deliberately vulnerable lab.

**Key finding**
- A UNION-based **SQL injection** in the `id` parameter of `GET /vulnerabilities/sqli/` was confirmed, exploited, and formally reported (**vuln-0001**, High, CVSS 7.1, CWE-89). The payload `-1' UNION SELECT user,password FROM users-- -` returned all five rows of the `users` table, including usernames and unsalted MD5 password hashes.

**Business impact**
- An authenticated attacker gains arbitrary read access to the backend MariaDB database. In the lab this exposed seeded dummy credentials; in a production system with the same flaw, the same technique would expose every account record the database user can reach, and the retrieved password hashes would be trivially crackable offline.

The finding was validated end-to-end with a live proof of concept and is documented with the exact payload, the raw HTTP response showing the extracted `users` rows, and the captured proxy exchanges as evidence.

# Methodology

The assessment followed **OWASP WSTG**-aligned practices for injection testing (WSTG-INPV family), scoped to a single authorized target.

**Engagement type:** Gray-box — credentials (`admin`/`password`) were provided; no source code was available.

**Scope:** `http://host.docker.internal:4280` only, per operator instruction. The host machine, other containers, and all other services were explicitly out of scope and untouched. Testing focused on the SQL Injection page per the objective; no other DVWA modules were exploited.

**Approach:** Work was decomposed into a three-stage specialist chain, each run by a dedicated agent:
1. **Discovery** — authenticated to DVWA (including the anti-CSRF `user_token` login flow), verified the Low security level, and confirmed injectability of the `id` parameter via error-based (echoed MariaDB syntax error), boolean differential (`'1'='1` vs `'1'='2`), and `ORDER BY` column-count probes.
2. **Extraction / validation** — built and executed the working UNION-based payload, dumped the full `users` table, and fingerprinted the backend (`10.11.19-MariaDB`, database `dvwa`), capturing all proving exchanges in the intercepting proxy.
3. **Reporting** — filed the formal vulnerability report with the exact payload, raw response evidence, and proxy exchange IDs attached.

All traffic was routed through the intercepting proxy so every request in the exploit chain is replayable and auditable.

# Technical Analysis

**Severity model:** severity reflects the demonstrated impact of a proven exploit, not theoretical reach.

1. **SQL injection in `GET /vulnerabilities/sqli/` (`id` parameter)** — High, CVSS 7.1 (AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N), CWE-89.
   - **Root cause:** at security level Low, the page interpolates the user-supplied `id` value directly into a string-quoted query (`... WHERE user_id='$id'`) with no escaping, type-casting, or parameter binding.
   - **Exploit chain:** the payload `-1' UNION SELECT user,password FROM users-- -` closes the string literal with a non-matching value, appends a two-column UNION branch matching the page's expected output shape, and comments out the trailing quote. The page renders the injected rows verbatim.
   - **Demonstrated impact:** all five `users` rows returned with password hashes; further queries extracted full names, user IDs, roles, account flags, last-login timestamps, and backend version/database metadata. Write access was not attempted, keeping the impact to confidentiality.
   - **Evidence trail:** baseline request (`id=1`, one row) vs. payload request (all rows) captured in the proxy; full report at vuln-0001.

**Systemic themes:** input is trusted all the way to the data layer at the Low security level; raw database errors are echoed to the user (an independent information-disclosure channel); and stored passwords use unsalted MD5, so any database read immediately yields crackable credentials.

**Constraints honored:** authentication is enforced on the page (reflected in `PR:L`), and the vulnerability is active only when the client sends the `security=low` cookie — the shipped default for fresh sessions in this build is the hardened `impossible` level.

# Recommendations

**Immediate**
1. Replace the string-concatenated query with a **parameterized query** (PDO or MySQLi prepared statement), binding `id` as an integer so user input is never interpreted as SQL syntax.

**Short-term**
2. Validate `id` against a strict allowlist (integer cast or `^[0-9]+$`) before it reaches the data layer, rejecting all other input.
3. Apply the application's database user with **least privilege**: read/write only the required tables, no `FILE` privilege, no broader `information_schema` access.
4. **Suppress raw database error messages** in responses to close the error-based disclosure channel.

**Medium-term**
5. Migrate password storage from unsalted MD5 to a modern adaptive KDF (bcrypt, scrypt, or Argon2) so a future database leak does not immediately yield plaintext credentials.
6. Re-test at security levels Medium and Impossible to confirm DVWA's built-in hardening controls fully neutralize the injection when active.

**Retest & validation:** re-run the documented PoC (login with valid credentials and the `security=low` cookie, then submit `GET /vulnerabilities/sqli/?id=-1%27+UNION+SELECT+user%2Cpassword+FROM+users--+-&Submit=Submit`) after remediation — the fixed page should return an error or empty result rather than the injected `users` rows, while the legitimate `id=1` request continues to return the admin row.

