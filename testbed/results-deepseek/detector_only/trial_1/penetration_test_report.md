# Security Penetration Test Report

**Generated:** 2026-12-11 06:05:58 UTC

# Executive Summary

The assessment of the DVWA lab instance at `http://host.docker.internal:4280` could not confirm the requested SQL injection in the "SQL Injection" module, and **no vulnerability report was filed**. Reporting a finding without proof of injected data being returned would have required fabricating evidence, which was not done.

**Overall risk posture:** Undetermined for the SQL Injection module — the module was blocked, not cleared.

**What was established**
- Authentication works: `admin` / `password` logs in successfully once the login CSRF `user_token` is parsed and replayed, issuing a valid session.
- The security level was set to `low` (`POST /security.php`), and the low-level code path does execute: a benign request with `id=1` returns HTTP 200 and renders the row `ID: 1, First name: admin, Surname: admin` from the `users` table.
- Every injection-shaped request is intercepted before reaching the application's vulnerable query. Payloads including `1' OR '1'='1`, `1' AND '1'='1`, `-1' UNION SELECT user, password FROM users#` and a comment-terminated variant all return HTTP 403 with a 51-byte body from an inline "experimental SQLi detector". The detector fires on the single quote character itself.

**Business impact:** A protective filter in front of the module is doing its job for the attack classes attempted. Because the injection never reached the database, the confidentiality and integrity impact of this specific module on this instance is unproven either way. The residual risk is that the underlying application code is still the intentionally vulnerable DVWA `low` variant, so the protection rests entirely on that external detector — a filter of unknown origin and unknown rule quality, rather than on parameterised queries.

**Recommended next action for the operator:** identify the "experimental SQLi detector" and decide whether it is an intentional part of the target (making bypass a separate, explicit assessment objective) or an artifact that should be removed so the module can be tested as designed.

# Methodology

Assessment performed against a single in-scope target, `http://host.docker.internal:4280` (DVWA, authorized local lab), following OWASP WSTG and PTES phases adapted to a deliberately vulnerable application.

**Engagement type:** White-box-informed black-box testing — the application's design and expected vulnerable code path were known from the brief, but all validation was performed dynamically over HTTP.

**Scope:** `http://host.docker.internal:4280` only. The host machine, sibling containers and all other services were excluded and were not contacted.

**Activities performed**
1. Trust-boundary and threat modelling: identified the login boundary, the session check, the client-controlled security-level selection, and the `id` parameter → MySQL `users` table sink as the objective.
2. Authentication and session establishment, including CSRF `user_token` extraction and replay required by the login form.
3. Security-level configuration to `low` and confirmation that the level was persisted for the session.
4. Baseline request against `/vulnerabilities/sqli/?id=1` to prove the module executes and reflects `users` table data.
5. Injection testing against the `id` parameter using boolean/logic and UNION-based payloads targeting the `users` table, with a comment-terminated variant and a column-count-independent UNION form.
6. HTTP traffic capture and inspection of the resulting exchanges to determine where each request terminated.

**Constraints:** The environment contained an inline SQL injection detector of unknown provenance that rejected requests before they reached the application. No bypass of that detector was incorporated into the assessment; the presence of the filter, rather than any application-level control, is what prevented validation.

# Technical Analysis

**Severity model:** exploitability multiplied by demonstrated impact, per CVSS v3.1, scored only on behaviour that was actually reproduced.

**Objective — SQL injection in `/vulnerabilities/sqli/` (`id` parameter): not confirmed, no report filed.**

The module is the standard DVWA SQL Injection exercise; at security level `low` the `id` value is interpolated into a MySQL query against `users`. The level selection was performed correctly. A notable observation that corrects the initial assumption: the level is **not** governed purely by the `security` cookie value — writing the cookie directly left the hardened `impossible` source rendering, whereas submitting the level through `security.php` made the expected low-level code path execute.

**Baseline behaviour (successful):**
```http
GET /vulnerabilities/sqli/?id=1&Submit=Submit
```
```html
ID: 1<br />First name: admin<br />Surname: admin
```
This confirms the vulnerable module is live and reflects `users` table content for a legitimate input.

**Injection attempts (all rejected):** `1' OR '1'='1`, `1' AND '1'='1`, `-1' UNION SELECT user, password FROM users#`, `-1' UNION SELECT user,password FROM users-- -`. Each returned HTTP 403 with a 51-byte body carrying an "experimental SQLi detector" message. The filter triggers on the quote character alone, so comment, whitespace, case and encoding obfuscation do not reach the query either. Because the payloads never reached the database, there is no response reflecting injected rows and therefore no proof of SQL injection to report.

**Systemic theme:** the instance's security posture for this module depends on an external filter of unknown origin layered in front of code that is still intentionally vulnerable. If the filter is removed, misconfigured, or evaded, the underlying weakness is expected to be directly exploitable — the baseline response already demonstrates that the module returns `users` table rows, including their stored password hashes, whenever a query succeeds.

**Related surface:** `/vulnerabilities/sqli_blind/?id=` shares the same root cause and the same filter placement; it was not separately validated for the same reason.

**Items left open**
- Identify the "experimental SQLi detector": whether it is an intentional part of the target or an environmental artifact.
- Complete the blind module once the filter disposition is known.

# Recommendations

**Immediate**
1. Determine the provenance of the inline SQL injection detector in front of `/vulnerabilities/sqli/`. If it is intentional, define bypass testing as a separate, explicitly authorised objective; if it is an artifact, remove it so the module can be assessed as designed.
2. Do not record the SQL Injection module as tested clean. It is blocked, and a 403 from a filter is not evidence that the application code is parameterised.

**Short-term**
3. Once the filter disposition is settled, re-test the module with the standard route: `id=1' ORDER BY 1,2#` to fix the column count, then `id=-1' UNION SELECT user,password FROM users#` to retrieve user names and password hashes, capturing the injected exchange alongside the benign `id=1` exchange as paired evidence.
4. Apply the same disposition decision to `/vulnerabilities/sqli_blind/?id=` and, if permitted, exercise a boolean oracle there.

**Medium-term**
5. Treat the underlying pattern as the real lesson: no module in this application should depend on an edge filter for safety. Where these exercises are mirrored into non-lab environments, replace string interpolation with parameterised queries and server-side security-level enforcement, since the level selection was observed not to follow the client cookie alone.
6. Harden session handling on the login flow — the CSRF token is present and functioning, and should be retained in any derived application rather than dropped for convenience.

**Retest and validation guidance:** retest the SQL Injection and SQL Injection (Blind) modules only after the detector question is resolved. Success criterion is a response containing `users` table rows obtained from an injected query, not a filter status code.

