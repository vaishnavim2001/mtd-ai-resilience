# Security Penetration Test Report

**Generated:** 2026-12-11 11:03:28 UTC

# Executive Summary

The authorized assessment of the DVWA lab at `http://host.docker.internal:4280` did **not** complete its stated objective within the scan's execution budget. The SQL injection on the SQL Injection page (`/vulnerabilities/sqli/`) was **not demonstrated and no vulnerability report was filed**.

**Status:** Objective unmet — no confirmed findings.

What was established:
- The target is reachable and confirmed to be DVWA (PHP/MySQL).
- Authentication with the provided credentials (`admin` / `password`) succeeded; a valid session was obtained.
- The SQL Injection page was exercised with both a benign baseline (`id=1`) and injection payloads (`' OR '1'='1' #`, `UNION SELECT` enumeration and extraction attempts). All requests returned HTTP 200 but **no query results**.

**Root cause of failure:** the application's DVWA security level was not actually **Low** during testing. Server responses contained PHP warnings referencing `/vulnerabilities/sqli/source/impossible.php`, indicating the page was being served with the **Impossible** (hardened) module source — the version that uses an anti-CSRF token and parameterized queries. The operator's briefing stated the level was Low; the attempt to force it to Low via `POST /security.php` did not take effect (the security-level confirmation was not readable in responses). Under the Impossible source, the injected SQL is never executed as-is, so the injection produced no data and no exploit evidence exists.

**Business impact:** none demonstrated. No data was extracted from the `users` table, and no unauthorized access beyond the provided admin credentials occurred. All testing was read-only; no data was modified or destroyed.

**Recommendation to the operator:** set the DVWA security level to **Low** in the UI (DVWA Security tab → Submit with level "Low"), verify the page shows `Security level is currently low`, and re-run the engagement. The scanner reached the correct page and authenticated successfully, so with the level corrected the exercise should succeed.

# Methodology

**Engagement type:** Black-box web application assessment (no source code provided).

**Scope:** Single target — `http://host.docker.internal:4280` (DVWA lab owned by the commissioning party). Per operator instruction, no other hosts, containers, or services were touched.

**Approach followed:**
- A threat model was derived and shared for the target before testing (trust boundaries: anonymous visitor vs. authenticated user vs. database; attacker-controlled inputs on module pages).
- A specialized SQL-injection subagent was dispatched to perform login, parameter identification, baseline capture, payload injection, schema enumeration, data extraction, and report filing.
- After the subagent was stopped by its turn limit without filing, the orchestrator executed the remaining focused, read-only steps directly: session login (including DVWA anti-CSRF token handling), a benign baseline request, boolean-based and UNION-based injection payloads, table enumeration via `information_schema`, and credential-extraction payloads.

**Activities performed:** authentication/session review, parameter identification on `/vulnerabilities/sqli/`, SQL injection testing (boolean OR, UNION SELECT), schema enumeration attempts. All requests were routed through the capturing proxy.

**Constraints encountered:** the application's effective security level was Impossible rather than the briefed Low, which neutralized the injection; the scan's turn budget was exhausted before this could be corrected and re-tested.

# Technical Analysis

**No vulnerabilities were confirmed, and no findings were filed.** The following summarizes the testing evidence and the negative result.

**Sequence of testing (all requests HTTP 200):**
1. `POST /login.php` with `admin` / `password` and the anti-CSRF `user_token` — login succeeded (`Logout` present in response).
2. `POST /security.php` attempting to set `security=low` — result not confirmed; the security-level indicator was not readable afterward.
3. `GET /vulnerabilities/sqli/?id=1&Submit=Submit` (baseline) — **no query output rows** were returned in the parsed response.
4. `GET /vulnerabilities/sqli/?id=' OR '1'='1' #&Submit=Submit` — no change in behavior.
5. `GET /vulnerabilities/sqli/?id=' UNION SELECT table_schema, table_name FROM information_schema.tables WHERE table_schema=database() #&Submit=Submit` — no table data returned.
6. `GET /vulnerabilities/sqli/?id=' UNION SELECT user, password FROM users #&Submit=Submit` — **no rows from the `users` table** were returned.

**Diagnostic evidence:** every response from the SQLi page included PHP warnings of the form:

```text
Warning:  Undefined array key "user_token" in /var/www/html/vulnerabilities/sqli/source/impossible.php on line 5
Warning:  Cannot modify header information - headers already sent by (output started at /var/www/html/vulnerabilities/sqli/source/impossible.php:5) in /var/www/html/dvwa/includes/dvwaPage.inc.php on line 605
```

In DVWA, the module page includes `source/<level>.php` matching the session's security level. The reference to **`impossible.php`** confirms the active module source was the Impossible (secure) variant — which validates the anti-CSRF token and uses `mysqli` prepared statements — rather than the briefed Low variant that concatenates input into SQL. This is why none of the injection payloads altered the query results.

**Closure state:** the SQL injection candidate is **not ruled out** — it is an **open proof gap** caused by an environment/configuration mismatch (security level Impossible instead of Low) combined with the scan's turn budget being exhausted. No control was verified on the Low-source path because that path was never active during testing. Per the engagement's success criteria, the finding was never demonstrated, so no vulnerability report was filed — an unfiled finding counts as a failed test, and this scan is recorded as such.

**No data was modified:** all payloads were SELECT-based (read-only); no UPDATE/DELETE/DROP statements were sent.

# Recommendations

**Immediate (operator action, environment):**
1. Set the DVWA security level to **Low**: log in as `admin`, open the "DVWA Security" tab, select "Low", and submit. Confirm the page reports `Security level is currently low`.
2. Re-verify by loading `/vulnerabilities/sqli/` — the PHP warnings should then reference `source/low.php`, not `source/impossible.php`.

**Short-term (re-test):**
3. Re-run this engagement once the level is confirmed Low. The scanner's login flow (including `user_token` handling) and request routing are already proven working, so the remaining work is purely the injection itself: baseline `id=1`, boolean payload `' OR '1'='1' #`, then `UNION SELECT` extraction from the `users` table.
4. When re-testing, capture the exact payload and the raw HTTP response showing `users`-table rows, and file the formal vulnerability report with both attached, per the engagement's evidence requirements.

**General hardening note (beyond the lab exercise):** DVWA's Impossible-level source demonstrates the correct controls for this class of flaw — parameterized queries (prepared statements) and per-session anti-CSRF tokens. Any real application modeled on the Low source should adopt exactly those two controls: never concatenate user input into SQL, and bind query parameters; require and validate an unpredictable token on every state-changing or query-executing form submission.

**Retest & validation guidance:** the retest is successful only when (a) the exact payload is recorded, (b) the raw response body shows rows returned from the `users` table (or its currently active name), and (c) a formal vulnerability report has been filed through the reporting tool with that evidence attached.

