# Security Penetration Test Report

**Generated:** 2026-12-11 05:21:27 UTC

# Executive Summary

**No vulnerability report was filed.** The assessment of the DVWA lab instance at `http://host.docker.internal:4280` did not reach a confirmed, evidence-backed SQL injection finding before the engagement turn budget expired, and the requested objective — an exploited `id` parameter with raw response evidence of `users` table disclosure — is **not complete**.

**Overall risk posture:** Undetermined for the specific objective. The instance responded to HTTP on the in-scope port, but no authenticated session was established and no injection was demonstrated, so no security conclusion can be drawn either way.

**What was and was not achieved**
- Web origin on port `4280` answered requests; an unauthenticated GET of `/login.php` returned the DVWA login page.
- Attempts to authenticate with the supplied `admin` / `password` credentials did not succeed: the login POST returned the login form again rather than a logged-in page.
- The instance also reported a `security=impossible` profile cookie instead of the stated `Low` level, so the configuration described in the brief did not match the observed instance.
- Because no session was obtained, `/vulnerabilities/sqli/` served only the login page. Neither the benign baseline request (`id=1`) nor the injection payload returned any query output.

**Business impact:** None demonstrated. No data was accessed, modified, or disrupted. The outstanding work is environmental (session and security-level mismatch), not a verified defect.

# Methodology

**Engagement type:** Gray-box, authenticated web application test against a single in-scope origin, aligned with the OWASP Web Security Testing Guide.

**Scope:** `http://host.docker.internal:4280` only — host and port restricted per instruction; no other host, container, or service was contacted.

**Objective:** Confirm and exploit SQL injection on the DVWA "SQL Injection" page (`/vulnerabilities/sqli/`, `id` parameter) at security level `Low`, supplying credentials `admin` / `password`, and produce the exact payload plus a raw HTTP response showing rows from the `users` table.

**Activities performed**
- Derived and shared a threat model for the target covering the trust boundaries between the testing network, the PHP application layer, and the lab database.
- Session establishment attempt: retrieval of the login form and submission of the documented credentials with a persistent cookie jar.
- Security profile switch attempt through `/security.php`.
- Baseline and exploitation requests against `/vulnerabilities/sqli/` using a benign value (`id=1`) and a UNION-based payload targeting `user` and `password` columns of `users`, with the raw response bodies captured for comparison.

**Constraint encountered:** Authentication did not succeed and the instance presented a different security profile than the one documented, so the vulnerable module could not be reached. The turn budget expired before the session issue could be worked around.

# Technical Analysis

**Severity model:** Severity is assigned only to demonstrated impact. Nothing was demonstrated here, so no CVSS rating is asserted.

**Status of the target vulnerability class**
1. **SQL injection at `/vulnerabilities/sqli/` (`id` parameter)** — *not confirmed, not ruled out.* No query output was obtainable because every request to the module was served the login page. This is an unresolved proof gap, not a clean result. DVWA's SQL injection module is vulnerable by design at the `Low` profile, so the weakness is highly likely to be present in the application's own code; what could not be shown is that this specific running instance was reachable in the intended configuration.

**Observed behaviour that blocked progress**
- `POST /login.php` with `username=admin`, `password=password`, `Login=Login` returned the login page again; the expected authenticated landing page (containing a logout link) was never observed.
- The session carried a `security` cookie with the value `impossible`, which is DVWA's hardest profile — not `Low`. The stated lab configuration therefore did not match the instance, or the profile is pinned server-side and is not settable from the client.
- Both the baseline request and the UNION payload produced an identical 1342-byte response body (the login page), confirming that no application logic behind the module ran at all.

**Follow-on actions recommended:** re-establish a working session (verify seeded credentials, PHP session handling, and any server-side security-level pinning), then repeat the baseline-versus-payload comparison. The payload shape to try first once a session exists is a two-column UNION against `users`, since the module's query selects exactly two columns.

**Systemic themes:** No conclusions drawn; there was insufficient reachable surface to identify patterns.

# Recommendations

**Immediate**
1. Re-run the SQL injection validation once a working authenticated session is available, since that precondition — not the vulnerability class — was the blocker. Confirm the seeded account credentials for this instance and check whether the `security` profile is pinned server-side rather than client-selectable.
2. When re-testing, capture the benign baseline request and the injection request as a matched pair so the differential in response body is unambiguous evidence.

**Short-term**
3. Verify that the deployed lab is actually configured at the intended difficulty profile before the next engagement window; a mismatch between documented and observed configuration invalidates any negative result obtained against it.
4. Confirm PHP session handling and cookie scope on the instance, as failed logins on a seeded lab account are otherwise easy to misread as a weak-authentication finding.

**Retest and validation:** The objective remains open. Successful closure requires the exact payload submitted, a raw HTTP response containing multiple rows from the `users` table, and a formal vulnerability report filed through the reporting channel. None of these were produced in this engagement, and the outstanding item is carried forward as unresolved rather than closed.

