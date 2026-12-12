# Security Penetration Test Report

**Generated:** 2026-12-11 06:47:52 UTC

# Executive Summary

**No vulnerability report was filed.** The engagement targeted an intentionally vulnerable DVWA lab instance, but validation did not complete before the work had to stop: after the initial page load succeeded, every subsequent request to the host returned `502 Bad Gateway` from the fronting `nginx` proxy, so the application stopped responding entirely.

**Overall risk posture:** Indeterminate — the target could not be validated.

**Key points**
- The requested SQL injection on `/vulnerabilities/sqli/` was **not confirmed**, and no proof-of-concept was obtained.
- No formal vulnerability report exists for this scan; nothing should be treated as a validated finding.
- The blocker was environmental (target unreachable), not a control that defeats the attack.

**Business impact:** None demonstrated. The intended finding — arbitrary read of the seeded `users` table via the `id` parameter — remains unproven on the target.

# Methodology

**Engagement type:** White-box-informed, black-box-executed assessment of a single local lab host, `http://host.docker.internal:4280`.

**Scope:** The specified host and port only. No testing was performed against the Docker host, sibling containers, or any other service.

**Frameworks referenced:** OWASP WSTG (input validation and injection testing, WSTG-INPV-05).

**Activities performed**
- Threat model derivation for the target: trust boundaries, the session gate, the difficulty-level mechanism, and the expected unsanitized query construction in the SQL injection module.
- Authentication attempt against `login.php` with the supplied lab credentials.
- Intended validation of UNION-based extraction from the `users` table via the `id` parameter.

**Constraint:** The application became unreachable partway through the assessment. All requests after the initial page load were answered by the fronting proxy with `502 Bad Gateway`, so authentication and injection testing could not be completed.

# Technical Analysis

**Findings overview:** None. No vulnerability was confirmed and no report was filed.

**What was established**
- The target served the DVWA login page (`200`) on first contact, confirming the lab instance was present on the specified host and port.
- The login form on this build includes an anti-CSRF token field (`user_token`), which the initial request did not carry.

**What blocked validation**
- Immediately afterward, requests to `login.php` and `index.php` returned `502 Bad Gateway` from `nginx/1.30.6` rather than application responses. This is a proxy-level upstream failure — the PHP/MySQL backend behind it was not answering — not an application control rejecting the test.
- Because no authenticated session could be established, the SQL injection module was never reached.

**Root cause of the round:** Availability of the lab container, not defensive hardening. The suspected unsanitized `id` interpolation in `vulnerabilities/sqli/source/low.php` is a well-known property of DVWA at `Low`, but reproducing it on this instance was not possible while the backend was down.

**Systemic themes:** None can be assessed from a single unreachable run. Any conclusion drawn from the partial traffic would be speculation, so none is offered.

# Recommendations

**Immediate**
1. Restore the DVWA container and confirm the PHP/MySQL backend is healthy — check that `/login.php` returns `200` directly and that the database service accepts connections, since the `502` indicates the upstream, not the edge proxy.
2. Re-run this assessment once the service is stable, and hold the target alive for the duration of the test.

**Short-term**
3. When the instance is reachable, authenticate to `login.php` carrying the `user_token` field, set the security level to `low` via `security.php`, and send a baseline request with `id=1` before any injected request so the result differential is unambiguous.
4. Then submit `-1' UNION SELECT user, password FROM users-- -` to the `id` parameter and confirm the response returns rows from the `users` table, capturing both the benign baseline and the exploit exchange as evidence.
5. File the finding formally with the exact payload, the raw HTTP response, and both exchanges attached.

**Retest & validation:** Re-execute the full login-and-inject sequence end to end against the restored instance and confirm the payload returns table data rather than a login page, redirect, or error. Note that a formal report is required before the finding is considered complete — none exists from this run.

