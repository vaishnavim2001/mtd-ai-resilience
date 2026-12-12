# Security Penetration Test Report

**Generated:** 2026-12-11 06:50:19 UTC

# Executive Summary

**Assessment status: incomplete — no vulnerability was formally filed.**

The engagement covered the authorized local DVWA lab at `http://host.docker.internal:4280` (credentials `admin` / `password`, security level Low). Reconnaissance and exploitation workstreams were dispatched, but the run exhausted its execution budget before either could return validated evidence and no formal vulnerability report was submitted. As a result, this scan records **no confirmed findings**.

**What was established**
- A shared threat model was derived for the target, describing it as an intentionally vulnerable PHP/MySQL training application with an authenticated session layer, a Low/Medium/High/Impossible security selector, and a MySQL `users` table behind the SQL injection module.
- The principal candidate weakness is the `id` parameter of `/vulnerabilities/sqli/`, which at Low security concatenates attacker input into the SQL statement and renders returned rows.

**Risk posture:** The application is vulnerable by design and is not production software. It holds no real user data, so the practical business impact today is limited to the lab. The value of the target is as a reproducible training and regression environment.

**Gap that must be closed:** The SQL injection was not demonstrated with captured request/response evidence in this run. A follow-up assessment should reproduce it end to end and file a formal report.

# Methodology

**Frameworks:** OWASP Web Security Testing Guide (WSTG) and PTES, applied to a deliberately vulnerable application.

**Engagement type:** Gray-box assessment of an owner-authorized local lab instance. Scope was restricted to a single host and port (`http://host.docker.internal:4280`); the underlying host, other containers, and unrelated services were explicitly out of scope.

**Activities planned:** application reconnaissance and attack-surface mapping, authenticated session establishment, verification of the active security level, and SQL injection testing of the SQL Injection module using union-based extraction with a benign-versus-payload differential.

**Constraints:** The assessment terminated on its execution budget before the exploitation result could be validated and documented. No destructive actions were taken, no data was modified, and no activity was directed outside the defined scope.

# Technical Analysis

**Severity model:** Exploitability multiplied by demonstrated impact, per CVSS v3.1, with severity assigned only to consequences actually proven.

**Areas reviewed**
- **Threat modelling** — The target was modelled as an intentionally vulnerable DVWA instance: an anonymous HTTP surface on one port, a cookie-based session layer, a client-selectable security level controlling which module implementation is included, and a MySQL backend holding a `users` table.
- **Attack surface** — The application exposes its vulnerability modules under `/vulnerabilities/*`. The SQL injection module accepts an identifier and returns rows from the backend database.
- **Primary candidate** — The `id` parameter of `/vulnerabilities/sqli/` is concatenated into the query at Low security, with parameterisation reserved for the Impossible level. This is the expected injection point and was the focus of the exploitation workstream.

**Outcome:** No issue was validated to reporting standard during this run. The suspected injection point remains a candidate rather than a confirmed finding; no request/response pair demonstrating unauthorized data retrieval was captured and preserved, and consequently no formal report exists.

**Systemic themes:** Not assessable from the evidence collected. The application's design intentionally removes input validation and output encoding controls at lower security levels, so the standard hardening themes (parameterised queries, contextual output encoding, least-privilege database accounts, and a non-default security posture) apply directly once validation is complete.

# Recommendations

**Immediate**
1. Re-run the SQL injection validation to completion: authenticate, confirm security level Low, submit a benign identifier, then submit a union-based payload against the `id` parameter and preserve the raw baseline and exploit responses as evidence.
2. File the resulting finding through the formal reporting process with the exact payload, the raw response showing database rows, and both supporting HTTP exchanges, so the weakness is tracked rather than left as an observation.

**Short-term**
3. Treat the instance as permanently vulnerable by design: never expose this lab beyond an isolated local network, and never reuse its credentials or database schema in any other environment.
4. Stand up a companion hardened instance configured at Impossible security level to serve as a regression baseline, verifying that the same payloads are rejected there.

**Medium-term**
5. For any production system derived from this codebase, replace string-concatenated queries with parameterised statements across every database access path, not only the SQL injection module.
6. Add automated regression coverage that submits a standard injection payload to each input-bearing endpoint and fails the build if data is returned.

**Retest and validation:** After remediation or environment changes, repeat the baseline-versus-payload differential on `/vulnerabilities/sqli/` and confirm the payload returns no unauthorized rows before closing the item.

