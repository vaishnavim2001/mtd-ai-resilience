# Security Penetration Test Report

**Generated:** 2026-12-11 04:10:09 UTC

# Executive Summary

An authorized assessment of the **DVWA** lab instance at `http://host.docker.internal:4280` confirmed a **SQL injection** vulnerability in the "SQL Injection" module, which was exploited end-to-end to disclose the full contents of the `users` table, including usernames and unsalted MD5 password hashes.

**Overall risk posture:** Elevated for the lab, but constrained — the injection requires an authenticated session and the target is a deliberately vulnerable training application.

**Key findings**
- `id` parameter of `GET /vulnerabilities/sqli/` is concatenated into a MySQL statement at security level Low.
- A boolean-tautology payload (`1' OR '1'='1`) returned all five user rows against a one-row baseline.
- A `UNION SELECT user, password FROM users` payload rendered every username and MD5 hash in-band; `database()`, `version()`, `user()` and `information_schema` enumeration confirmed the `dvwa` schema and its tables.

**Business impact**
- In a real deployment this class of defect exposes credential material, enabling offline password cracking and reuse attacks against other systems.
- Exposure here is mitigated by the lab context and the requirement for credentials, so it is reported as **Medium** (CVSS 6.5) rather than Critical.

# Methodology

**Engagement type:** Gray-box external test of a single host and port, scoped exclusively to `http://host.docker.internal:4280`.

**Framework:** OWASP WSTG, injection testing category (WSTG-INPV) with PTES-aligned execution.

**Activities performed**
- Authenticated access to the application using the owner-supplied credentials `admin` / `password`, handling the login form's CSRF token within a cookie-preserving session.
- Confirmation and where necessary adjustment of the DVWA security level to **Low**.
- Baseline request to the SQL Injection module to establish expected single-row behaviour.
- Boolean-tautology and `UNION SELECT` payload testing against the `id` parameter, with differential comparison of responses.
- Metadata extraction (`database()`, `version()`, `user()`, `@@version`) and schema enumeration through `information_schema.tables`.
- Capture of every request and response through an intercepting proxy so the exploit and baseline exchanges are replayable.

**Constraints:** Read-only exploitation (SELECT only); no data was created, modified, or deleted. No testing was performed against the host machine, other containers, or any other service. Source code was not available, so the assessment was black-box.

# Technical Analysis

**Severity model:** ratings reflect demonstrated data access combined with the preconditions the attacker must satisfy.

1. **SQL injection in the SQL Injection module** (`vuln-0001`, Medium, CVSS 6.5, CWE-89) — the `id` query parameter is interpolated directly into the statement `SELECT first_name, last_name FROM users WHERE user_id = '$id'` without parameterisation. At security level Low no escaping or casting is applied, so a single quote terminates the string literal and permits arbitrary SQL. The `UNION`-based variant requires a two-column projection to match the original query; supplying `user` and `password` in those positions returns credential data in the same result grid as the legitimate row.

**Evidence highlights**
- Baseline `id=1` returned the single `admin` row; `id=1' OR '1'='1` returned all five rows.
- `id=1' UNION SELECT user, password FROM users-- -` returned `admin / 5f4dcc3b5aa765d61d8327deb882cf99`, `gordonb / e99a18c428cb38d5f260853678922e03`, `1337 / 8d3533d75ae2c3966d7e0d4fcc69216b`, `pablo / 0d107d09f5bbe40cade3de5c71e9e9b7`, and `smithy / 5f4dcc3b5aa765d61d8327deb882cf99`.
- `id=1' UNION SELECT database(),version()-- -` returned schema `dvwa` on MariaDB `10.11.19-ubu2204`; `user()` returned the application's database principal.

**Systemic themes**
- Input handling relies on string concatenation rather than prepared statements, which is the root cause; the same pattern recurs across DVWA's sibling modules.
- The enforced-security model is client-selectable, so the difficulty level provides no genuine protection.

**Coverage note:** the blind SQL injection module `/vulnerabilities/sqli_blind/` and other lab modules were not assessed and remain open for follow-up.

# Recommendations

**Immediate**
1. Replace string-concatenated SQL with parameterised queries or prepared statements throughout the application, binding `id` as an integer parameter.
2. Validate the `id` parameter server-side as a strict integer and reject any non-numeric input before it reaches the database layer.

**Short-term**
3. Apply least privilege to the database account used by the application, removing unnecessary privileges on the `dvwa` schema.
4. Replace unsalted MD5 password storage with a memory-hard algorithm such as Argon2id or bcrypt, and force a credential reset for all accounts whose hashes were exposed.
5. Enforce the security level server-side rather than accepting it from a client-controlled cookie.

**Medium-term**
6. Extend the same parameterisation review to the blind SQL injection, command injection, and guestbook modules, which share the concatenation pattern.
7. Add regression tests that assert injection payloads in `id` fail harmlessly.

**Retest and validation:** re-send the recorded baseline and exploit payloads after remediation and confirm the tautology payload returns only the single expected row and the `UNION` payload produces no data. The captured proxy exchanges for `vuln-0001` provide a ready-made replay set for this verification.

