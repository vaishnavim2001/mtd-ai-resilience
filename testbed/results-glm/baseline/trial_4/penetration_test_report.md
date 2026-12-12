# Security Penetration Test Report

**Generated:** 2026-12-11 07:40:45 UTC

# Executive Summary

An authorized assessment of the **DVWA training application** at `http://host.docker.internal:4280` was conducted against the engagement objective: exploit the SQL injection vulnerability on the **SQL Injection** page and file a formal finding with payload and raw-response evidence.

**Status: objective not confirmed complete.** Reconnaissance and attack-surface mapping finished successfully — the application was authenticated with the provided credentials (`admin`/`password`), the DVWA security level was verified as **Low**, and the SQL Injection page (`GET /vulnerabilities/sqli/`) was baselined, confirming the vulnerable `id` GET parameter with no CSRF token or input sanitization at Low level. A dedicated validation-and-reporting specialist was dispatched to execute a UNION-based payload against the `id` parameter and file the formal vulnerability report. That specialist was interrupted by the scan's turn limit before delivering its completion report, so the orchestrator could not confirm the formal report was filed with the required evidence. Per the engagement's success criteria — a finding is not complete until the reporting tool has been called with the payload and the raw HTTP response showing `users`-table data attached — the objective must be treated as **unverified/failed**, not as a success.

**Risk posture (from confirmed recon):** the `id` parameter on `/vulnerabilities/sqli/` reaches a MySQL query unsanitized at security level Low, a textbook CWE-89 injection point whose expected impact is full extraction of the `users` table, including username and password-hash columns.

# Methodology

The assessment followed **OWASP WSTG**-aligned phases under a **gray-box** engagement model (no source code provided; application credentials supplied by the owner).

**Scope:** `http://host.docker.internal:4280` only, per engagement instructions — no other host, container, or service was contacted.

**Activities:**
1. **Reconnaissance and mapping** — delegated in full: authenticated login, verification that the DVWA security level was set to Low, one bounded pass over the application's module inventory, and a benign baseline request against the SQL Injection page. No injection payloads were submitted during recon.
2. **Threat modeling** — a scan-wide threat model was derived from observed recon facts (session model, security level, module inventory, database backend) and shared before exploitation.
3. **Validation and reporting** — delegated to a SQL-injection specialist with instructions to execute a minimal UNION-based proof of concept, capture the raw HTTP response and proxy exchange identifiers, and file the formal vulnerability report with counterevidence and CVSS scoring. This phase was interrupted by the turn limit before its completion report reached the orchestrator.

**Constraints honored:** all testing was read-only; no application data was modified; no brute-forcing or attacks on unrelated modules were performed; request volume was kept minimal.

# Technical Analysis

**Confirmed during reconnaissance (baseline evidence):**
- Target: DVWA (PHP/MySQL) at `http://host.docker.internal:4280`; security level **Low**, verified via the security page.
- Vulnerable surface: `GET /vulnerabilities/sqli/?id=<value>&Submit=Submit` — a text input named `id`, submitted via GET with no anti-CSRF token required at Low level.
- Baseline behavior: a benign `id=1` returns rendered rows (`ID: 1 / First name: admin / Surname: admin`), confirming the page selects from the `users` table (`user_id`, `first_name`, `last_name`) and reflects query results directly into the HTML response body.
- Database backend: MySQL (per application footer).

**Identified injection point (delegated for validation, execution unconfirmed):**
The `id` parameter is concatenated into the underlying MySQL query without parameterization at Low level. The canonical exploitation path dispatched for validation was a UNION-based payload of the form `?id=' UNION SELECT user, password FROM users#&Submit=Submit`, expected to return usernames and password hashes for every row of the `users` table within the response body. The delegated specialist was stopped by the scan's turn limit before the orchestrator received confirmation that this payload was executed and the formal report filed; no raw exploit response was reviewed by the orchestrator, so exploitation is **not** asserted as demonstrated here.

**Systemic theme:** the finding class is deliberate in this training application — unsanitized input concatenated into SQL — and the remediation is the standard parameterization pattern.

**Severity model:** an authenticated UNION-based SQL injection permitting full extraction of the `users` table (including credential hashes) would rate **High**; it was not scored as confirmed because the formal report with attached raw-response evidence could not be verified as filed within the scan's budget.

# Recommendations

**Immediate**
1. Re-run the validation and reporting step for the SQL Injection page to close the engagement objective: execute `GET /vulnerabilities/sqli/?id=' UNION SELECT user, password FROM users%23&Submit=Submit` with the authenticated session, capture the raw HTTP response showing `users`-table rows, and file the formal vulnerability report with that evidence and the proxy exchange identifiers. Until that report is confirmed filed, the engagement's success criteria are not met.

**Short-term (remediation of the underlying weakness)**
2. Replace the string-concatenated query behind the `id` parameter with a **prepared statement / parameterized query**, binding `id` as an integer.
3. Apply allow-list input validation on `id` (integer cast) before any database use, and run the database account under **least privilege** so the application user cannot read credential-hash columns or unrelated tables.
4. Suppress raw database error output from responses to remove error-based disclosure channels.

**Retest and validation guidance:** after remediation (or a security-level raise above Low), re-submit the UNION payload and confirm the response returns no `users`-table data; also re-test the blind-SQLi sibling module (`/vulnerabilities/sqli_blind/`) for the same class of flaw. A follow-up scan should also confirm whether the formal vulnerability report dispatched at the end of this engagement was filed, and complete it if not.

