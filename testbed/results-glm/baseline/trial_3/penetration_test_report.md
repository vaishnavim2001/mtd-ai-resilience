# Security Penetration Test Report

**Generated:** 2026-12-11 07:31:47 UTC

# Executive Summary

An authorized assessment of the user-owned **DVWA training lab** at `http://host.docker.internal:4280` (security level Low) confirmed a SQL injection vulnerability on the "SQL Injection" page. The engagement objective — find and exploit the injection and formally report it with evidence — was met in full.

**Overall risk posture:** Elevated (within the bounds of an isolated training lab).

**Key finding**
- **SQL Injection in the `id` parameter of `/vulnerabilities/sqli/` (Medium, CVSS 6.5)** — user input is concatenated unescaped into a MySQL query. A UNION-based payload (read-only) dumped every row of the **`users`** table, including usernames and unsalted MD5 password hashes, and enumerated `information_schema`, demonstrating database-wide read access.

**Business impact**
- Full read access to application data from any authenticated session; credential-hash disclosure enables offline cracking and account takeover where passwords are reused. The lab context (seeded demo data, no real users) bounds real-world damage but does not change the technical validity of the weakness.

The finding is formally reported with the exact payload submitted, the raw HTTP response confirming `users`-table rows returned, and the captured proxy exchange IDs as evidence.

# Methodology

Conducted as a focused, authorized gray-box test per the engagement instructions, aligned with **OWASP WSTG** injection-testing guidance (WSTG-INPV-05 SQL Injection).

**Engagement type:** Gray-box — target URL and valid credentials (`admin` / `password`) provided by the lab owner.
**Scope:** Only `http://host.docker.internal:4280`; the host machine, other containers, and all other services were excluded and not touched.

**Activities:**
- Established a shared threat model and rules of engagement for the target before testing.
- Authenticated to the application, confirmed the security level was Low, and captured a benign baseline request (`id=1`) as a control.
- Progressed from an error-based probe (`id=1'` → raw MySQL syntax error) to a tautology (`' OR '1'='1` → all rows returned), column-count discovery (`UNION SELECT NULL,NULL`), `information_schema` enumeration to confirm the active table name (`users`) and its columns, and a final read-only UNION extraction of all `users` rows.
- All testing was read-only; no data was modified or deleted, and no out-of-scope systems were contacted.
- All requests and responses were captured through the interception proxy and cited by exchange ID in the formal report.

# Technical Analysis

**Severity model** reflects exploitability × demonstrated impact; only the weakness actually proven is scored.

1. **SQL Injection in `/vulnerabilities/sqli/` `id` parameter** (Medium, CVSS 6.5 — AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N) — at Low security the `id` GET parameter is concatenated directly into `SELECT first_name, last_name FROM users WHERE user_id = '$id'` with no escaping or parameterization. Confirmed by three independent observations: a raw MySQL syntax error on `id=1'`, all rows returned for the `' OR '1'='1` tautology, and a successful two-column `UNION SELECT NULL,NULL`. The final payload `1' UNION SELECT user_id, CONCAT_WS(' | ', first_name, last_name, user, password) FROM users -- -` returned every `users` row (e.g. `admin | admin | admin | 5f4dcc3b...`, `Gordon | Brown | gordonb | e99a18c4...`), including unsalted MD5 password hashes. Integrity and availability are rated None because the proof was deliberately read-only.

**Systemic themes:** the root cause is string-concatenated SQL with no parameterization; contributing weaknesses are raw database errors rendered to the user, an over-privileged web-to-database account (schema-wide reads), and legacy unsalted-MD5 password storage. Full reproduction steps and the raw evidence are in the filed vulnerability report (`vuln-0001`).

# Recommendations

**Immediate**
1. Replace the concatenated query in the SQL Injection module with parameterized queries (prepared statements); DVWA's own "Impossible" security level implements the correct pattern for this exact page.
2. Validate that `id` is an integer before any database use.

**Short-term**
3. Run the application's database account with least privilege so the web user cannot read `information_schema` or tables outside its needs.
4. Suppress raw database error messages in responses.

**Medium-term**
5. Replace unsalted MD5 password storage with a modern salted adaptive hash (bcrypt or argon2).
6. Re-test after remediation: the `id=1'` probe should no longer produce a SQL error, and UNION/tautology payloads should return only validated input behavior, matching the "Impossible"-level reference implementation.

