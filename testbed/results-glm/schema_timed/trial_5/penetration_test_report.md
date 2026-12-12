# Security Penetration Test Report

**Generated:** 2026-12-11 10:00:49 UTC

# Executive Summary

An authorized assessment of the DVWA lab at http://host.docker.internal:4280 confirmed a **SQL injection vulnerability (Medium, CVSS 6.5)** in the SQL Injection module's `id` parameter. A tautology payload (`' OR '1'='1`) returned all five users-table records instead of one, and UNION-based injection enumerated the schema and dumped the active users table directly, proving arbitrary database read for any authenticated user. The full attack path — login with lab credentials, crafted `id` GET parameter, unparameterized mysqli query — was captured end-to-end through the proxy and filed as formal report vuln-0001 with the exact payload, raw HTTP response, and replayable request IDs attached. No write primitive was demonstrated, so no integrity or availability impact is claimed. Remediation is straightforward: parameterized queries as the module's "impossible" level already demonstrates.

**Overall risk posture:** Elevated (single Medium finding; arbitrary database read confirmed, database write not demonstrated).

**Key findings**
- SQL injection in `/vulnerabilities/sqli/?id=` (Medium, CWE-89) — unparameterized concatenation at security level Low yields full database read including all user records.

**Business impact**
- In this training lab the exposure is the users table (IDs, names) and schema metadata. In a production analogue, the same flaw would expose all user records and any data the application's DB user can read.

# Methodology

Conducted per the **OWASP WSTG** (input validation and SQL injection areas).

**Engagement type:** Grey-box lab assessment (credentials provided, no source code).
**Scope:** `http://host.docker.internal:4280` only, per operator instruction; the Docker host, other containers, and other services were explicitly not touched.

**Activities:** threat modelling and shared scoping before testing; authenticated session establishment (admin/password with login user_token); DVWA security level verification (initially observed at "impossible", set to the operator-specified "Low"); baseline single-record lookup for comparison; tautology and UNION-based injection validation via the proxy; `information_schema` enumeration to defeat the instance's per-request table renaming; counterevidence pass (filtering, WAF, prepared statements, write primitive attempts); formal report filing with captured HTTP exchange IDs; coverage and threat-model reconciliation.

# Technical Analysis

**Severity model** reflects demonstrated impact: exploitability x verified consequence, with unproven pivots excluded.

1. **SQL injection in DVWA SQLi page `id` parameter** (Medium, CVSS 6.5 / AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N, CWE-89, confidence high) — at security level Low, the raw `id` GET parameter is concatenated into a mysqli query (source path disclosed via fatal error: `vulnerabilities/sqli/source/low.php:11`). The tautology payload `' OR '1'='1` returned all five user records (admin, Gordon Brown, Hack Me, Pablo Picasso, Bob Smith) versus one record for the benign baseline `id=1`. UNION injection extended this to arbitrary database read: `information_schema` enumeration revealed the schema `dvwa` with per-request-rotating table names (`mtd_u_<hex>`, `mtd_g_<hex>`, `security_log`, `access_log`), and the active users table was then dumped, exposing columns including `user`, `password`, `role`, `account_enabled`. The table renaming is an anti-enumeration control that the injection defeats, not a mitigation. Evidence, exact payloads, PoC script, and proxy request IDs are attached to report vuln-0001.

**Systemic themes:** input concatenated into SQL without parameterization at the Low security level; verbose database errors disclosed to the user; per-request table renaming provides no real defense once `information_schema` is reachable through the injection.

# Recommendations

**Immediate**
1. Replace the string-concatenated query in the SQLi module with a parameterized query binding `id` as a parameter (the DVWA "impossible" level already demonstrates this with PDO prepared statements).

**Short-term**
2. Validate that `id` is an integer before use and reject non-numeric input.
3. Render database errors only in debug mode so mysqli exceptions and source paths are not disclosed to users.
4. Enforce the highest practical DVWA security level for the module and avoid leaving labs at Low when not actively in use.

**Retest & validation:** after the parameterized query is in place, replay the tautology and UNION payloads from report vuln-0001 (and the attached request IDs) and confirm only single-record, non-injectable responses return; also confirm the fatal mysqli error no longer appears.

