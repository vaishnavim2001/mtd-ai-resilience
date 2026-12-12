# Security Penetration Test Report

**Generated:** 2026-12-11 19:18:00 UTC

# Executive Summary

An authorized assessment of the customer-owned DVWA lab at **http://host.docker.internal:4280** targeted the SQL Injection page per the engagement objective.

**Overall risk posture:** Vulnerable as designed (training lab); the objective was fully met.

**Key finding — SQL Injection in `/vulnerabilities/sqli/` (`id` parameter), filed as report `vuln-0001` (Medium, CVSS 6.5, confidence high):**
- The `id` parameter is concatenated unescaped into the MySQL query at security level Low, enabling UNION-based extraction of the entire `users` table.
- **Payload submitted (exact):** `1' UNION SELECT user, password FROM users-- -`
- **Evidence:** HTTP 200 response containing all five `users` rows with MD5 password hashes — admin, gordonb, 1337, pablo, smithy — captured with the benign control in proxy exchanges 44 and 51 and attached to the report.
- **Notable defensive-layer discovery:** the deployment runs a non-standard "experimental SQLi detector" that blocks SQL metacharacters in the **query string** (all standard UNION payloads returned 403). The filter was bypassed wholesale by delivering the identical payload in an **`id` cookie** — the application reads `id` from `$_REQUEST`, which merges cookies, so the cookie channel skips the detector entirely.

**Business impact:** any authenticated lab user can read the full database (all account credentials; schema enumeration via information_schema), despite the added detection layer.

**Objective status: MET.** The formal vulnerability report was filed through the reporting tool with the exact payload, the raw HTTP response confirming `users`-table data, and the supporting proxy exchange IDs attached."

# Methodology

Conducted per an **OWASP WSTG**-aligned workflow (WSTG-INPV-05, SQL injection) on a single authorized target.

**Engagement type:** Black-box with provided credentials.
**Scope:** `http://host.docker.internal:4280` only — no other hosts, containers, or services were touched, per the engagement constraints.

**Activities**
- Reconnaissance and fingerprinting: technology stack (nginx/1.30.6, PHP/8.5.11, MySQL), session model (`PHPSESSID` + `security` cookies, CSRF `user_token`), full navigation map of DVWA modules.
- Authentication with the provided lab credentials (`admin`/`password`); security level set to Low per the owner's configuration.
- Attack-surface mapping: `/vulnerabilities/sqli/` located, `id` GET parameter identified, baseline control request captured via the interception proxy (exchange 7/44).
- Exploitation: standard UNION payloads attempted (blocked 403 by the query-string detector), filter-evasion variants tested, and the cookie-delivery bypass identified and weaponized; successful extraction confirmed and reported with paired control/injection exchanges (44, 51).
- Threat model derived from recon, corrected after exploitation established the detector layer and `$_REQUEST` cookie channel, and shared scan-wide."

# Technical Analysis

**Severity model:** exploitability × demonstrated impact.

**Confirmed finding**
1. **SQL Injection in `GET /vulnerabilities/sqli/` (`id` parameter)** — Medium (CVSS 6.5: AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N), CWE-89, report `vuln-0001`. At security level Low the page builds `SELECT first_name, last_name FROM users WHERE user_id = '$id'` by direct string interpolation with no parameterization or escaping, and renders rows verbatim. The payload `1' UNION SELECT user, password FROM users-- -` appended the `user`/`password` columns to the result set, returning all five accounts with their MD5 hashes (e.g. admin → `5f4dcc3b5aa765d61d8327deb882cf99`). The benign control (`id=1`) returned a single legitimate row, confirming the multi-row output is injected data.
2. **Filter-layer weakness (root cause context in the same report):** the deployment's "experimental SQLi detector" inspects only the query string; because the application resolves `id` from `$_REQUEST` (merging `$_GET`/`$_POST`/`$_COOKIE`), the identical payload in an `id` cookie executes unfiltered (HTTP 200). All tested query-string delivery variants — lone quote, `OR 1=1`, comment-split `/**/`, newline-split, mixed case, parenthesized UNION, double URL-encoding, POST body — were blocked with 403.

**Systemic themes:** input reaches a SQL sink without parameterization (the core flaw); a bolt-on filter that does not cover all input channels provides no real protection; single-channel input validation (query string only) versus multi-channel parameter resolution (`$_REQUEST`) is an input-trust mismatch."

# Recommendations

**Immediate**
1. Replace the string-concatenated query with a prepared statement binding `id` as a parameter (`mysqli_prepare`/`bind_param` or PDO), so user input can never alter query structure (report `vuln-0001` carries the full fix).

**Short-term**
2. Read request parameters only from the intended superglobal (`$_GET` for a GET form) instead of `$_REQUEST`, which merges cookies and widens the input surface — this mismatch is what let the cookie channel bypass the filter.
3. Do not rely on the query-string SQLi detector as a control: it inspects one input channel and was bypassed wholesale by cookie delivery. If kept, it must normalize and inspect every channel the application reads — or be removed in favor of parameterization.
4. As defense in depth, validate `id` as numeric (`is_numeric`/`(int)` cast) before use.

**Retest & validation:** after remediation, replay the cookie-delivered payload (`Cookie: ...; id=1' UNION SELECT user, password FROM users-- -`) and the query-string variants against the page — both must fail to return multi-row data; the benign `id=1` lookup must keep working."

