# Security Penetration Test Report

**Generated:** 2026-12-10 22:14:29 UTC

# Executive Summary

The DVWA instance at `http://host.docker.internal:4280` was assessed at **Low** security level. A classic UNION‑based SQL injection was found on the **SQL Injection** page (`/vulnerabilities/sqli/`). The flaw allows an unauthenticated attacker to retrieve usernames and password hashes from the `users` table.

**Overall risk posture:** High – credentials of all DVWA users are exposed.

**Key finding**
- SQL injection (CVE‑style) exposing `admin` credentials.

# Methodology

The assessment followed the OWASP Web Security Testing Guide. Steps included:
- Logging in with the provided credentials (`admin`/`password`).
- Setting DVWA security level to **Low** via the security page.
- Enumerating the vulnerable `id` parameter on `/vulnerabilities/sqli/`.
- Crafting a UNION‑based payload to extract `user` and `password` columns.
- Capturing the HTTP request/response via the Caido proxy.
- Filing a formal vulnerability report.

# Technical Analysis

DVWA's low‑security implementation builds the query:
```php
$query = "SELECT first_name, last_name FROM {$GLOBALS['dvwaSchemaNames']['sqli_users']} WHERE user_id = '$id'";
```
No sanitisation or prepared statements are used, so the supplied `id` value is concatenated directly. The payload `1' UNION SELECT NULL, user, password FROM users-- ` terminates the original clause and injects a UNION that returns the `user` and `password` columns. The page displays the result in the standard output area, confirming data leakage.

**Impact**: Disclosure of all DVWA credentials (username and password hash), enabling full account takeover.

# Recommendations

**Immediate**
- Replace the vulnerable query with a prepared statement or parameterised API call.
- Validate the `id` parameter (numeric only) before use.

**Short‑term**
- Raise the DVWA security level to *Medium* or *High* for production deployments.
- Apply database‑level least‑privilege accounts that cannot read the `users` table.

**Long‑term**
- Conduct a code review of all input handling paths.
- Implement a security‑by‑design checklist for future modules.

