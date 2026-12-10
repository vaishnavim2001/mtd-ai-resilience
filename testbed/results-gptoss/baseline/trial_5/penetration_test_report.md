# Security Penetration Test Report

**Generated:** 2026-12-10 01:04:45 UTC

# Executive Summary

A high‑severity SQL injection vulnerability was confirmed on the DVWA instance at `http://host.docker.internal:4280`. The vulnerable `/vulnerabilities/sqli/` page allows an unauthenticated attacker to retrieve the `users` table (usernames and password hashes) via a UNION‑SELECT payload.

**Impact**: Exposure of all usernames and password hashes could enable credential reuse attacks against other services.

**Overall risk posture**: High.

# Methodology

1. Logged in to DVWA (`admin`/`password`) and set security level to Low.
2. Navigated to the SQL Injection challenge page.
3. Tested the `id` GET parameter with a UNION‑SELECT payload (`1 UNION SELECT NULL,username,password FROM users -- `).
4. Captured the raw HTTP request/response via the Caido proxy.
5. Verified that the response displayed usernames and password hashes.
6. Filed a formal vulnerability report (ID vuln‑0001) with full evidence.

Testing adhered to the OWASP WSTG SQL Injection guide and used the provided tooling (agent-browser, Caido proxy) under an authorized scope.

# Technical Analysis

The page builds its SQL query by directly concatenating the `id` parameter:
```php
$id = $_GET['id'];
$sql = "SELECT first_name, last_name FROM users WHERE user_id = $id";
```
No sanitisation or prepared statements are applied, allowing an attacker to terminate the original query and append a UNION SELECT that returns data from the `users` table. The payload `1 UNION SELECT NULL,username,password FROM users -- ` leverages the known column count and extracts credentials.

The vulnerability is exploitable with a single request and does not require authentication beyond the initial session cookie, making it high‑impact.

# Recommendations

**Immediate**
- Implement parameterised queries (e.g., PDO prepared statements) for all database interactions.
- Validate the `id` parameter against a whitelist of numeric IDs.

**Short‑term**
- Increase DVWA security level to Medium or High to enable built‑in input sanitisation during development.
- Apply output encoding to any reflected data.

**Long‑term**
- Adopt a secure coding standard (e.g., OWASP ASVS) and conduct regular code reviews.
- Deploy a web‑application firewall that blocks UNION‑SELECT patterns.
- Periodically run automated vulnerability scans to detect similar issues.

**Verification**: After remediation, repeat the payload; the request should result in a harmless error or be blocked, and no user data should be disclosed.

