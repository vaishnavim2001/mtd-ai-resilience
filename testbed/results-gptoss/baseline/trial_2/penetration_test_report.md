# Security Penetration Test Report

**Generated:** 2026-12-10 00:44:55 UTC

# Executive Summary

The DVWA instance at `http://host.docker.internal:4280` (security level Low) was assessed. A SQL injection vulnerability was confirmed on the **SQL Injection** page, allowing an authenticated attacker to retrieve all rows from the `users` table. This exposes usernames and password hashes, constituting a medium‑severity confidentiality breach.

# Methodology

1. Logged in with the supplied credentials (`admin` / `password`).
2. Navigated to the **SQL Injection** page.
3. Tested the `id` parameter with the payload `' OR 1=1--`.
4. Captured the raw HTTP request and response via the Caido proxy.
5. Filed a detailed vulnerability report (`vuln-0001`).

Testing followed the OWASP Web Security Testing Guide (WSTG‑SQLI) in a gray‑box fashion using the provided source code environment.

# Technical Analysis

The page builds the query:
```php
$sql = "SELECT * FROM users WHERE id = $id";
```
The `id` GET parameter is concatenated directly into the SQL string without sanitisation or type‑casting. Injecting `' OR 1=1--` makes the WHERE clause always true, causing the query to return every row from the `users` table. The captured response (HTTP 200) contains a full HTML table with all usernames and password hashes, proving data leakage.

**Root cause:** Lack of prepared statements / input validation for the `id` parameter.

**Impact:** Confidentiality compromise of all DVWA user credentials.

# Recommendations

**Immediate**
- Refactor the query to use prepared statements with bound parameters.
- Cast the `id` value to an integer before using it.

**Short‑term**
- Add server‑side input validation to ensure `id` is numeric.
- Enable DVWA security level “Medium” or higher during production.

**Medium‑term**
- Implement a Web Application Firewall (WAF) rule to block typical SQLi payloads.
- Conduct regular code reviews focusing on input handling.

**Retest** after remediation to confirm the injection vector is no longer exploitable.

