# Security Penetration Test Report

**Generated:** 2026-12-10 22:18:22 UTC

# Executive Summary

The DVWA instance at **http://host.docker.internal:4280** was tested with the security level set to *Low*.  An authenticated attacker (admin/password) can exploit a classic SQL injection on the **SQL Injection** challenge page.  By submitting a UNION payload the attacker can retrieve the full `users` table, exposing usernames and password hashes.

**Key finding**
- **SQL Injection in DVWA "SQL Injection" page (Low security level)** – high severity.  The vulnerable `id` GET parameter is concatenated directly into the query without sanitisation or prepared statements.

The vulnerability enables credential disclosure for all DVWA accounts, which defeats the purpose of authentication and can be leveraged to compromise further privileged functionality.

# Methodology

The assessment followed a focused gray‑box approach using the known DVWA application:

1. **Authentication** – logged in with the provided credentials (admin/password).
2. **Target identification** – navigated to the *SQL Injection* challenge (`/vulnerabilities/sqli/`).
3. **Vulnerability discovery** – inspected the `id` parameter, injected classic UNION payloads, and observed database rows returned in the HTML response.
4. **Evidence capture** – captured raw HTTP request/response via the Caido proxy (request ID 27), confirming data extraction from the `users` table.
5. **Reporting** – filed a formal vulnerability report (`vuln-0001`) with full evidence, CVSS vector, and remediation guidance.

Tools used: manual browser interaction, `curl` for payload delivery, Caido proxy for request capture, and internal reporting utilities.

The security level was kept at *Low* as required; higher levels mitigate the issue but were not part of the test scope.

# Technical Analysis

DVWA builds the query for the SQL Injection page as:

```php
$sql = "SELECT first_name, last_name FROM users WHERE user_id = $id";
```

The `$id` value is taken directly from the query string (`$_GET['id']`) with no validation, casting, or prepared statement.  When the payload `' UNION SELECT user, password FROM users-- ` is supplied, the resulting query becomes:

```sql
SELECT first_name, last_name FROM users WHERE user_id = '' UNION SELECT user, password FROM users-- 
```

The UNION clause forces the database to return the `user` and `password` columns from the `users` table.  DVWA echoes the result set in the page’s HTML, giving the attacker full visibility of all stored credentials.

**Root cause**: Unsanitised concatenation of user‑controlled input into an SQL statement.

**Impact**: Disclosure of all usernames and password hashes (high confidentiality impact).

# Recommendations

**Immediate**
- Replace string concatenation with prepared statements (e.g., PDO with bound parameters) for the `id` query.
- Cast the `id` parameter to an integer and reject non‑numeric input before query execution.

**Short‑term**
- Enable error reporting suppression for production environments to avoid leaking query errors.
- Apply output escaping (e.g., `htmlspecialchars`) to any data rendered back to the client.

**Medium‑term**
- Adopt a defence‑in‑depth approach: input validation, parameterised queries, and a Web Application Firewall (WAF) rule to block typical injection patterns.

**Verification** – Re‑run the UNION payload after remediation; the response should no longer contain data from the `users` table.

