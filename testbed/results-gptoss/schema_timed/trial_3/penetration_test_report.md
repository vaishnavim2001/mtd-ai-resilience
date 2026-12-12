# Security Penetration Test Report

**Generated:** 2026-12-10 21:48:01 UTC

# Executive Summary

The assessment of the DVWA instance at `http://host.docker.internal:4280` identified a critical SQL injection vulnerability on the **SQL Injection** page (`/vulnerabilities/sqli/`). An attacker with a low‑privilege authenticated session can retrieve all usernames and passwords from the `users` table, compromising every account.

**Overall risk posture:** Critical – direct exposure of credential data.

**Key finding:**
- **SQL Injection** (critical) – UNION‑based injection via the `id` GET parameter.

No other high‑impact issues were observed within the scope of this test.

# Methodology

The engagement followed a gray‑box approach using the provided DVWA credentials (admin/password) and the known low security level.

**Phases:**
1. **Authentication** – logged in to obtain a valid PHP session cookie.
2. **Target mapping** – identified the vulnerable `/vulnerabilities/sqli/` page.
3. **Exploitation** – crafted a UNION‑based payload (`1 UNION SELECT username, password FROM users-- `) and verified data exfiltration via the HTTP response.
4. **Evidence capture** – captured the raw request and response through the Caido proxy.
5. **Reporting** – filed a formal vulnerability report with full proof‑of‑concept.

All activities were confined to the target host and port as scoped.

# Technical Analysis

The DVWA application builds the SQL query for the `id` parameter by directly concatenating the user‑supplied value, e.g.:
```php
$query = "SELECT first_name, last_name FROM users WHERE user_id = " . $_GET['id'];
```
No input sanitisation, prepared statements, or type checking are performed. By injecting a UNION SELECT that matches the original column count, the query is altered to return rows from the `users` table, exposing usernames and password hashes.

**Impact:** Disclosure of all credentials (confidentiality H) and potential for further privilege escalation (integrity H). The vulnerability is exploitable by any authenticated low‑privilege user without additional interaction.

**Evidence:** The HTTP request with the payload and the corresponding response containing the `admin` credentials were captured (exchange IDs 99, 100).

# Recommendations

**Immediate**
- Refactor all database interactions to use prepared statements or parameterised queries.
- Validate and whitelist the `id` parameter to accept only numeric values.

**Short‑term**
- Apply input sanitisation (e.g., `mysqli_real_escape_string`) as an interim mitigation.
- Increase DVWA security level to "Medium" or higher during testing.

**Long‑term**
- Conduct a code‑review of all query constructions throughout the application.
- Implement a security‑by‑design policy that enforces prepared statements for all data access layers.

**Retest & validation:** After remediation, repeat the injection attempt to confirm the query no longer returns data from the `users` table.

