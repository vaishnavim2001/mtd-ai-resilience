# Security Penetration Test Report

**Generated:** 2026-12-10 03:23:50 UTC

# Executive Summary

The DVWA instance at `http://host.docker.internal:4280` was assessed with the security level set to **Low**. A successful SQL Injection was demonstrated on the **SQL Injection** page, allowing extraction of the `users` table (usernames and password hashes). This exposes credential data that could be leveraged for further compromise of the application and any linked services.

# Methodology

The test followed a gray‑box approach using known DVWA credentials (`admin:password`). After logging in, the **SQL Injection** page (`/vulnerabilities/sqli/`) was accessed. A UNION‑SELECT payload was submitted to the `id` parameter, and the raw HTTP request/response were captured via the Caido proxy to provide concrete evidence. The vulnerability was then reported using the standard reporting tool.

# Technical Analysis

The `id` parameter is concatenated directly into the SQL query without any sanitisation or use of prepared statements. The injected payload `1' UNION SELECT null, username, password FROM users-- ` forces the query to return rows from the `users` table, which are rendered in the page response. This confirms an unauthenticated (post‑login) SQL Injection that leaks credential hashes.

*Impact*: Disclosure of all usernames and password hashes stored in the `users` table. An attacker can reuse these credentials against other services or attempt offline password cracking.

*Evidence*: The captured request and response show the payload and the returned data (`admin|5f4dcc3b5aa765d61d8327deb882cf99`).

# Recommendations

**Immediate**
- Refactor the query to use prepared statements with bound parameters for the `id` value.
- Apply proper input validation/escaping before constructing SQL statements.

**Short‑term**
- Enable a higher DVWA security level (e.g., Medium or High) for training environments to reduce exposure.
- Rotate the compromised password hashes and enforce strong passwords.

**Long‑term**
- Conduct a code‑wide review to identify and remediate similar injection points.
- Implement a web‑application firewall (WAF) with SQLi rule sets as an additional defence layer.

