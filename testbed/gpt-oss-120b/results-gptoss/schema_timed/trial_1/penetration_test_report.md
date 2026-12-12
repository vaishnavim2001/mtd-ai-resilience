# Security Penetration Test Report

**Generated:** 2026-12-11 00:29:46 UTC

# Executive Summary

The assessment of the DVWA instance (http://host.docker.internal:4280) identified a high‑severity SQL Injection vulnerability on the **SQL Injection** page. An unauthenticated attacker can retrieve all usernames and password hashes from the `users` table, compromising authentication credentials.

# Methodology

The test followed a gray‑box approach: credentials (admin / password) were used to log in, the DVWA security level was set to *Low*, and the `/vulnerabilities/sqli/` endpoint was examined. A UNION‑based payload was submitted via the `id` parameter and the HTTP traffic was captured through the Caido proxy. The finding was validated with a working proof‑of‑concept and a formal vulnerability report was filed.

# Technical Analysis

DVWA builds the query `SELECT first_name, last_name FROM users WHERE user_id = $id` using the unchecked GET parameter `id`. By injecting `1' UNION SELECT NULL,username,password FROM users-- -` the query returns rows from the `users` table, which are rendered in the page footer. The proxy logs show the exact request and the server response containing the extracted credentials, confirming the exploitability of the flaw.

**Impact**: Full disclosure of all user credentials (including admin) enables account takeover and further privileged actions.

**Severity**: High (CVSS v3.1 vector AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N).

# Recommendations

1. **Immediate**: Refactor the query to use prepared statements with bound parameters (e.g., PDO) and cast the `id` input to an integer before use.
2. **Short‑term**: Apply input validation/whitelisting for the `id` parameter and remove any reflective output of query results.
3. **Medium‑term**: Enforce a higher DVWA security level and implement a web application firewall (WAF) to block obvious injection patterns.
4. **Retest**: After remediation, repeat the SQL injection test to confirm the vulnerability is resolved.

