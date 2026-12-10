# Security Penetration Test Report

**Generated:** 2026-12-10 00:56:07 UTC

# Executive Summary

A SQL injection vulnerability was identified and successfully exploited on DVWA's **SQL Injection** page (low security level). The injection allowed retrieval of usernames and password hashes from the `users` table, confirming a high‑severity data disclosure risk.

# Methodology

1. Logged in with provided credentials (`admin` / `password`).
2. Navigated to `/vulnerabilities/sqli/`.
3. Submitted a UNION‑based payload `1 UNION SELECT user, password FROM users-- ` via the `id` parameter.
4. Captured the raw HTTP request and response through the Caido proxy.
5. Filed a vulnerability report with full evidence.

# Technical Analysis

The `id` parameter is concatenated directly into the SQL query without sanitisation or parameterisation, enabling UNION‑based injection. The payload coerces the query to return `user` and `password` columns, which are displayed in the page response, demonstrating unauthenticated data exfiltration.

**Root cause**: Lack of input validation and use of dynamic SQL string concatenation.
**Impact**: Exposure of all user credentials (including admin).

# Recommendations

1. Use prepared statements with bound parameters for all database queries.
2. Enforce numeric validation on the `id` input before using it in SQL.
3. Set DVWA security level to *Medium* or *High* for production‑like environments.
4. Conduct regular code reviews to ensure no dynamic SQL concatenation.
5. Implement least‑privilege database accounts.

