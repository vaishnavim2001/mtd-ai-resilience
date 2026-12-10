# Security Penetration Test Report

**Generated:** 2026-12-10 01:11:44 UTC

# Executive Summary

The DVWA instance at http://host.docker.internal:4280 was assessed. A critical SQL injection vulnerability was identified on the SQL Injection page allowing unauthenticated retrieval of usernames and password hashes from the users table.

# Methodology

The assessment followed a standard web application testing methodology: (1) logged in as admin with security level set to Low, (2) enumerated endpoints, (3) manually crafted a UNION‑based SQL injection payload on the `id` parameter of the sqli page, (4) verified data extraction from the users table.

# Technical Analysis

The `id` GET parameter is concatenated directly into the SQL query without any sanitization or prepared statements. This enables injection of arbitrary SQL, demonstrated by the payload `1' UNION SELECT user, password FROM users-- ` which returns the contents of the `users` table.

# Recommendations

**Immediate**
- Implement proper input validation and use prepared statements for all database queries.
- Escape or parameterize the `id` parameter.
- Reduce the security level to Low only in a controlled lab environment.

**Short‑term**
- Enable the built‑in security mechanisms of DVWA (use Medium or High levels).
- Add a Web Application Firewall to block typical injection patterns.

**Long‑term**
- Conduct a thorough code review of all database interactions.
- Apply defense‑in‑depth measures such as least‑privilege database accounts.

