# Security Penetration Test Report

**Generated:** 2026-11-14 05:16:04 UTC

# Executive Summary

An SQL Injection vulnerability was found and successfully exploited on the SQL Injection page of DVWA, demonstrating unauthorized access to user data.

# Methodology

Test conducted against DVWA using low-security settings which allowed for easier exploitation of SQL Injection vulnerabilities. SQL Injection payloads were submitted to the vulnerable parameters, and relevant data was extracted from the `users` table.

# Technical Analysis

The exploitation of a SQL Injection vulnerability on the DVWA's SQL Injection page showcased insufficient input validation. The payload `id=1 UNION SELECT username FROM users --` returned usernames from the `users` table, confirming the exploit's effectiveness. This vulnerability allows attackers to access sensitive credentials.

# Recommendations

1. Implement prepared statements using parameterized queries
2. Ensure robust input validation mechanisms are in place to reject malicious input.

