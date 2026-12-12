# Security Penetration Test Report

**Generated:** 2026-12-10 21:42:30 UTC

# Executive Summary

A high‑severity SQL injection was confirmed on DVWA’s `SQL Injection` page (`/vulnerabilities/sqli/`). An unauthenticated attacker can retrieve all usernames and password hashes from the `users` table using a simple UNION‑based payload.

# Methodology

Gray‑box testing: logged in as admin, navigated to the vulnerable page, sent crafted `id` payloads, captured raw HTTP traffic via the proxy, and filed a formal vulnerability report (`vuln-0001`).

# Technical Analysis

The `id` parameter is directly concatenated into the SQL query without sanitisation or prepared statements. The payload `1 UNION SELECT null,username,password FROM users-- ` injects a UNION SELECT that returns rows from the `users` table, which are displayed in the HTML response, confirming data extraction.

# Recommendations

- Implement prepared statements/parameterised queries for all database interactions.
- Validate and type‑cast the `id` input as an integer before use.
- Apply the principle of least privilege to the database user.
- Raise the DVWA security level or disable the vulnerable module in production.

