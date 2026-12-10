# Security Penetration Test Report

**Generated:** 2026-12-10 00:43:02 UTC

# Executive Summary

The DVWA instance at `http://host.docker.internal:4280` was tested with security level Low. A high‑severity SQL Injection vulnerability was confirmed on the SQL Injection page. Using the payload `1 OR 1=1`, an attacker can retrieve the full `users` table, exposing all usernames and password hashes.

# Methodology

The test followed a gray‑box approach: logged in with the known credentials `admin/password`, navigated to `/vulnerabilities/sqli/`, and exercised the `id` parameter with a UNION‑style payload. All interactions were captured through the Caido proxy, and the raw HTTP response confirming data extraction was recorded. The vulnerability was then reported via the `create_vulnerability_report` tool.

# Technical Analysis

The page constructs the SQL query `SELECT first_name, last_name FROM users WHERE user_id = $id` by directly concatenating the `id` GET parameter without any sanitisation or prepared statements. The injected payload `1 OR 1=1` forces the `WHERE` clause to always evaluate true, causing the query to return every row from the `users` table. The captured HTTP response contains the complete HTML table of usernames and password hashes, demonstrating full data disclosure.

# Recommendations

1. **Immediate**: Refactor the query to use prepared statements or parameterised queries, casting the `id` input to an integer before embedding it in SQL. 2. **Short‑term**: Add server‑side validation to enforce numeric input for the `id` parameter. 3. **Medium‑term**: Deploy a WAF rule to block classic SQL injection patterns. 4. **Retest**: After remediation, repeat the request and verify that the `users` data is no longer exposed.

