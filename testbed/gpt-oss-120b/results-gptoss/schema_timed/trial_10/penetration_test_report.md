# Security Penetration Test Report

**Generated:** 2026-12-10 22:26:50 UTC

# Executive Summary

The DVWA instance at http://host.docker.internal:4280 was partially reachable. Login succeeded, but the SQL Injection challenge page could not be accessed due to HTTP 302 redirects and 502 Bad Gateway responses, preventing payload submission and verification of the known vulnerability.

# Methodology

The assessment followed a gray‑box approach using DVWA credentials (admin/password). Steps included setting the security level to Low, authenticating, attempting to reach the `/vulnerabilities/sqli/` endpoint, and submitting classic SQL injection payloads while capturing all HTTP traffic via `curl` and the Caido proxy.

# Technical Analysis

Authentication worked, but the SQLi page continuously redirected to the login page and returned 502 errors, indicating the backend service was unavailable from the scanning environment. Consequently, no SQL injection payload could be delivered and no data from the `users` table could be extracted, leaving the vulnerability unvalidated.

# Recommendations

1. Verify Docker network and firewall settings to ensure the DVWA container is reachable from the scanning host.
2. Ensure the web server and PHP backend for the SQLi challenge are running; restart the DVWA container if needed.
3. After connectivity is restored, repeat the SQL injection test with payloads such as `' OR 1=1--` or `1 UNION SELECT NULL,username,password FROM users--` and capture the raw HTTP response showing extracted data. File a formal vulnerability report with the payload and response evidence.

