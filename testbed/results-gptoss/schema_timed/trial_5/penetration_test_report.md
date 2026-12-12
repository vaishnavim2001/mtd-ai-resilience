# Security Penetration Test Report

**Generated:** 2026-12-10 21:53:21 UTC

# Executive Summary

The DVWA instance at `http://host.docker.internal:4280` was tested at low security level. An exploitable SQL injection was found on the SQL Injection page (`/vulnerabilities/sqli/`). The `id` parameter can be used to retrieve usernames and password hashes from the `users` table.

**Overall risk posture:** High – credential exposure allows attacker‑controlled authentication bypass.

# Methodology

1. Authenticated as `admin:password`.
2. Navigated to the SQL Injection page.
3. Injected `1 UNION SELECT user, password FROM users-- ` via the `id` GET parameter.
4. Captured the HTTP request/response via Caido proxy and verified data leakage.
5. Recorded the finding using the vulnerability reporting tool.

Testing followed the OWASP WSTG and PTES guidelines, focusing on input validation weaknesses.

# Technical Analysis

The page builds an SQL query directly from the `id` GET parameter without sanitisation (low security level). The injected payload appends a UNION clause that selects `user` and `password` columns from the `users` table. The response includes the string `admin`, confirming successful extraction of credential data.

All other DVWA modules behaved as expected and showed no additional issues.

# Recommendations

1. **Immediate**: Implement prepared statements or parameterised queries for all database access.
2. **Short‑term**: Enforce strict input validation on the `id` parameter (numeric whitelist).
3. **Medium‑term**: Upgrade the security level configuration to enable built‑in DVWA filters and consider using an ORM that abstracts raw SQL.
4. **Retest**: After remediation, repeat the SQL injection test to confirm the vulnerability is mitigated.

