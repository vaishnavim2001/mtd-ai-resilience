# Security Penetration Test Report

**Generated:** 2026-12-10 03:30:23 UTC

# Executive Summary

During the assessment of DVWA at `http://host.docker.internal:4280`, a critical SQL injection vulnerability was confirmed on the **SQL Injection** page (`/vulnerabilities/sqli/`). The `id` parameter is unsanitized, allowing an attacker to enumerate the entire `users` table and retrieve usernames and password hashes.

**Risk posture:** High – credential disclosure enables full account takeover.

**Key finding:** UNION‑based SQL injection returning user credentials.

# Methodology

The test followed the OWASP Web Security Testing Guide (WSTG) for injection:
1. Authenticated to DVWA as `admin`/`password`.
2. Set DVWA security level to **Low** via the security page.
3. Issued a crafted GET request to `/vulnerabilities/sqli/` with the payload `1' UNION SELECT user, password FROM users-- `.
4. Verified the response contained usernames and password hashes.
All steps were performed over HTTP through the proxy, and the raw request/response was captured as evidence.

# Technical Analysis

The vulnerable page builds a SQL query similar to:
```
SELECT first_name, last_name FROM users WHERE user_id = '$id'
```
The `id` parameter is directly interpolated without any escaping or prepared statements. By injecting `1' UNION SELECT user, password FROM users-- `, the original WHERE clause is terminated and a UNION query returns the `user` and `password` columns from the `users` table. DVWA then prints the result in `<pre>` blocks, exposing credentials.

**Evidence** – captured HTTP response shows multiple rows:
```
<pre>ID: 1' UNION SELECT user, password FROM users-- <br />First name: admin<br />Surname: admin</pre>
<pre>ID: 1' UNION SELECT user, password FROM users-- <br />First name: admin<br />Surname: 5f4dcc3b5aa765d61d8327deb882cf99</pre>
…
```

# Recommendations

**Immediate**
- Refactor all database access to use prepared statements / parameterized queries (e.g., PDO with bound parameters).
- Validate and whitelist numeric inputs before use in SQL queries.

**Short‑term**
- Deploy a web‑application firewall rule to block typical SQLi payload patterns.
- Enable output encoding for any data reflected back to the client.

**Long‑term**
- Raise the default security level of DVWA (or any production deployment) to **High/Impossible** and ensure proper input sanitisation throughout the codebase.
- Conduct regular code reviews focusing on input handling and database interactions.

**Verification**: Re‑run the same payload after remediation; the response should no longer contain database rows.

