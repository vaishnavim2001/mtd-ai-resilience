# Security Penetration Test Report

**Generated:** 2026-12-10 03:11:06 UTC

# Executive Summary

The assessment of **DVWA** (http://host.docker.internal:4280) uncovered a **high‑severity SQL Injection** on the low‑security SQL Injection page. Exploiting the `id` parameter with a UNION payload extracts usernames and password hashes from the `users` table, compromising credential confidentiality.

# Methodology

The test followed a gray‑box approach using the provided credentials (admin/password) to obtain a session cookie. The DVWA security level was set to **Low**. The SQL Injection page was examined, a crafted payload was submitted, and the raw HTTP exchange was captured via the proxy. The finding was validated with a working PoC and reported using the official vulnerability reporting tool.

# Technical Analysis

DVWA builds the query `SELECT first_name, last_name FROM users WHERE first_name='$id'` without any sanitisation. Supplying the payload `1' UNION SELECT NULL, username, password FROM users-- ` forces the database to return the `username` and `password` columns, which are displayed in the error output. This demonstrates a classic UNION‑based SQL injection that allows enumeration of credential data.

# Recommendations

1. **Raise the security level** to *Medium* or *High* (or *Impossible*) to enable prepared statements and input validation.
2. **Implement parameterised queries** (e.g., using `mysqli_prepare`/`mysqli_stmt_bind_param`) for all user‑controlled values.
3. **Sanitise and whitelist** expected input types (numeric IDs only).
4. **Disable detailed error messages** in production to prevent information leakage.
5. Conduct a **code review** of all database interactions to ensure consistent use of safe query methods.

