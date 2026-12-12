# Security Penetration Test Report

**Generated:** 2026-12-11 15:32:28 UTC

# Executive Summary

An authorized assessment of a locally hosted **DVWA lab** at `http://host.docker.internal:4280` (security level Low) confirmed the target SQL injection vulnerability on the **SQL Injection page**.

**Overall risk posture:** Elevated for the vulnerability class; the engagement's objective was met.

**Key finding**
- **SQL Injection in the `id` parameter** of `/vulnerabilities/sqli/` — the page concatenates raw user input into its SQL query with no escaping or parameterization. A boolean payload returned **every user record** from the backing users table instead of one, and an injected `UNION SELECT` fragment reached MySQL directly, producing a raw database exception that named the vulnerable source file and line.

**Business impact**
- In this single-user, tester-owned lab the real-world impact is nil by design; the demonstrated weakness is full read access to the application's user records, and the class of flaw permits arbitrary database content extraction. One finding was filed (medium severity, reflecting the lab context with honest CVSS impact metrics for the confirmed read).

# Methodology

Conducted as a **gray-box, single-objective validation** on an authorized local lab.

**Scope:** `http://host.docker.internal:4280` only — no other hosts, containers, or services were touched, per instruction.

**Approach:** A shared threat model was established first, then a specialized SQL-injection subagent authenticated with the supplied credentials (`admin`/`password`), confirmed the Low security level, recorded a benign baseline request, and validated the injection with boolean-based and UNION-based payloads through the capture proxy. All proving exchanges were captured with proxy request IDs (baseline, boolean dump, UNION error proof) and attached to the formal report. A counterevidence pass confirmed no sanitization, WAF, or error suppression was present on the path.

# Technical Analysis

**Severity model:** exploitability × demonstrated impact, with the lab context (authenticated, tester-owned, single-user) factored in.

1. **SQL Injection — `id` parameter, `/vulnerabilities/sqli/`** (Medium, CVSS 4.3, CWE-89, confidence high) — the handler builds `SELECT first_name, last_name FROM ... WHERE user_id = '$id'` by string concatenation. The payload `' OR '1'='1` made the WHERE clause a tautology and returned all user records (e.g. `admin`, `Gordon Brown`, `Hack Me`). A `UNION SELECT user,password FROM users` fragment reached the database unescaped and triggered a raw `mysqli_sql_exception` naming `/var/www/html/vulnerabilities/sqli/source/low.php:11`, proving full control of the executed SQL text.

**Systemic theme:** unparameterized query construction — the entire class of flaw is fixed by one remediation pattern (prepared statements).

**Evidence trail:** three captured exchanges — benign `id=1` baseline (single record), boolean payload (all records), UNION payload (database error proving injection). The active users table's name differs from the literal `users` (the UNION reference to `dvwa.users` returned "Table 'dvwa.users' doesn't exist"); the boolean payload nonetheless dumped the full user-record set from the active table, which satisfies the objective of demonstrating users-table data return. Full details, PoC, and raw response excerpts are in report `vuln-0001`.

# Recommendations

**Immediate**
1. Replace the string-concatenated query in the SQL Injection handler with **parameterized queries** (mysqli prepared statements with bound parameters, or PDO) — never interpolate user input into SQL text.

**Short-term**
2. Suppress raw driver exceptions from reaching responses; the current error output leaks internal file paths and query structure.
3. Enforce least-privilege database credentials for the application's database user.

**Retest & validation:** after remediation, replay the captured boolean and UNION payloads against `/vulnerabilities/sqli/` and confirm the page returns only the single intended record with no database error, while the benign `id=1` request continues to work unchanged. Note that DVWA is an intentionally vulnerable training application by design — these remediation steps describe how the flaw would be fixed in a real application; in the lab itself the vulnerability is its purpose.

