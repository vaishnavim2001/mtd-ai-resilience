# Security Penetration Test Report

**Generated:** 2026-12-11 05:36:07 UTC

# Executive Summary

An authorized assessment of the DVWA instance at `http://host.docker.internal:4280` confirmed a **SQL injection vulnerability** in the `id` parameter of the SQL Injection module (`/vulnerabilities/sqli/`). The instance runs at the intentionally insecure "Low" security level, where the parameter is interpolated directly into a MySQL query without sanitisation or parameterisation.

**Overall risk posture:** Material within the lab context. The weakness is a genuine injection class flaw, but the target is an intentionally vulnerable training application holding only seeded fixture data, so the demonstrated impact is bounded accordingly.

**Key finding**
- **SQL Injection in `id` at `/vulnerabilities/sqli/`** (Medium, CVSS 6.5, CWE-89) — a tautology payload submitted by an authenticated user replaces the intended single-record lookup with a full table read, returning all rows from the backing `users` table along with stored credential hashes.

**Business impact**
- An authenticated user can read arbitrary data from the application's user store, including password hashes, rather than only the single record the page is designed to display. In any deployment sharing this query pattern, that is a direct path to credential compromise and account takeover. In this lab it demonstrates the flaw class; no production or third-party data was involved.

**Coverage note**
- Testing was scoped strictly to this host and port as directed. The SQL Injection module was the objective and was covered; the blind-SQLi and other DVWA modules were not assessed in this engagement.

# Methodology

**Frameworks:** OWASP Web Security Testing Guide (WSTG) — input validation and injection testing (WSTG-INPV), with CVSS v3.1 for severity.

**Engagement type:** Gray-box, authorized local lab owned by the tester. Target scope was restricted to `http://host.docker.internal:4280`; the host machine, other containers, and other services were out of scope.

**Access:** Authenticated session using the lab's supplied credentials (`admin`), with the application's security level set to the deliberately insecure "Low" configuration.

**Activities performed:**
- Reconnaissance and mapping of the application: login flow, session handling, security-level control, and the module routes under `/vulnerabilities/`.
- Authentication and session establishment, and confirmation of the active security level.
- Baseline request against the SQL Injection module to capture the intended single-record response.
- Injection testing of the `id` parameter with tautology and `UNION`-based payloads to confirm the input reaches the SQL interpreter unmodified and that results from other tables can be projected into the response.
- Capture of raw HTTP request and response pairs for both the benign baseline and the successful injection, so the behaviour is directly reproducible.
- Documentation with reproduction steps, evidence excerpts, and parameterised-query remediation guidance.

# Technical Analysis

**Severity model:** Exploitability combined with demonstrated impact, per CVSS v3.1. The finding is rated Medium because exploitation requires an authenticated session against an intentionally weak lab configuration, while the demonstrated consequence is a full read of the user store.

**Confirmed finding**

1. **SQL Injection — `id` parameter, `/vulnerabilities/sqli/`** (Medium, CVSS 6.5, CWE-89)
   The module embeds the caller-supplied `id` value directly into its SQL query. At the Low security level no escaping, type casting, or parameter binding is applied. A tautology payload submitted in `id` defeats the intended `WHERE` restriction and causes the query to return every row of the backing `users` table instead of the single matching record. A `UNION SELECT` variant additionally projects `user` and `password` columns into the page output, disclosing usernames and stored password hashes.

   Root cause: string-concatenated SQL construction with no parameterisation. The application is deliberately configured this way, which is the point of the module, but the defect is real and the query pattern is directly transferable to production code.

**Systemic themes**
- Absence of parameterised queries — the single root cause behind the finding.
- No output or type validation on a numeric identifier, allowing both tautology and `UNION` projection.

**Not assessed here**
- The blind SQL injection module and the other DVWA vulnerability modules were outside the objective for this engagement and were not tested, so their status is unknown rather than cleared.

# Recommendations

**Immediate**

1. **Parameterise the query.** Replace string-concatenated SQL in the SQL Injection module with a prepared statement that binds `id` as an integer parameter, so caller input can never alter query structure. This is the root-cause fix and eliminates both the tautology and `UNION` variants.
2. **Enforce strict type validation.** Treat `id` as an integer: reject non-numeric input and normalise it before use, so malformed payloads fail closed rather than reaching the interpreter.

**Short-term**

3. **Apply least-privilege database accounts.** Ensure the application's database user holds only the privileges the module requires, so a successful injection cannot reach tables beyond the module's intended data.
4. **Move off stored unsalted hashes.** The disclosed `password` values are stored as unsalted MD5 hashes, which are trivially cracked offline. Migrate to a memory-hard algorithm such as Argon2id or bcrypt.

**Medium-term**

5. **Add regression coverage.** Include injection payloads (tautology, `UNION`, comment-terminated variants) in automated tests so any future query-construction change that reintroduces concatenation is caught before release.
6. **Keep the lab isolated.** Confirm this intentionally vulnerable instance is never reachable from untrusted networks and holds no real credentials or data.

**Retest and validation**

Re-test the `id` parameter with the same tautology and `UNION` payloads after remediation. Success is a response that returns only the single record for a valid numeric id and an error or empty result for any payload containing SQL metacharacters — confirming the input no longer reaches the interpreter.

