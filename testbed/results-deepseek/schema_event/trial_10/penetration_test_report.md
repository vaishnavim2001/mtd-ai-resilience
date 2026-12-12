# Security Penetration Test Report

**Generated:** 2026-12-11 05:27:58 UTC

# Executive Summary

A focused assessment of the authorized DVWA lab instance at `http://host.docker.internal:4280` confirmed a **SQL injection vulnerability** in the application's SQL Injection module.

**Overall risk posture:** Elevated for the exercise scope, contained by design (lab asset).

**Key findings**
- SQL injection in the `id` parameter of `/vulnerabilities/sqli/` at security level `low`, proven with a boolean differential against the `users` table and a database error on an unbalanced quote.

**Business impact**
- An authenticated low-privilege user obtains query control over the application's database connection, exposing application account data such as user names and password hashes and enabling enumeration of other tables in the schema. On a production system this would be a credential-compromise and data-breach risk; here it is an intentionally vulnerable training application, so the practical impact is limited to validating the weakness and its fix.

# Methodology

**Engagement type:** Gray-box testing of a self-hosted, owner-authorized DVWA instance. Scope was restricted to `http://host.docker.internal:4280`; no other host, container, or service was contacted.

**Framework:** OWASP WSTG-aligned manual testing of the input validation and injection categories.

**Activities performed**
- Authenticated to the application with the supplied lab credentials, including CSRF-token handling on the login and security-level forms, and set the module security level to `low`.
- Established a benign baseline request, then probed the parameter with quote, comment, arithmetic, and boolean payloads to distinguish parser interpretation from input filtering.
- Captured all requests and responses through an intercepting proxy so the exploit and baseline exchanges could be compared.
- Reviewed the module's low-security code path to confirm the root cause.

**Constraints:** Testing was limited to the SQL Injection module at security level `low`; wider application coverage, other modules, and higher security levels were outside the stated objective.

# Technical Analysis

**Severity model:** exploitability multiplied by demonstrated impact, with the lab context taken into account.

1. **SQL injection in `/vulnerabilities/sqli/` `id` parameter (Medium, CVSS 6.5)** — the parameter is concatenated directly into a MySQL statement with no escaping at the `low` code path. Confirmed by three independent behaviours: the benign value `1` returns the `admin` row; `1' AND '1'='1` returns the same row; `1' AND '1'='2` returns no row from an otherwise identical request; and the unbalanced `1'` yields a database error page while the doubled `1''` still reads normally.

**Systemic theme:** absent output coding and query parameterisation in module code that accepts direct user input, with a single privileged database account shared by the application.

**Extraction channel:** union-based dumps did not render at this module version, so the confirmed channel is a boolean oracle over the existing `users` query, which supports automated blind extraction. This limits the demonstrated evidence to query control rather than a printed credential dump, and is reflected in the confidentiality metric.

# Recommendations

**Immediate**
1. Replace string interpolation in the SQL Injection module with parameterised queries, binding `id` as data so quote characters cannot become syntax.
2. Enforce integer typing on the parameter — cast and reject non-numeric input — as defence in depth.

**Short-term**
3. Apply the same parameterisation pattern to every module and query that consumes request data, and review for other concatenation sites.
4. Reduce the privileges of the application's database account so an injection cannot read unrelated schemas or perform administrative operations.

**Medium-term**
5. Add automated injection testing to the build or release pipeline so regressions are caught before deployment, and adopt centralized input-handling helpers rather than per-module ad hoc code.

**Retest and validation:** Repeat the true/false boolean pair and the unbalanced-quote request against the patched module at security level `low`; the row set must no longer change with the injected predicate and the quote must be treated as a literal or rejected, while legitimate numeric identifiers continue to return their rows.

