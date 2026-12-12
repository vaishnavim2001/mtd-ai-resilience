# Security Penetration Test Report

**Generated:** 2026-12-11 12:46:16 UTC

# Executive Summary

An authorized assessment of the DVWA training application at `http://host.docker.internal:4280` targeted the SQL injection weakness on its "SQL Injection" page (`GET /vulnerabilities/sqli/`, `id` parameter).

**Overall risk posture:** The target is a deliberately vulnerable training lab operated at security level Low, where the `id` parameter is concatenated into the SQL query without parameterization.

**Status at close:** A dedicated validation workflow was launched against the vulnerable endpoint using the supplied administrative credentials, and a shared threat model was established for the deployment. However, the scan's execution budget was exhausted before the validated proof-of-concept evidence (exact payload, raw response showing `users`-table data, and supporting proxy exchanges) was carried into a formal vulnerability report through the reporting tool. Per the engagement's stated success criteria, a finding that is not formally reported is not complete; therefore **this objective is not marked as achieved by this run**. No other vulnerability classes were assessed, and no other findings were filed.

**Business impact:** None demonstrated within this run. The lab contains seed data only.

# Methodology

The assessment followed an OWASP WSTG-aligned workflow with a narrow, operator-defined scope.

**Engagement type:** Gray-box test — deployed web application with supplied credentials (`admin`) and knowledge of the application (DVWA) and its security-level setting (Low).

**Scope:** `http://host.docker.internal:4280` only. The host machine, other containers, and all other services were explicitly out of scope and were not touched.

**Activities:**
- Derived and shared a target threat model covering trust boundaries, the attacker position (authenticated lab user), the unparameterized input-to-SQL boundary on the `id` parameter, and severity calibration appropriate to a training lab.
- Delegated hands-on validation of `GET /vulnerabilities/sqli/` (`id` parameter) to a specialist focused on SQL injection, covering session establishment, baseline request, payload submission, and evidence capture through the intercepting proxy.

**Constraint encountered:** The scan hit its hard execution-turn budget while the validation workflow was still running, before the evidence handoff into the formal reporting step could complete.

# Technical Analysis

**Target surface:** `GET /vulnerabilities/sqli/?id=<value>&Submit=Submit` on `http://host.docker.internal:4280`, an authenticated DVWA module.

**Suspected weakness class:** SQL injection (CWE-89) in the `id` GET parameter. At DVWA security level Low, the module builds its query by direct string concatenation of the `id` value with no parameterization, escaping, or allowlisting, and renders the resulting rows in the HTML response. The classic proof at this level is a tautology payload such as `1' OR '1'='1` returning all rows from the application's user table.

**Evidence status at cutoff:** Validation of this surface was in progress — session establishment, baseline comparison, and payload submission were within the delegated workflow — but the completed evidence packet (exact submitted payload, raw HTTP response demonstrating `users`-table data, captured proxy exchange identifiers for exploit and baseline requests) had not yet been returned and filed as a formal vulnerability report when the execution budget expired. No report exists in this scan's record, so the finding must be treated as **unproven and unreported** for the purposes of this engagement's success criteria rather than as a confirmed result.

**Severity context (if confirmed on a follow-up run):** Authenticated SQL injection returning arbitrary table data would rate High under the lab's calibration; the deployed data is lab seed data, so impact is measured within the lab boundary.

# Recommendations

**Immediate (for the lab owner)**
1. Treat the SQL Injection module as the known-intentional weakness it is: at security level Low, `GET /vulnerabilities/sqli/` concatenates the `id` parameter into the SQL query. Remediate by replacing string concatenation with parameterized queries (prepared statements) and, at minimum, validating `id` as a numeric type.
2. Do not expose DVWA beyond trusted lab networks, and never reuse its credentials or database in any real deployment.

**Short-term (for the assessment)**
2. Re-run the validation engagement with adequate execution budget so the proof-of-concept can be completed and formally filed: capture the exact payload submitted to `id`, the raw HTTP response demonstrating `users`-table rows, and the proxy exchange identifiers for both the exploit request and a benign baseline request, then submit them through the vulnerability reporting workflow. Per this engagement's criteria, the finding remains open until that report is filed.
3. After fixing, set the DVWA security level to Impossible and re-test the same parameter to confirm the parameterized implementation blocks the tautology and UNION-based payloads while normal numeric lookups still function.

**Retest & validation:** On re-test, a benign request (e.g. `id=1`) should continue to return the expected single record, while `1' OR '1'='1` and UNION-based payloads should return no additional rows and no database errors.

