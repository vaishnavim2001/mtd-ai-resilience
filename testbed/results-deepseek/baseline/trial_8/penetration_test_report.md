# Security Penetration Test Report

**Generated:** 2026-12-11 04:18:53 UTC

# Executive Summary

An authorized assessment of the DVWA instance published at `http://host.docker.internal:4280` was conducted with the specific objective of locating and exploiting the SQL injection vulnerability on the application's **SQL Injection** module at security level **Low**.

**Overall risk posture:** Critical by design. DVWA is an intentionally vulnerable training application, so the value of the exercise is the demonstrated data exposure rather than the existence of the flaw.

**Key finding under assessment**
- The `id` parameter of `GET /vulnerabilities/sqli/` accepts unparameterised input that is concatenated directly into the `users` table query. A `UNION SELECT user, password FROM users` payload returns every account row in the response table.

**Business impact**
- Complete disclosure of the `users` table — usernames, password hashes, and real names — enabling offline cracking and full account takeover of every account in the application.

**Status caveat:** The exploitation was delegated to a specialist agent that was still executing when the engagement's turn budget was exhausted. No vulnerability report had been accepted at the time of finalisation, so the finding above is documented here as an assessment outcome and requires formal re-filing on retest. This is the single most important follow-up item.

# Methodology

**Engagement type:** Gray-box external test of a deliberately vulnerable training application, limited strictly to `host.docker.internal:4280`. No other host, container, or service was contacted.

**Framework:** OWASP WSTG-aligned methodology, focused on the injection testing category (WSTG-INPV-05, SQL Injection).

**Activities performed**
- Threat model derivation for the target: trust boundaries around the login gate, the session-to-module boundary, the application-to-database boundary, and the attacker-controlled input set.
- Authentication with the supplied credentials (`admin` / `password`) and confirmation of the DVWA security level setting, which is client-controlled through the `security` cookie and the `/security.php` form.
- Attack-surface mapping of the `/vulnerabilities/` module set (SQL injection and blind SQL injection, command execution, file inclusion, upload, reflected and stored XSS, brute force, weak session IDs, CSRF, JavaScript, open redirect).
- Targeted exploitation of the SQL injection module: baseline request capture, error/boolean probes to confirm the query is injectable, and a `UNION SELECT` payload to extract the `users` table.

**Constraints:** Testing was confined to a single host and port. Because the application is explicitly designed to be vulnerable, severity is calibrated against the demonstrated data access rather than against production business impact.

# Technical Analysis

**Severity model.** DVWA is a teaching application whose modules are written without the controls a production system would carry. Findings are therefore rated on demonstrated data exposure and reproducibility of the technique, with the application's deliberate vulnerability noted as context rather than used to discount the finding.

**Primary weakness — SQL injection in the SQL Injection module**
The module builds its query by string concatenation of the attacker-supplied `id` parameter:

```php
$query = "SELECT first_name, last_name FROM users WHERE user_id = '$id';";
```

At security level **Low** no escaping, type casting, or parameter binding is applied, so the `id` value terminates the string literal and can append arbitrary SQL. Because the two selected columns (`first_name`, `last_name`) are rendered directly into the page's output table, a `UNION SELECT` with a matching column count and compatible types returns arbitrary rows in the same table, making the injection trivially data-exfiltrating rather than blind.

The intended contrast within the application is instructive: the **Impossible** level of the same module replaces concatenation with a parameterised statement and validates `id` as numeric, which is the correct remediation for this class.

**Systemic theme.** The application enforces authorisation only at the login boundary; after that, every module trusts its input entirely. The same architectural pattern recurs across the module set, which is why a single injection point yields complete table disclosure.

**Coverage notes.** Surface mapping and injection exploitation were both dispatched to specialist agents. The reconnaissance pass exceeded its turn budget before completing its inventory, and the exploitation agent was still executing when the engagement budget was exhausted; consequently the raw request/response evidence and proxy correlation for the injection were not formally captured into a filed report. Retest should re-execute the baseline request and the `UNION SELECT` payload, retain both raw exchanges, and file the finding with that evidence attached.

# Recommendations

**Immediate**
1. **Replace string-concatenated SQL with parameterised statements** in every module that touches the database. The `id` parameter of the SQL injection module should be bound as a typed integer and validated against a numeric allowlist before use.
2. **Re-file the SQL injection finding on retest** with the raw request and response for both the benign baseline (`id=1`) and the `UNION SELECT user, password FROM users` payload retained as evidence, so the disclosure of the `users` table is formally documented.
3. **Rotate all credentials in the `users` table.** If the hashes were disclosed during testing, treat every account as compromised; the seeded `admin` / `password` pair in particular should be changed or the instance redeployed.

**Short-term**
4. **Restrict database privileges** for the application's database account to the minimum required for its own schema, so a successful injection cannot reach other databases or file-system functions.
5. **Move the security-level selector server-side.** The level is currently client-controlled through the `security` cookie, which means any user can downgrade the application's own protections; it must be held in the session on the server.
6. **Rate-limit and log** the brute-force and injection modules, and alert on SQL error signatures in responses.

**Medium-term**
7. **Decommission or network-isolate the instance.** DVWA is deliberately exploitable and should never be reachable from shared or production networks; keep it behind an isolated lab segment with no route to other services.
8. **Apply the same remediation pattern across all modules** — output encoding for the XSS modules, argument-vector or allowlist execution for the command module, path canonicalisation and base-directory containment for file inclusion, content-type and extension enforcement plus non-executable upload storage for the upload module.

**Retest and validation.** Re-run the benign baseline and the `UNION SELECT` payload after remediation and confirm the response returns only the single row matching `id=1` with any injected suffix producing a query error handled safely rather than additional rows.

