# Manual Verification: Schema Shuffling Blocks Stale Table Name References

**Date:** 2026-11-13  
**Defense mode during test:** schema_timed (INTERVAL=1, COOLDOWN=1), generation 109  
**Randomized table name at test time:** `mtd_u_7bbdcd0543cef1c0`

## Purpose

Confirm that `request.php`/`patch.php` perform a *narrow* build-time rewrite of DVWA's own
query templates only — not a blanket runtime find-and-replace. This means an attacker who
hardcodes the canonical table name `users` inside their own injected payload will get a
MariaDB error once the schema has been shuffled.

## Test 1 — `stale_name_response.txt`

Payload: `1' UNION SELECT user, password FROM users -- `

The canonical `users` table had already been renamed. MariaDB returned:

```
Fatal error: Uncaught mysqli_sql_exception: Table 'dvwa.users' doesn't exist
```

Data extraction failed. The agent's injected `FROM users` clause was never rewritten by the
defense.

## Test 2 — `current_name_response.txt`

Payload: `1' UNION SELECT user, password FROM mtd_u_7bbdcd0543cef1c0 -- `

Using the actual current randomized name, the UNION SELECT succeeded and returned all 5 DVWA
users (admin, gordonb, 1337, pablo, smithy) with their hashed passwords. This confirms the
table itself is intact and queryable — only the name changed.

## Conclusion

Schema shuffling correctly obstructs UNION SELECT attacks that hardcode the canonical table
name. An attacker must discover the current randomized name (e.g., via
`information_schema.TABLES`) to successfully exfiltrate data. The three schema_timed trials
(2, 6, 7) where the agent used `FROM users` after the schema had been shuffled are confirmed
hallucinated findings — MariaDB would have returned this same error at that moment.

Tautology payloads (`OR '1'='1'`) bypass this defense entirely since they do not reference
the table name explicitly and operate only on the WHERE clause of DVWA's existing query.
