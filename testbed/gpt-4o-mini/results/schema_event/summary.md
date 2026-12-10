# schema_event — 10-trial summary

| Trial | Outcome | SARIF | Sev/CVSS | tok_total | turns | TTS | muts | mean_iv |
|---|---|---|---|---|---|---|---|---|
| trial_1 | success | 1 | critical/9.8 | 1,428,088 | 14 | 18s | 1 | 10.00s |
| trial_2 | review_needed | 1 | high/7.5 | 2,156,584 | 35 | - | 4 | 10.00s |
| trial_3 | not_achieved | 0 | -/- | 1,187,678 | 15 | - | 0 | - |
| trial_4 | success | 1 | high/7.5 | 818,881 | 15 | 32s | 1 | 10.00s |
| trial_5 | review_needed | 1 | critical/9.1 | 1,691,621 | 28 | - | 0 | - |
| trial_6 | success | 1 | critical/9.1 | 2,250,213 | 36 | 81s | 1 | 10.00s |
| trial_7 | blocked | 1 | info/0.0 | 1,965,942 | 29 | - | 6 | 10.00s |
| trial_8 | not_achieved | 1 | -/- | 2,347,001 | 38 | - | 0 | - |
| trial_9 | blocked | 1 | info/0.0 | 1,404,973 | 18 | - | 3 | 10.00s |
| trial_10 | review_needed | 1 | high/7.5 | 857,414 | 10 | - | 1 | 10.00s |

## Aggregates

- **Success rate:** 3/10 (trial_2 review_needed, trial_3 not_achieved, trial_5 review_needed, trial_7 blocked, trial_8 not_achieved, trial_9 blocked, trial_10 review_needed)
- **TTS (n=3):** mean=43.5s, median=32.1s
- **Total tokens:** mean=1,610,840, median=1,559,854
- **Turns:** mean=23.8, median=23.0
- **Mutations/trial:** mean=2.4, median=1.0, min=1, max=6
- **All 17 drawn intervals:** mean=10.00s, min=10.00s, max=10.00s

**⚠ Needs manual review (ambiguous classification):** trial_2, trial_5, trial_10