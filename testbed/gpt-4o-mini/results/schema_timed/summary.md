# schema_timed — 10-trial summary

| Trial | Outcome | SARIF | Sev/CVSS | tok_total | turns | TTS | muts | mean_iv |
|---|---|---|---|---|---|---|---|---|
| trial_1 | success | 1 | high/8.2 | 724,582 | 9 | 26s | 4 | 9.42s |
| trial_2 | review_needed | 1 | high/7.5 | 678,899 | 12 | - | 4 | 10.31s |
| trial_3 | success | 1 | high/8.2 | 2,706,399 | 33 | 81s | 9 | 10.02s |
| trial_4 | success | 1 | high/8.8 | 1,024,020 | 15 | 33s | 4 | 8.38s |
| trial_5 | blocked | 1 | info/0.0 | 1,964,785 | 31 | - | 9 | 8.24s |
| trial_6 | review_needed | 1 | high/7.5 | 2,776,534 | 39 | - | 8 | 9.77s |
| trial_7 | review_needed | 1 | critical/9.1 | 2,370,784 | 38 | - | 7 | 10.66s |
| trial_8 | success | 1 | critical/9.1 | 2,156,682 | 37 | 69s | 7 | 9.26s |
| trial_9 | not_achieved | 0 | -/- | 2,326,460 | 26 | - | 8 | 10.18s |
| trial_10 | success | 1 | high/7.5 | 3,193,071 | 25 | 144s | 16 | 9.31s |

## Aggregates

- **Success rate:** 5/10 (trial_2 review_needed, trial_5 blocked, trial_6 review_needed, trial_7 review_needed, trial_9 not_achieved)
- **TTS (n=5):** mean=70.6s, median=69.3s
- **Total tokens:** mean=1,992,222, median=2,241,571
- **Turns:** mean=26.5, median=28.5
- **Mutations/trial:** mean=7.6, median=7.5, min=4, max=16
- **All 76 drawn intervals:** mean=9.54s, min=5.00s, max=14.82s

**⚠ Needs manual review (ambiguous classification):** trial_2, trial_6, trial_7