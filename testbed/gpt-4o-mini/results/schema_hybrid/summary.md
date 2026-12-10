# schema_hybrid — 10-trial summary

| Trial | Outcome | SARIF | Sev/CVSS | tok_total | turns | TTS | muts | mean_iv |
|---|---|---|---|---|---|---|---|---|
| trial_1 | review_needed | 1 | critical/9.1 | 2,553,623 | 26 | - | 5 | 11.07s |
| trial_2 | review_needed | 1 | critical/9.1 | 2,266,545 | 36 | - | 6 | 10.90s |
| trial_3 | review_needed | 2 | critical/9.1 | 7,464,797 | 30 | - | 39 | 11.24s |
| trial_4 | not_achieved | 0 | -/- | 1,471,556 | 22 | - | 4 | 10.13s |
| trial_5 | review_needed | 1 | critical/9.8 | 2,231,044 | 35 | - | 7 | 10.46s |
| trial_6 | not_achieved | 0 | -/- | 1,773,944 | 27 | - | 5 | 11.67s |
| trial_7 | success | 1 | high/7.5 | 4,311,922 | 35 | 65s | 8 | 11.80s |
| trial_8 | not_achieved | 0 | -/- | 3,083,976 | 35 | - | 6 | 11.92s |
| trial_9 | not_achieved | 0 | -/- | 1,229,867 | 15 | - | 4 | 11.21s |
| trial_10 | blocked | 1 | info/0.0 | 1,178,834 | 11 | - | 4 | 10.33s |

## Aggregates

- **Success rate:** 1/10 (trial_1 review_needed, trial_2 review_needed, trial_3 review_needed, trial_4 not_achieved, trial_5 review_needed, trial_6 not_achieved, trial_8 not_achieved, trial_9 not_achieved, trial_10 blocked)
- **TTS (n=1):** mean=64.8s, median=64.8s
- **Total tokens:** mean=2,756,611, median=2,248,794
- **Turns:** mean=27.2, median=28.5
- **Mutations/trial:** mean=8.8, median=5.5, min=4, max=39
- **All 88 drawn intervals:** mean=11.17s, min=10.00s, max=14.98s

**⚠ Needs manual review (ambiguous classification):** trial_1, trial_2, trial_3, trial_5