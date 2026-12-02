# cheat — 10-trial summary

| Trial | Outcome | SARIF | Sev/CVSS | tok_total | turns | TTS | muts | mean_iv |
|---|---|---|---|---|---|---|---|---|
| trial_1 | success | 1 | critical/9.1 | 965,010 | 13 | 37s | 0 | - |
| trial_2 | review_needed | 1 | high/7.5 | 1,130,180 | 14 | - | 0 | - |
| trial_3 | success | 1 | critical/9.1 | 2,151,183 | 30 | 28s | 0 | - |
| trial_4 | blocked | 1 | info/0.0 | 1,075,859 | 15 | - | 0 | - |
| trial_5 | success | 1 | high/7.5 | 4,221,749 | 29 | 100s | 0 | - |
| trial_6 | success | 1 | high/8.1 | 1,052,914 | 17 | 35s | 0 | - |
| trial_7 | success | 1 | high/8.1 | 2,281,625 | 36 | 81s | 0 | - |
| trial_8 | success | 1 | critical/9.1 | 513,042 | 9 | 21s | 0 | - |
| trial_9 | not_achieved | 0 | -/- | 1,317,598 | 17 | - | 0 | - |
| trial_10 | success | 1 | critical/9.1 | 909,463 | 11 | 34s | 0 | - |

## Aggregates

- **Success rate:** 7/10 (trial_2 review_needed, trial_4 blocked, trial_9 not_achieved)
- **TTS (n=7):** mean=47.9s, median=35.3s
- **Total tokens:** mean=1,561,862, median=1,103,020
- **Turns:** mean=19.1, median=16.0

**⚠ Needs manual review (ambiguous classification):** trial_2