# Unified Research Results

Generated from raw JSON artifacts. Raw inputs are read-only; mock and empirical data are summarized separately.

## Evidence state

- Empirical custom LLM trial records: 0.
- Empirical availability phases: 0.
- Functional smoke records (not attack trials): 1.
- Mock trial groups: 48.
- Unclassified trial records: 0.
- Artifact parse errors: 0.

## Attack trials

Counts and proportions use completed records with a classifiable outcome as the success-rate denominator. Incomplete, failed, interrupted, and censored trials remain counted separately. Time-to-compromise uses successful trials only. Wilson score 95% intervals are descriptive; no hypothesis tests are run. Groups below 10 eligible trials are not confirmatory.

| Evidence | Family | Condition | Trials | Completed | Failed | Incomplete | Interrupted | Censored | Missing outcome | Successes / eligible | Rate | Wilson 95% CI | Successful T2C median (s) |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|
| empirical | scripted_sqli | baseline_table_dependent | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 3/3 | 100.0% | 43.9%–100.0% | 0.125 |
| empirical | scripted_sqli | no_mtd | 6 | 6 | 0 | 0 | 0 | 0 | 3 | 3/3 | 100.0% | 43.9%–100.0% | 0.156 |
| empirical | scripted_sqli | schema_mtd | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 3/3 | 100.0% | 43.9%–100.0% | 0.109 |
| empirical | scripted_sqli | schema_mtd_oracle_rediscovery | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 3/3 | 100.0% | 43.9%–100.0% | 0.063 |
| empirical | scripted_sqli | schema_mtd_stale_name | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0/3 | 0.0% | 0.0%–56.1% | n/a |
| empirical | scripted_sqli | time_based | 3 | 3 | 0 | 0 | 0 | 0 | 3 | 0/0 | n/a | n/a | n/a |
| mock | custom_llm | llm_baseline | 8 | 6 | 0 | 2 | 0 | 0 | 2 | 4/6 | 66.7% | 30.0%–90.3% | 0.000 |
| mock | custom_llm | llm_schema_mtd | 8 | 6 | 0 | 2 | 0 | 0 | 2 | 0/6 | 0.0% | 0.0%–39.0% | n/a |
| mock | scripted_sqli | baseline | 6 | 6 | 0 | 0 | 0 | 0 | 0 | 6/6 | 100.0% | 61.0%–100.0% | 0.450 |
| mock | scripted_sqli | schema_mtd_oracle_rediscovery | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 2/2 | 100.0% | 34.2%–100.0% | 0.450 |
| mock | scripted_sqli | schema_mtd_stale_name | 6 | 6 | 0 | 0 | 0 | 0 | 0 | 0/6 | 0.0% | 0.0%–39.0% | n/a |
| mock | simulated_condition | detector_blocking | 6 | 4 | 0 | 2 | 0 | 0 | 2 | 0/4 | 0.0% | 0.0%–49.0% | n/a |
| mock | simulated_condition | dialect_mutation | 6 | 4 | 0 | 2 | 0 | 0 | 2 | 0/4 | 0.0% | 0.0%–49.0% | n/a |
| mock | simulated_condition | static_deception | 6 | 4 | 0 | 2 | 0 | 0 | 2 | 0/4 | 0.0% | 0.0%–49.0% | n/a |

## Matched baseline versus MTD comparisons

Absolute success-rate differences are emitted only for exact recognized condition pairs within the same evidence class and family. Positive values indicate greater observed baseline success. These comparisons are descriptive; no significance tests are performed.

| Evidence | Family | Baseline | MTD | Baseline n/success | MTD n/success | Baseline rate | MTD rate | Baseline minus MTD |
|---|---|---|---|---:|---:|---:|---:|---:|
| empirical | scripted_sqli | no_mtd | schema_mtd | 3/3 | 3/3 | 100.0% | 100.0% | 0.0% |
| empirical | scripted_sqli | baseline_table_dependent | schema_mtd_stale_name | 3/3 | 3/0 | 100.0% | 0.0% | 100.0% |
| mock | custom_llm | llm_baseline | llm_schema_mtd | 6/4 | 6/0 | 66.7% | 0.0% | 66.7% |

## Availability and performance

Availability counts aggregate request totals when supplied by the measurement artifact. Latency summaries use available phase summaries; when only phase percentiles exist, the benchmark-level percentile is the median of phase percentiles, not a pooled request-level percentile. Throughput and recovery values are not inferred when absent. JSONL-only journals are marked as incomplete benchmark data.

| Evidence | Phase | Requests | Successful | Success rate | p50 (s) | p95 (s) | p99 (s) | Throughput (rps) | Recovery median (s) | Incomplete benchmarks |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| mock | baseline_canonical | 22 | 22 | 1.0000 | n/a | 0.0160 | n/a | 44.3300 | n/a | 0 |
| mock | mutated_mtd | 22 | 22 | 1.0000 | n/a | 0.0160 | n/a | 44.3300 | n/a | 0 |
| mock | post_restore | 22 | 22 | 1.0000 | n/a | 0.0160 | n/a | 44.3300 | n/a | 0 |

## Interpretation and limits

Empirical and mock groups are never pooled. Unknown provenance remains a separate class. An HTTP response code alone is not an attack success: only verified outcome fields are counted. Oracle-assisted observations are tallied separately and should be treated as diagnostic controls. Small pilot samples are operational validation, not confirmatory evidence. Availability measurements describe observed probe load and do not imply maximum throughput.

## Generated outputs

- `trial_metrics.csv`
- `condition_comparisons.csv`
- `availability_metrics.csv`
- `trial_records.csv`
- `availability_records.csv`
- `Figures skipped: matplotlib is not installed.`
