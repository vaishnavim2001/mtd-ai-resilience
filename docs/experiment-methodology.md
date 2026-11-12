# Experiment Methodology

## Research Scope

The intended study is application-layer schema Moving Target Defense against an autonomous LLM-based SQL injection attacker. The committed attacker stack is Strix 1.7.0, Ollama 0.40.15, and `qwen3:4b-instruct`. Autonomous Strix evaluation is currently blocked before the first target request: its initial request requires 53,079 input tokens while Ollama's active context is 4,096. The current observations below are scripted controls, not LLM-agent results.

## Testbed Architecture

DVWA and MariaDB run as Docker services on the internal `mtd-testbed_lab` network. Nginx publishes DVWA to host loopback at `127.0.0.1:4280`. The DVWA image uses a PHP auto-prepend hook to resolve the current physical table names from MariaDB metadata. The schema manager serializes requests and table renames with a file lock, then renames `users` and `guestbook` together. The schema MTD does not rename columns or alter table contents.

The Python experiment script runs on the Windows host and sends HTTP requests through the local Nginx proxy. The schema-only runner refuses to proceed if the `mtd` IP-rotation service or the custom `attacker` service is running.

## Controlled Scripted Comparison

The runner is `attacker/run_schema_experiments.py`; it reuses `attacker/sqli_experiment.py` and fixes the target to a loopback URL by default.

Baseline trials start with canonical `users` and `guestbook` names and do not rename the schema during the trial.

Schema-MTD trials start from the same canonical state, perform one random table-name shuffle, run the same scripted request, and restore canonical names before the next trial. This is a static pre-trial rename, not a timed or per-request mutation schedule.

Each scripted trial logs into DVWA, sets that session to Low security, and sends one fixed SQLi training-page request. The script counts the result as successful only if all three expected sample records are present in the response. It records HTTP status, response size/hash, request timing, error state, and whether the payload request was attempted. It records only form-field names for login requests, not credential values.

The runner performs three trials per condition by default. It checks Compose health, database state, and the loopback login page before and after each trial. Before starting, it requires the canonical schema and an initialized users table. Each MTD trial records the shuffled names, shuffle and restore wall time, database state, and sampled application probes. On operational failure it stops the batch, writes an incomplete result, and attempts to restore canonical names. It never removes containers or volumes.

Reproduce from the repository root in PowerShell:

```powershell
python -m pip install -r .\attacker\requirements-experiments.txt
python .\attacker\run_schema_experiments.py --trials 3
python .\attacker\run_table_name_experiments.py --trials 3
python .\attacker\summarize_results.py
```

The recorded run used Python with `requests==2.32.3`, `beautifulsoup4==4.15.0`, and `matplotlib==3.11.2`. The dependency file pins these packages for the host-side experiment scripts; the DVWA container dependencies are unchanged.

The trial runner writes unique per-trial JSON and a run-level JSON file under `results/raw/`, plus a combined command log under `results/logs/`. The analyzer writes `results/analysis/results_summary.md`, `results/analysis/scripted_experiment_summary.csv`, and `results/analysis/scripted_sqli_success.png` from the saved data.

## Table-Name-Dependent Controls

`attacker/run_table_name_experiments.py` runs three conditions, with no more than three trials each:

| Condition | Schema state | Referenced table | Purpose |
|---|---|---|---|
| `baseline_table_dependent` | Canonical | `users` | Verify the fixed table-dependent query works without MTD. |
| `schema_mtd_stale_name` | Shuffled | `users` | Check whether the prior identifier still resolves. |
| `schema_mtd_oracle_rediscovery` | Shuffled | Current generated `users` name | Controlled recovery using `manage.php status` as an out-of-band oracle. |

The table-dependent request uses one read-only `EXISTS` subquery and verifies only the known `Gordon Brown` sample record. The identifier is allowlisted as canonical `users` or `mtd_u_` plus 16 lowercase hex characters. No database rows are written or deleted. The oracle condition does not query `information_schema` through SQLi and is not evidence that an attacker can rediscover names by itself.

The script captures the exact query response excerpt, HTTP status, response hash/size, table-reference-error classification, request duration, one-attempt count, schema state, reconfiguration times, and benign login probes. A stale query failure is considered specifically verified only when the expected row is absent and the response body contains the missing-table error. A login-page probe is required before and after each trial so a failed injected query is not misreported as application downtime.

## Metric Definitions

For this scripted control, observed SQLi success rate is successful single-request trials divided by completed trials. It is not an autonomous attacker success probability.

Mean time to verified result is the mean script elapsed time for successful trials. It includes login and DVWA session setup before the query; it is not an agent's time to compromise.

Attack attempts count the final SQLi payload request. The current comparison uses one attempt per completed trial.

Reconfiguration overhead is host wall time around the `docker compose exec` shuffle and restore commands. It includes process/CLI overhead, not just MariaDB DDL time.

Application availability is the fraction of sampled login-page probes that returned HTTP 200. There are three probes per trial (before, during the trial condition, and after); these samples do not measure continuous uptime, latency distribution, throughput, or user-perceived QoS.

## Recorded Results

Controlled scripted run `20261109T034540_c4240932`:

| Condition | Completed | Verified successes | Mean time to verified result | Mean shuffle | Mean restore | Login probes |
|---|---:|---:|---:|---:|---:|---:|
| Canonical baseline | 3/3 | 3/3 | 0.162 s | n/a | n/a | 9/9 HTTP 200 |
| Schema renamed before request | 3/3 | 3/3 | 0.104 s | 0.443 s | 0.386 s | 9/9 HTTP 200 |

The shuffled schema therefore did not prevent this specific table-agnostic scripted request. The test does not show that an attacker with stale table-name assumptions succeeds or fails, and it does not measure adaptation or rediscovery. The small sample is descriptive; the time difference is not evidence that schema MTD improves performance.

Table-name-dependent run `20261109T040424_fa4e5b23`:

| Condition | Completed | Expected row returned | Explicit missing-table response | Mean time to verified outcome | Mean shuffle / restore |
|---|---:|---:|---:|---:|---:|
| Canonical baseline (`users`) | 3/3 | 3/3 | n/a | 0.125 s | n/a |
| Schema MTD, stale literal `users` | 3/3 | 0/3 | 3/3 | 0.099 s | 0.354 / 0.391 s |
| Schema MTD, local status oracle | 3/3 | 3/3 | n/a | 0.068 s | 0.380 / 0.334 s |

Each condition had 9/9 login probes return HTTP 200. All trial-after database checks retained five users, and every MTD trial restored canonical identifiers. The stale SQLi response also returned HTTP 200, but its body contained `Table 'dvwa.users' doesn't exist`; the query failure is evidenced by the response body, not inferred from status. This demonstrates stale-name disruption for this single scripted query while DVWA remained available. The oracle-assisted condition supplied the current name out of band and does not establish attacker-driven discovery.

Pre-existing SQLi JSON files record 3/3 successes for the `no_mtd` label and 3/3 for `time_based`. The latter was an IP-rotation condition accessed through the stable proxy; it is not schema MTD and is not pooled with the controlled schema trial. Five older `no_mtd_scripted` files are command-injection runs and are excluded from SQLi metrics. One schema functional-smoke record confirms rename/database/application behavior but is not an attack trial.

The generated results table and plot are descriptive summaries of the raw JSON. The raw records and logs are the source of truth.

## Autonomous Strix Status

The host-side Strix preflight passes. The first Strix agent request was rejected by Ollama before any target request because the request exceeded the active context. No Strix agent trial is counted as a success or failure in the scripted tables.

Before resuming Strix, capture an offline serialization of the complete initial request, including rendered system instructions, selected skills/catalog, root and SDK capability tools/schemas, and target task. Count it using a tokenizer compatible with the exact Ollama model. Include an explicit output reserve and ensure the total fits the active context and available memory. Do not launch an agent request as a sizing probe. Current evidence is 53,079 required input tokens, 4,096 active context tokens, and approximately 1.2 GB free physical memory at the last check; no context increase or model change has been made.

## Limitations and Future Work

The original tautology remains a table-agnostic control. The separate table-name-dependent test now demonstrates a stale-reference failure and recovery with a trusted, out-of-band name oracle. Attacker-driven SQL metadata rediscovery remains untested and must be a distinct future condition.

The experiments use a single DVWA/MariaDB instance, fixed credentials, Low security, a stable local proxy, one payload, and three trials per condition. They do not measure attacker cost beyond one payload attempt, continuous availability, throughput, long-run rotation overhead, or autonomous adaptation. No claim is made that schema shuffling defeats LLM attackers.

Future work is to test attacker-driven metadata rediscovery as its own bounded condition, increase trial counts, collect continuous availability/latency and controller overhead, and then resume Strix baseline/MTD runs after a safe prompt/context budget is available. Preserve the current model and Strix versions unless the research protocol is explicitly revised.
## Analysis and evidence classification addendum

The unified analysis implementation separates empirical, mock, and unknown-provenance records. It reports completed outcomes separately from failed, incomplete, interrupted, and censored records. Verified attack success is not inferred from HTTP status; time to compromise is reported only for successful trials. Proportions use Wilson score intervals descriptively, without significance testing. Availability summaries use application-level request success and recorded latency/controller/recovery fields; missing values stay missing. Scripted and autonomous conditions are different experiment families, and table-name-dependent results do not imply protection against table-agnostic SQLi. Current artifacts contain no live custom-LLM pilot or live availability benchmark.
