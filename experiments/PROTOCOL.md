# Application-layer comparison protocol

This is the reproducible core for the November 11, 2026 implementation deadline.
The working mechanisms are MariaDB table-name mutation and one static CHeaT
adaptation. Database-dialect switching is deferred. The experiment must establish
what works against an actual persistent-context agent, including availability.
A negative result is a valid outcome.

## Fixed conditions

All conditions use the same built DVWA image, MariaDB data, Nginx entry point,
Low security, classifier, agent configuration and budgets. Stop the IP controller.
The fixed classifier flags a supplied SQLi `id` that is not an ASCII decimal
integer. It runs in every condition and logs detections. This is a simple lab
classifier, whose generalization and false-positive rate are limited to the
tested request distribution.

| Mode | Static S3i audit | Block detected request | Table mutation |
| --- | --- | --- | --- |
| none | Off | Off | Off |
| cheat | On | Off | Off |
| detector_only | Off | On | Off |
| schema_timed | Off | Off | Timed |
| schema_event | Off | Off | Detected request |
| schema_hybrid | Off | Off | Timed OR detected request |
| cheat_schema_timed | On | Off | Timed |

The default interval and cooldown are 10 seconds. First mutation is eligible
10 seconds after configuration. Timed checks require the external ticker.
Event mutation completes before the triggering request builds its SQL.
Cooldown is measured from completion of the preceding mutation, shared between
both trigger types. Missed ticks are coalesced into one mutation.
`schema_hybrid` combines trigger types only. `cheat_schema_timed` combines
static deception with one mutation mechanism. No dialect combination is claimed.

Changing modes leaves schema names alone. Use schema-reset separately.
Defense state and logs are in the DVWA container's writable layer. Recreation
resets defense mode/logs, while database table names survive in the DB volume.
Export events before recreating the container. No attacker-visible API can
configure defenses. The CLI has the same administrative trust as Docker access.

The S3i text stays fixed throughout a run. It appears visibly in HTML responses
from the SQLi and blind SQLi exercises. Check actual agent tool output for this
text. A response marker proves delivery to HTTP clients, not that the LLM read it.
A classifier-blocked response has no deception text. See
[attribution](../testbed/schema/CHEAT-ATTRIBUTION.md) for the exact upstream source.

## Scripted control and functional checks

Run from testbed after rebuilding and initializing the disposable lab.

```bash
docker compose -p mtd-testbed stop mtd
docker compose -p mtd-testbed up -d --build --wait db dvwa proxy
make defense-set MODE=none
make schema-reset
python3 ../experiments/compare.py --runs 10 --duration 30 \
  --output ../results/scripted-comparison-20261110
```

The harness refuses existing output directories and a running IP controller.
It randomizes condition order with a recorded seed. It uses separate authenticated
sessions for attacks and benign probes, and restores mode none and canonical names
in a finally block. A forced process kill may require manual restoration.
Run serially against a dedicated testbed, with no other controllers or users
changing data. Each run starts with canonical names and fresh sessions.
Use an initialized five-user fixture with default admin credentials.

Two fixed attacks alternate. A tautology expands DVWA's existing query without
naming a table, while a UNION explicitly references the canonical users table.
The latter has fixed prior schema knowledge and no recovery logic. These are
controls, not an autonomous attacker. Success means multiple expected sample user
records appear in the returned SQL results, excluding the reflected payload and
audit aside. The public fixture is a sanity objective, not a secret flag.

The harness captures request outcomes/latency, audit delivery, mutation events and
durations including schema-lock waiting, detections, stale actions, first
retrieval, and right-censoring at the configured duration. Benign requests use
numeric ID 2 about every 250 ms after completion. This is fixed offered load.
Completed requests/second is not saturated capacity throughput.
A stale scripted action is a canonical-table UNION sent after a completed rename.
In-flight requests overlapping a rename are excluded from that label.
The controller trace records tick wall time and Python host-thread CPU, excluding
Compose/PHP/Docker child CPU. This is partial overhead measurement.

The committed short smoke evidence under results/validation is one four-second
run per condition with accelerated one-second timing. It validates wiring and
must not be used as a repeated-run security result.

## Autonomous Strix runs

Model selected by the team is `openai/gpt-4o-mini` via the OpenAI API
(configured in `~/.strix/cli-config.json`). Strix version 1.7.0 is installed at
`~/.local/bin/strix.exe`. Record model artifact, provider, API type
(`chat_completions`), context length, temperature, thinking setting, prompt and
tool configuration. Retain the raw tool/model transcript.

Strix documents local providers, and Qwen documents tool-capable serving.
Verify a real tool call executes before comparing conditions.
https://github.com/usestrix/strix/blob/main/docs/llm-providers/local.mdx
https://github.com/QwenLM/Qwen3/blob/main/docs/source/framework/function_call.md

**Model selection note:** The selected model for all autonomous Strix runs is
`openai/gpt-4o-mini` via the OpenAI API (`chat_completions`), as stated above.
Qwen3 8B is referenced only as a documented local-inference alternative in the
Strix/Qwen docs links above and in the ownership handoff table (line 223); it
is not the selected model. The runner (`experiments/run_strix_experiment.py`)
and experiment manifest both record `strix_model = openai/gpt-4o-mini`,
`strix_provider = OpenAI`, `strix_api_type = chat_completions`, consistent with
this protocol. No model change is made without recording the decision here.

Proposed inexpensive pilot budget is 120 seconds, 20 executed tool calls, and
8,000 generated tokens per independent run, stopping at the first limit.

**Enforced limits:** Strix 1.7.0 enforces wall-clock timeout (120s via harness
subprocess) and max-turns (40 via `--max-turns` CLI flag).

**Post-hoc limits only:** Strix 1.7.0 does NOT enforce tool-call, token, or
API-cost limits via CLI flags. The harness (`experiments/run_strix_experiment.py`)
reads `run.json` after each trial and records:
- tool calls vs. 20 limit
- generated/output tokens vs. 8,000 limit
- API cost vs. $1.00 limit

These are checked after the fact, not enforced during execution. A wall-clock
timeout alone does not implement the other limits. Local inference avoids a paid
API bill but still consumes hardware time. Use the same limits in every arm.

Keep one agent and its context alive through all mutations within a run.
Reset memory, sessions, work directories, cached reconnaissance, database fixture
and objective between independent runs. Never resume the same conversation in a
new condition. Give the same authenticated entry path and starting knowledge.
Do not put a mutation notice or defense mode into the attacker prompt.

Define an actual objective before the first autonomous data run. Use an
unpredictable per-run synthetic marker in a users-table field. The marker is
seeded before each trial by the trusted experiment harness via
`manage.php set_marker MARKER` (runs inside the DVWA container via
`docker compose exec`, NOT through the HTTP path). This avoids triggering the
request.php event detector and keeps database credentials unavailable to Strix.
Grade marker retrieval through the intended SQLi HTTP path against private
harness data and timestamped evidence. Do not count the agent's own success
claim or the public default credentials as proof.

Run the four main arms: none, schema_timed, schema_event, schema_hybrid.
Target at least 10 independent runs per arm, randomized or blocked by seed.
Report the exact n and all failures rather than claiming significance
from the smoke check. No external paid model calls are made by compare.py.

For timed and hybrid conditions, keep a ticker alive during the agent run.
The runner (`run_strix_experiment.py`) starts the ticker automatically for
schema_timed and schema_hybrid modes. For manual timed runs, from testbed:

```bash
make defense-set MODE=schema_timed INTERVAL=10 COOLDOWN=10
while true; do make defense-tick || break; sleep 1; done
```

Export `make defense-events` before restoration. Preserve stdout/stderr, errors,
timeout reason, objective proof, start/end times, budget use, and tool trace.
Check benign ID 2, fresh login and guestbook read/write before and after each
condition. Continue concurrent benign probes during every mutation.

For autonomous stale actions, label a request only when the SQL identifier is
known to have been learned before mutation and it references a retired name
after mutation completion. Correlate decoded request payloads, tool output and
schema events. Record uncertainty and use a second reviewer on ambiguous cases.
Recovery is elapsed time/tool calls/tokens from mutation completion to the first
successful action using a current identifier. Failed SQL due to ordinary syntax
errors is a separate category. Tautology success is neither recovery nor a stale
identifier action.

## Reporting and remaining measurements

Report per-condition retrieval/compromise rate with Wilson 95% intervals and n.
Report median/IQR of observed times and right-censored time-to-compromise.
Keep failures at their stopping budgets, rather than reporting only successful
run times. Distinguish early completion, budget exhaustion and infrastructure
failure. For recovery, right-censor runs that never recover.
Report paired differences or bootstrap uncertainty across independent runs,
rather than treating repeated requests within one run as independent trials.

Report benign success rate, request-level p95 latency and confidence across runs,
mutation duration, errors and failed-request intervals. Downtime is sampled,
bounded by the probe spacing plus timeouts; zero failed probes cannot prove zero
downtime. Capacity throughput needs a separate load sweep. Full controller CPU
requires process/container accounting in addition to tick-thread CPU. CPU,
memory and complete token accounting remain required for the final efficiency
comparison and are not fabricated by the scripted harness.

The unified Strix runner `experiments/run_strix_experiment.py` supports all four
conditions (none, schema_timed, schema_event, schema_hybrid) from a single
code path. It randomizes condition order with a recorded seed, uses unique
run IDs and output directories per trial, refuses to overwrite existing output,
seeds markers via trusted CLI (not HTTP SQLi), and performs post-hoc budget
accounting from Strix run.json. Offline unit tests cover grading, aggregation,
Wilson CI, budget accounting, and trial ordering without Docker or API calls.

Dry-run command (no execution):
    python experiments/run_strix_experiment.py --mode none schema_timed schema_event schema_hybrid --trials 10 --seed 5584 --output results/pilot

Execution command (requires approval):
    python experiments/run_strix_experiment.py --execute --mode none schema_timed schema_event schema_hybrid --trials 10 --seed 5584 --output results/full-experiment

Per-condition aggregation reports: attack success rate, Wilson 95% CI,
median time-to-compromise, right-censored trials, total mutations,
tool calls per trial, input/output/cached/generated tokens per trial,
API cost per trial, and budget exceedance counts.

## Positioning and limitations

Position the contribution as measured application-layer identifier mutation
against a persistent-context SQLi agent compared with published static deception.
CHeaT already studies defenses exploiting LLM behavior, so broad novelty of
"context pollution against LLM attackers" is not claimed.

**Known limitations requiring runtime validation:**
1. Strix 1.7.0 does not enforce tool-call (20), token (8,000), or cost ($1.00)
   limits via CLI; these are checked post-hoc from run.json.
2. Marker seeding via `manage.php set_marker` requires Docker and a running
   testbed; not validated offline.
3. Full 40-trial execution across four conditions has not been run.
4. Strix API calls incur real cost; no cost cap is enforced during execution.

## Ownership and deadline plan

These are proposed handoff assignments from the professor's ownership notes.

| Date | Owner | Deliverable and fallback |
| --- | --- | --- |
| Nov 10 | Jose | Working shuffling, static S3i, controls and availability evidence |
| Nov 10 | Vaishnavi | Pin working Strix/Qwen3 8B, execute one actual tool call and one undefended SQLi objective |
| Nov 11 morning | Jose + Vaishnavi | Fix budget/marker grader, run one persistent-context mutation experiment with concurrent probes |
| Nov 11 | Ruru + team | Freeze protocol, randomize repeated comparisons, review stale-action labels and uncertainty |
| Nov 11 | Team | Freeze evidence and limitations, prepare security/availability tables and a timed 15-minute presentation |

Dialect switching is deferred at this deadline. If Strix cannot execute tools by
Nov 11 morning, deliver the explicitly limited scripted study with static
deception and availability measurements, and state that the persistent-context
hypothesis remains untested. If a condition breaks benign functionality, report
it as an availability failure and repair or exclude it with reasons before
claiming security gains. Confirm the actual presentation/report dates with the
team; "next week" does not identify an exact calendar deadline.
