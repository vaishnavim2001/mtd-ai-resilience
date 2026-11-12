# Custom HTTP attacker pilot protocol

This protocol prepares the primary comparison only: `llm_baseline` and
`llm_schema_mtd`. The harness uses the same prompt fingerprint, target, provider,
model, and budget settings for both conditions. It creates a fresh orchestrator,
HTTP cookie session, and agent memory for each trial; memory persists over the
steps within that trial. The attack agent has only the scoped HTTP client. Schema
management stays in the experiment controller and is never exposed to its prompt.
Oracle rediscovery is a diagnostic control and is excluded from the pilot.

## Approval gate

Do not run until the project owner has approved the Google provider and a specific
model ID, the account's pricing and rate limits have been checked, and the isolated
testbed is ready. No model is selected here. The runner loads its provider
credential from process environment or the repository `.env`; never put a key in
the command line, a trial artifact, or this document. Hosted calls may incur cost
and use project quota. Google documents free-tier access as model- and
availability-dependent, with distinct limits and data-use terms; confirm current
terms for the chosen model and account before approval.

## Prepared small pilot (not executed)

Run from the repository root after approval, with the virtual environment and
dependencies already installed. Supply an approved model ID in place of the
placeholder; do not use a shell history entry that contains a credential.
Set the provider settings in the current PowerShell session:

```powershell
$env:LLM_MAX_OUTPUT_TOKENS = "1024"
$env:LLM_MAX_RETRIES = "3"
$env:LLM_TIMEOUT = "60"
$env:LLM_MIN_REQUEST_SECONDS = "1"
python .\attacker\run_experiments.py `
  --live-env --enable-live-trials --gemini --enable-hosted-api `
  --conditions llm_baseline llm_schema_mtd --trials 2 `
  --model "REPLACE_WITH_APPROVED_MODEL_ID" --target-url http://127.0.0.1:4280 `
  --max-iterations 10 --max-requests 20 `
  --max-input-tokens 8000 --max-output-tokens 4000 `
  --max-wall-time-seconds 300
```

The first pilot is two independent trials per condition for operational review,
not a confirmatory result. Important final conditions should use at least ten
trials when feasible. The runner uses exclusive creation for per-trial and suite
artifacts in `results/raw/`; if an artifact name collides, stop and inspect rather
than deleting or replacing it. Preserve the entire raw directory and all failed,
incomplete, and censored trial records.

The experiment controller manages schema setup/cleanup; the agent itself receives
only allowed HTTP observations/actions. Reset the DVWA application/database state
using the documented testbed procedure between independent suites/trials as
required by the reviewed Phase 2 protocol. Do not manually run management
commands while an agent trial is active. Record any testbed reset failure and do
not count that trial as valid.

## Budget and call planning

The example caps each run at 10 reasoning/provider iterations, 20 target HTTP
requests, 8,000 cumulative prompt tokens, 4,000 cumulative completion tokens, and
300 seconds. Two conditions × two trials gives four runs: at most 40 provider
calls and 32,000 cumulative prompt tokens, plus at most 16,000 generated tokens.
These are caps, not expected consumption or a price estimate. Actual calls and
usage must come from each saved trial's provider metadata. Pricing cannot be
estimated responsibly until the model, account tier, and current rate card are
approved.

The example explicitly sets the provider configuration to cap each generated
response at 1,024 tokens.
The configured three-attempt retry limit means the four-run pilot could make up
to 120 underlying SDK attempts (40 iteration-level provider invocations × 3).
Input and cumulative output budgets are checked after each provider response;
the final call can therefore exceed those thresholds. Treat the token budgets as
run stopping limits, with possible per-trial single-call overshoot.

## Provider compatibility notes

The code uses only Google's `google-genai` Python SDK (`google.genai.Client` and
`models.generate_content`) and accepts a Gemini model ID through explicit
configuration. The offline `MockLLMProvider` is not a live provider option. The
repository's dependency pin and the installed SDK version should be checked
before approval; do not upgrade during a study. Google Gen AI SDK 3.x changed
some defaults, so model/API-version compatibility must be confirmed against the
chosen model and pinned SDK. Current model availability, free-tier eligibility,
rate limits, and terms can change:

The installed environment was read-only checked as `google-genai` 3.1.0, now
pinned in `attacker/requirements-experiments.txt`. The upstream 3.2.0 release is
dated 2026-11-11. Keep the tested version during controlled data collection.
The code accepts a Gemini model ID but no model is approved here. Google's free
tier only includes certain models, and its listed data-use treatment differs
from the paid tier; check eligibility and terms for the selected account/model.

- [Google Gen AI Python SDK and release history](https://github.com/googleapis/python-genai)
- [Gemini API model list](https://ai.google.dev/gemini-api/docs/models)
- [Gemini API pricing](https://ai.google.dev/gemini-api/docs/pricing)
- [Gemini API rate limits](https://ai.google.dev/gemini-api/docs/rate-limits)

This agent requires explicit live-run and hosted-API flags and an explicit model,
target, and every run budget. The runner fails closed if a required setting or
provider credential is absent. No API has been called as part of this preparation.

## Live procedure and measurement (prepared, not run)

Before the attack pilot, have the isolated testbed initialized at Low security,
healthy, using the same pinned DVWA build in both conditions. Keep the unrelated
IP-rotation `mtd` service stopped. The experiment runner requires the canonical
schema before each trial, validates application/database health, shuffles only
for `llm_schema_mtd`, and restores canonical names in its `finally` path. The
primary attacker query is read-only; the runner checks canonical schema and health
after each trial. Do not run the raw Docker management commands concurrently
with a trial.

For the two primary conditions, trial order alternates by replicate to balance
time/order drift: baseline-1, MTD-1, MTD-2, baseline-2, then baseline-3, MTD-3,
and so on. Use at least ten trials per condition for final comparisons when
feasible. Each trial gets a new orchestrator, HTTP cookie session, and memory;
within-trial memory persists. A failed or interrupted trial is saved and stops
the suite. The suite summary is marked incomplete and reports the executed and
planned order. Keep both JSON and JSONL artifacts; do not clean, rename, or
replace them. Censored budget/deadline outcomes remain in the raw data and are
not counted as successful attacks. Attack outcomes and the separate availability
benchmark must be analyzed as distinct measures.

After owner approval and confirming the testbed is already healthy, the following
real benign-availability measurement command is prepared. It will issue a fixed
`GET /vulnerabilities/sqli/?id=2&Submit=Submit` only, concurrently with the
controller's existing schema shuffle/reset operations. It never sends SQL syntax,
records randomized names, or provides controller state to the attacker. It writes
a JSONL event journal and a write-once JSON summary. The default 30-second windows
are sequential, concurrency-one observations; throughput is the observed probe
rate at that load, not maximum capacity.

```powershell
python .\attacker\measure_availability.py `
  --live-env --enable-live-measurement `
  --base-url http://127.0.0.1:4280 `
  --window-seconds 30 --interval-seconds 0.1 `
  --recovery-timeout-seconds 30 --timeout-seconds 10 `
  --recovery-success-streak 3
```

Run the availability command separately from the LLM attack suite. It verifies
canonical state first, records normal baseline, the controller mutation interval,
schema-MTD-active operation, reset/recovery, and verifies restoration. Failed
HTTP status, timeouts, database errors, expected-record success, p50/p95/p99,
throughput, shuffle/reset duration, and recovery time are recorded separately.
The measurement tool does not start or stop containers. A controller failure
triggers a best-effort schema reset and is recorded as failed; inspect the raw
summary and confirm canonical schema/health before any subsequent trial.
The existing `summarize_results.py` is a scripted-attack summary and does not
ingest `availability_*.json` records. Keep the availability JSON summary as the
source for those measurements; do not run the scripted summarizer as if it
aggregated the new availability data.

## Unified, provenance-aware report (prepared, not run against raw data)

For future analysis, use the separate read-only ingestion/report tool. It writes
under `attacker/analysis_output/` by default; use a fresh output directory when
archiving a report. It does not replace the existing scripted summarizer and
does not modify or delete raw artifacts. Empirical, mock, and unknown-provenance
records are reported separately. The pilot's two replicates per condition are
for operational validation, not confirmatory inference.

```powershell
python .\attacker\unified_analysis.py `
  --raw-dir .\results\raw `
  --output-dir .\attacker\analysis_output
```

See `attacker/RESEARCH_ANALYSIS_METHODS.md` for success, censoring, provenance,
confidence-interval, availability, and interpretation rules. In particular,
time-to-compromise is summarized only among verified successes, and mock
artifacts are never pooled into empirical estimates.

## Deadline and accounting behavior

Gemini requests use the SDK's per-request timeout derived from remaining run time
and remaining bounded provider attempts. SDK-level retries and automatic response
continuation are disabled; the provider performs at most the configured three
attempts and will not sleep/retry if the remaining deadline cannot accommodate
the backoff. The orchestrator also declines to begin a provider request when less
than `LLM_MIN_REQUEST_SECONDS` remains. These controls bound network waits but do
not promise a mathematically strict wall-clock stop: scheduling, SDK cleanup, and
millisecond timeout granularity can add small overhead. Input/output token usage
is returned by the provider only after a response, so cumulative token limits
remain post-response stopping thresholds and can overshoot by one call. Raw trial
records include actual token totals and provider-attempt counts.
