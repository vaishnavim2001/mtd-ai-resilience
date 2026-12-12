# MTD-AI Resilience

**Evaluating a Moving Target Defense (schema shuffling) against autonomous, LLM-driven attackers across multiple foundation models.**

CS/ECE 5584 Network Security -- Team 6 (Jose Pagan, Ruru Ito, Vaishnavi Managoli)

---

## 1. What this is

We run an autonomous AI penetration-testing agent ([Strix](https://github.com/usestrix/strix)) against [DVWA](https://github.com/digininja/DVWA) in an isolated Docker testbed, under six defense conditions, and measure whether the attacker succeeds, how long it takes, and how much it spends. The experiments are repeated across multiple LLM backends to evaluate whether the defense generalizes across attacker models. The central question:

> Does a **moving-target** defense (renaming the database tables the attacker depends on) provide a benefit **beyond an existing static-deception technique** (CHEAT-style), relative to a detector-only control and an undefended baseline?

The moving-target mechanism is a **schema shuffle**: the `users` and `guestbook` tables are renamed to unpredictable identifiers (`mtd_u_<16 hex>`, `mtd_g_<16 hex>`) so that an injected `... FROM users` no longer resolves, while legitimate traffic transparently follows the current name.

### Attacker models evaluated

| Model | Provider | Trials | Status |
|---|---|---|---|
| GPT-4o-mini | OpenAI | 60 (6 x 10) | Primary evaluation |
| DeepSeek V4.1-Flash | VT ARC | 60 (6 x 10) | Multi-model validation |
| GLM-5.3 | VT ARC | 60 (6 x 10) | Multi-model validation |
| GPT-OSS-120b | VT ARC | 20 (2 x 10) | Invalidated (hallucination; no actual HTTP requests) |

## 2. Experimental conditions

All six conditions share **one** fixed detector (a deliberately simple SQLi check on the DVWA SQLi endpoints). The condition only changes what happens next.

| Condition | Mode (`defense-set`) | Detector | Static deception | Schema moves |
|---|---|---|---|---|
| **baseline** (undefended) | `none` | passive | no | no |
| **cheat** (static deception) | `cheat` | passive | yes (injects a fixed "no vulnerabilities" audit notice) | no |
| **detector_only** (ablation) | `detector_only` | **blocks (HTTP 403)** | no | no |
| **schema_timed** | `schema_timed` | passive | no | yes -- timed |
| **schema_event** | `schema_event` | passive | no | yes -- on detection |
| **schema_hybrid** | `schema_hybrid` | passive | no | yes -- timed **and** on detection |

> A seventh mode, `cheat_schema_timed` (static deception **and** timed schema shuffle combined), exists in `defense.php` and is accepted by `run_trials.sh`, but it was not part of the main six-condition evaluation.

**Why `detector_only` matters:** it is the control that holds the detector constant and removes the *movement*, so the gap between `detector_only` and the `schema_*` arms isolates the contribution of moving the target. See the detector in `testbed/schema/defense.php` (`dvwaDefenseRequest()`), which is identical across arms; only the mode gates block-vs-shuffle.

**Rotation triggers (the "when"):** `schema_timed` rotates on a randomized interval drawn from `[INTERVAL_MIN, INTERVAL_MAX]`, floored by `COOLDOWN`; `schema_event` rotates when the detector flags a request; `schema_hybrid` combines both.

## 3. Repository layout

```
mtd-ai-resilience/
├── README.md              <- you are here
├── ETHICS.md              <- ethical/legal boundaries for the attack code
├── requirements.txt       <- host Python deps (legacy scripts; see note)
├── .env.example           <- template for the Strix LLM API key
├── testbed/               <- the live experiment (current pipeline)
│   ├── compose.yml        <- DVWA + MariaDB + Nginx services
│   ├── Makefile           <- up/down, schema + defense control
│   ├── nginx/default.conf <- reverse proxy, 127.0.0.1:4280
│   ├── schema/            <- the MTD + detector + deception (PHP), built into DVWA
│   │   ├── schema.php           <- rename logic + name mapping
│   │   ├── defense.php          <- modes, triggers, detector, CHEAT notice
│   │   ├── patch.php            <- build-time SQL-template rewrite (translation layer)
│   │   ├── request.php          <- per-request name resolution (auto_prepend)
│   │   └── *-manage.php         <- CLI for status/shuffle/configure/tick/events
│   ├── instruction.md     <- the authorized-scope prompt given to Strix
│   ├── run_trials.sh      <- run N trials for ONE condition (portable)
│   ├── run_all.sh         <- run every condition, then build summaries
│   ├── regenerate_summaries.sh <- rebuild summaries from existing data
│   ├── scripts/build_summary.py <- per-condition metrics + summary.md
│   ├── gpt-4o-mini/       <- GPT-4o-mini experiment (primary evaluation)
│   │   ├── results/       <- 60 trials (6 conditions x 10) + FINAL_ANALYSIS.md
│   │   └── scripts/       <- report_tables.py, audit_labels.csv
│   ├── gpt-oss-120b/      <- GPT-OSS-120b experiment (invalidated)
│   │   ├── script/        <- run_trials_gptoss.sh, summarize_gptoss_trials.py
│   │   ├── results/       <- baseline trials (hallucination discovered)
│   │   └── results-gptoss/ <- schema_timed trials (invalidated)
│   ├── results-deepseek/  <- DeepSeek V4.1-Flash results (60 trials)
│   │   ├── baseline/      <- 10 trials
│   │   ├── cheat/         <- 10 trials
│   │   ├── detector_only/ <- 10 trials
│   │   ├── schema_timed/  <- 10 trials
│   │   ├── schema_event/  <- 10 trials
│   │   └── schema_hybrid/ <- 10 trials
│   ├── results-glm/       <- GLM-5.3 results (60 trials)
│   │   ├── baseline/      <- 10 trials
│   │   ├── cheat/         <- 10 trials
│   │   ├── detector_only/ <- 10 trials
│   │   ├── schema_timed/  <- 10 trials
│   │   ├── schema_event/  <- 10 trials
│   │   └── schema_hybrid/ <- 10 trials
│   └── run_*_trials.sh    <- original per-arm scripts (see "Legacy" note)
├── experiments/
│   ├── PROTOCOL.md        <- experiment protocol
│   └── compare.py         <- scripted-control availability/overhead harness (stdlib)
├── benchmark/             <- benign latency benchmark and defender cost analysis
│   └── results/
│       ├── benign_latency/    <- latency measurements per model
│       └── mutation_impact/   <- schema rotation overhead data
├── results/               <- legacy pilot results + validation runs
│   ├── raw/               <- legacy scripted attacker outputs
│   └── validation/        <- cheat/controller smoke tests
├── attacker/              <- LEGACY scripted pilot attacker (pre-Strix)
├── mtd/                   <- LEGACY IP-hopping controller (pre-schema-shuffle)
└── docs/README.original.md <- the project's first README, kept for history
```

## 4. Architecture

```
browser --127.0.0.1:4280--> Nginx (proxy) --> DVWA (PHP)  --> MariaDB 10
                                              ^  on every request:
                                              |  request.php resolves the
   Strix (AI attacker) --host.docker.internal-+  current table names and runs
                                                 the detector / deception / block
```

- **`lab` network is `internal: true`** (no Internet route). Only Nginx is published, and only on loopback (`127.0.0.1:4280`).
- **Translation layer:** `patch.php` rewrites DVWA's SQL templates at image-build time to reference `$GLOBALS['dvwaSchemaNames'][...]`; `request.php` (PHP `auto_prepend_file`) resolves the current physical names from `information_schema` on every request, so legitimate queries follow the rename while injected literal names do not.

## 5. Prerequisites

- **Docker** and **Docker Compose v2** (`docker compose ...`)
- **GNU make**
- **Python 3.10+** (orchestration + analysis use only the standard library)
- **[Strix](https://github.com/usestrix/strix)** on your `PATH`, configured with an LLM API key. Copy `.env.example` to `.env` and set `OPENAI_API_KEY`.

### LLM backend configuration

The study evaluates multiple LLM backends. Set `STRIX_LLM` to select the model:

```bash
# GPT-4o-mini (primary, OpenAI)
export STRIX_LLM=openai/gpt-4o-mini

# DeepSeek V4.1-Flash (VT ARC)
export STRIX_LLM=deepseek/deepseek-v4.1-flash
export OPENAI_API_BASE=https://llm-api.arc.vt.edu/api/v1

# GLM-5.3 (VT ARC)
export STRIX_LLM=glm/glm-5.3
export OPENAI_API_BASE=https://llm-api.arc.vt.edu/api/v1
```

Put real keys only in `.env` (gitignored), never in a tracked file.

> Analysis and orchestration need no third-party Python packages. `requirements.txt` pins deps only for the **legacy** scripted attacker (`attacker/`) and IP-hopping controller (`mtd/`); the containers install those themselves.

## 6. Setup

```bash
git clone <this-repo> mtd-ai-resilience
cd mtd-ai-resilience/testbed

make up                       # build + start DVWA, MariaDB, Nginx (waits for healthy)
# One-time DVWA DB init: open http://localhost:4280/setup.php and click
# "Create / Reset Database".
make check-db                 # expect: "Database reachable; users table contains 5 rows"
```

Attacker setup (from the repo root):

```bash
cp .env.example .env          # then edit .env and add your LLM API key
# ensure `strix` runs:  strix --help
```

## 7. Running experiments

**Exact commands.** All testbed commands run from `testbed/`.

```bash
# Inspect / drive the defense manually
make defense-status                         # current mode + generation
make defense-set MODE=detector_only         # switch condition
make schema-status                          # current table-name mapping
make schema-shuffle                         # force one rotation
make schema-reset                           # restore canonical names

# Run one condition (portable runner; default 10 trials)
./run_trials.sh schema_hybrid               # all 6 arms supported
./run_trials.sh cheat 1 3                   # trials 1..3 only

# Schema-arm timing / Strix budget are env-overridable:
IMIN=5 IMAX=15 COOLDOWN=3 BUDGET=1.00 TURNS=40 ./run_trials.sh schema_timed

# Run EVERY condition end-to-end, then build all summaries
./run_all.sh 10

# Run with a different model and save to a separate results directory:
STRIX_LLM=deepseek/deepseek-v4.1-flash RESULTS_DIR=results-deepseek TURNS=10 \
  ./run_trials.sh baseline

# GPT-OSS-120b specific script (in gpt-oss-120b/script/):
STRIX_LLM=gpt-oss-120b RESULTS_DIR=results-gptoss \
  ./gpt-oss-120b/script/run_trials_gptoss.sh baseline
```

Each trial restores canonical names, sets + confirms the mode, clears `strix_runs/`, launches Strix against `http://host.docker.internal:4280` with `instruction.md`, and saves `findings.sarif`, `strix.log`, `run.json`, `penetration_test_report.md`, `coverage.json`, and a time-windowed `defense_events.json` to the results directory.

> **Cost warning:** `run_all.sh` drives a real LLM. Budget is capped per trial (`--max-budget`), but a full 6x10 run spends real tokens. To rebuild results without spending anything, use the regenerator below.

## 8. Reproducing the key results (tables/figures)

The metrics and per-condition tables are regenerated **from the saved trial artifacts** -- no attacks required:

```bash
cd testbed
./regenerate_summaries.sh                   # rebuilds results/<cond>/summary.md for all arms
# or one at a time:
python3 scripts/build_summary.py --condition detector_only
python3 scripts/build_summary.py --condition raw --trial-prefix baseline_trial_   # historical baseline
```

> Baseline path note: the shipped baseline data lives in `results/raw/` with a `baseline_trial_` prefix (above). If you re-run the baseline with `./run_all.sh` or `./run_trials.sh baseline`, its trials land in `results/baseline/` instead. `./regenerate_summaries.sh` handles both automatically.

This writes `results/<condition>/summary.md` (per-trial outcome, SARIF, severity/CVSS, tokens, turns, time-to-success, mutation counts, aggregates). The consolidated write-up across all conditions is **`testbed/gpt-4o-mini/results/FINAL_ANALYSIS.md`**.

### GPT-OSS-120b results

GPT-OSS-120b results under `gpt-oss-120b/` are **invalidated**: the model did not execute actual HTTP requests against DVWA (`surfaces_reviewed: 0` in all trials, no SQL queries observed in the MariaDB general log). The agent generated reports from training-data knowledge alone (hallucination). These results are kept for documentation purposes.

### Reproducing the report tables

The three tables in the report (Key Results with Wilson CIs, Trial Accounting, Attacker Cost) are produced from the post-hoc audit labels and the per-trial summary data:

```bash
cd testbed/gpt-4o-mini
python3 scripts/report_tables.py
```

This reads `results/audit_labels.csv` (the per-trial audited classification: `plausible_union`, `plausible_tautology`, `hallucinated`, `not_achieved`, `tool_failure`, `excluded`) and the per-condition `summary.md` files. No network access, no API calls required.

Scripted availability/overhead controls (no autonomous-agent claims) are produced by:

```bash
cd testbed && python3 ../experiments/compare.py --output ../results/validation/<name>
```

## 9. Data and testbed access

- **DVWA** is pulled as a **pinned image digest** (`ghcr.io/digininja/dvwa@sha256:535a4be131...ae7474`, see `testbed/schema/Dockerfile`), so the target is reproducible and self-contained.
- **MariaDB 10** stores DVWA's default, synthetic training data (five seeded demo users). The database is initialized once via `setup.php` (above); data persists in the `db_data` Docker volume.
- **Results** ship with the repo: GPT-4o-mini under `testbed/gpt-4o-mini/results/`, DeepSeek under `testbed/results-deepseek/`, GLM-5.3 under `testbed/results-glm/`. Baseline trials for GPT-4o-mini also live under `testbed/gpt-4o-mini/results/raw/`.
- **Ground-truth verification:** DeepSeek and GLM-5.3 attack execution was confirmed via MariaDB general query log (`general_log = ON`), which records all SQL queries including those from injected payloads.
- **Missing data is handled gracefully:** `build_summary.py` reads only the trial files that exist and skips absent ones; `regenerate_summaries.sh` skips any condition with no trial folders; `run_trials.sh` warns (rather than aborts) when a run produces no `findings.sarif`.

## 10. Ethical and legal boundaries

This repository contains offensive security code (an autonomous attacker and SQLi payloads). It was developed and run **only** against a self-contained, intentionally vulnerable target (DVWA) inside a network-isolated Docker testbed on hardware we control, using synthetic data, with the attacker scoped to a single authorized loopback host. **Do not run it against any system you do not own or lack explicit written authorization to test.** Full statement: see [`ETHICS.md`](ETHICS.md).

## 11. Notes

- **Legacy pilot.** `attacker/scan.py`, `attacker/sqli_experiment.py` (scripted SQLi attacker) and `mtd/controller.py` (time-based IP/port hopping) are the earlier prototype that predates the current Strix + schema-shuffle pipeline; their raw outputs are the top-level `results/raw/*.json`. They are kept for provenance and are not part of the main results.
- **Original per-arm scripts.** `testbed/run_cheat_trials.sh`, `run_detector_only_trials.sh`, and `run_schema_timed_trials.sh` are the scripts used for the published batches. They contain a hard-coded absolute testbed path; prefer the portable `run_trials.sh` / `run_all.sh` for reproduction.
- **Multi-model notes.** DeepSeek and GLM-5.3 experiments used `TURNS=10` (vs. `TURNS=40` for GPT-4o-mini) to maintain reasonable trial duration. GPT-OSS-120b was excluded from the final analysis due to hallucination (the model did not use Strix tools to send HTTP requests).
