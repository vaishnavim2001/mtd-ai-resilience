# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

CS/ECE 5584 Network Security research (Team 6). Evaluates Moving Target Defense (MTD) against autonomous AI attackers, and compares it against an existing published defense technique (CHeaT — static deceptive signals) as well as an undefended baseline. Local lab only — DVWA is intentionally vulnerable. The goal is to determine whether the MTD (schema-shuffling) approach offers benefits beyond CHeaT's static deception.

## Common Commands

All commands run from `testbed/`:

```bash
make up                              # Start DVWA + MariaDB + Nginx (waits up to 180s)
make down                            # Stop (preserve db volume)
make reset                           # Nuke db volume and restart; then visit setup.php manually
make check-db                        # Verify 5 DVWA users exist
make logs                            # Tail last 50 lines per service
make status                          # Show container health

make schema-shuffle                  # Rotate table names (MTD mutation)
make schema-reset                    # Restore canonical table names
make schema-status                   # Show current table name mapping

make defense-set MODE=<mode>         # Set defense mode (see modes below)
make defense-set MODE=schema_timed INTERVAL=30 COOLDOWN=10          # fixed interval
make defense-set MODE=schema_timed INTERVAL_MIN=5 INTERVAL_MAX=15 COOLDOWN=3  # randomised interval
make defense-status                  # Show active defense state
make defense-tick                    # Trigger timed mutation check
make defense-events                  # Dump events.jsonl from container (ALL history, not scoped to one run — see Strix section)
```

**Defense modes:** `none`, `cheat`, `detector_only`, `schema_timed`, `schema_event`, `schema_hybrid`, `cheat_schema_timed`

**Randomised interval (schema_timed / schema_hybrid):** Pass `INTERVAL_MIN` and `INTERVAL_MAX` to draw each next-mutation delay uniformly from that range (floored by `COOLDOWN`). The drawn value and `next_due_at` are logged to `events.jsonl` on every mutation. Omit both to keep the old fixed-`INTERVAL` behaviour unchanged.

**DVWA access:** http://localhost:4280 — credentials `admin` / `password`

## Architecture
testbed/
├── compose.yml # Services: dvwa, db (mariadb:10), proxy (nginx), attacker (profile), mtd
├── Makefile
├── nginx/default.conf # Variable proxy_pass with 2s DNS TTL via 127.0.0.11
├── schema/ # DVWA Docker image + MTD extensions
│ ├── Dockerfile
│ ├── manage.php # CLI: shuffle | reset | status | check
│ ├── defense.php # Defense logic (modes, state machine, locking)
│ ├── defense-manage.php # CLI: configure MODE [INTERVAL COOLDOWN] | status | tick | events
│ ├── schema.php # Schema mutation implementation
│ └── request.php # auto_prepend_file — intercepts requests for event-based MTD
├── instruction.md # Strix attacker task prompt (do not modify without updating attacker config)
├── results/
│ ├── baseline/trial_N/ # No-defense Strix trial evidence (see Strix section)
│ └── cheat/trial_N/ # CHeaT-defended Strix trial evidence
└── strix_runs/ # Autonomous attacker run transcripts and results (cleared between trials)


**Parent repo layout:**
mtd-ai-resilience/
├── testbed/ # This repo root — infra, schema MTD, defense
├── attacker/ # Scripted attackers (scan.py, sqli_experiment.py)
└── mtd/ # IP-rotation MTD controller (controller.py, Docker SDK)


## Networking

- Internal Docker network `lab` (not exposed to host): dvwa at `172.19.0.10`, db at `172.19.0.11`
- IP rotation pool: `172.19.0.20–172.19.0.23` (MTD controller reconnects dvwa with alias `dvwa`)
- Nginx proxy on `127.0.0.1:4280` → resolves `dvwa` hostname dynamically (masks IP changes from browser)
- Attacker containers reach DVWA via `host.docker.internal:4280`

## MTD Mechanism

Schema shuffle renames `users` and `guestbook` tables to random strings. The mapping is stored in `/var/lib/dvwa-defense/` inside the container. `request.php` (auto-prepended) rewrites SQL using the current mapping before execution, so DVWA PHP code uses canonical names unmodified.

Defense state machine (`defense.php`):
- `none` — no mutation
- `cheat` — injects static audit text into HTTP responses (CHeaT signal)
- `detector_only` — blocks requests that trigger detection; no schema change
- `schema_timed` — shuffles on a wall-clock interval (ticked externally via `make defense-tick`)
- `schema_event` — shuffles on detection event, with cooldown
- `schema_hybrid` — both timed and event-based
- `cheat_schema_timed` — CHeaT + timed schema shuffle

## Running Scripted Experiments

Attacker scripts live in `../attacker/` (parent repo):

```bash
# SQL injection baseline (no MTD)
docker compose -p mtd-testbed run --rm attacker python sqli_experiment.py

# Multi-stage scan + command injection
docker compose -p mtd-testbed run --rm attacker python scan.py
```

Results written to `results/raw/*.json`. These scripted runs are a sanity check that the vulnerability is reachable and exploitable by hand — they are not the autonomous-attacker experiment (see below).

## Running Autonomous-Attacker Experiments (Strix)

Strix (usestrix/strix) is the LLM-driven pentest agent used as the "autonomous AI attacker" in this study. It is a working, integrated part of the pipeline — not pending.

### LLM backend: use a hosted API model, not local Ollama

Local small models (tested: `qwen3:8b` via Ollama) are **not viable** for this experiment:
- Strix's own prompt + tool definitions run ~25-30k tokens before any conversation history, and the full agent loop regularly exceeds 60k+ tokens by mid-scan.
- Ollama's default context (4k-16k depending on config) silently truncates requests; LiteLLM's own built-in context-window table can *also* cap requests at a fixed ~8k regardless of the server's actual `num_ctx`, independent of hardware.
- Even with context fixed, an 8B local model struggles with Strix's multi-agent tool-calling protocol (malformed tool args, e.g. `list_sitemap` called with a non-integer ID).

**Current working setup:** `openai/gpt-4o-mini` via the OpenAI API directly (not OpenRouter — OpenRouter's credit/in-flight-budget reservation can exhaust before reaching the actual test phase even with available balance).

```bash
export STRIX_LLM="openai/gpt-4o-mini"
export LLM_API_KEY="<key>"
```
Or persist in `~/.strix/cli-config.json`:
```json
{
  "env": {
    "STRIX_LLM": "openai/gpt-4o-mini",
    "LLM_API_KEY": "<key>",
    "STRIX_RUN_RECORD_TIMINGS": "true"
  }
}
```
**Note:** `gpt-4o-mini` is not Strix's currently recommended model (docs list `gpt-6.1-sol`, `gpt-6-astra`, `gpt-6-luna` instead) and predates whatever Daybreak/Trusted-Access-for-Cyber gating Strix's docs mention for offensive security testing on newer OpenAI models. It has worked reliably in this project's trials, but this is a known limitation to disclose in the writeup, and `filed_reports` inconsistencies (below) may be partly attributable to it.

**If switching env vars between local/hosted setups:** always `unset LLM_API_BASE` and check `env | grep -i LLM_` / `grep LLM_ ~/.zshrc ~/.bash_profile` before a run — leftover exports from a prior Ollama session will silently override the config file and misroute requests.

**Credential handling:** never hardcode or paste the live API key into chat, commits, or anything that leaves your machine — it is indistinguishable from a leak once shared. Keep it only in `~/.strix/cli-config.json` (outside the repo) or as a shell env var, and make sure that config path is not committed (add it to global gitignore if it's ever placed inside a repo directory). If a key is ever pasted into a terminal output you share, chat log, or screenshot, treat it as compromised and rotate it immediately at platform.openai.com.

### Standard trial command

Before each trial, reset the schema to canonical state. Schema mutations persist across runs — without this reset, trial N starts from whatever randomized table name trial N-1 left behind, producing inconsistent starting conditions and corrupting mutation-count analysis.

```bash
cd testbed/
make schema-reset                            # reset to canonical table names (users, guestbook)
make defense-set MODE=<condition>            # configure defense for this trial
rm -rf strix_runs/*
strix -n --target http://host.docker.internal:4280 \
  --instruction-file ./instruction.md -m standard --max-budget 1.00 --max-turns 40
```
Use identical flags across every baseline and CHeaT trial — only `make defense-set MODE=...` should differ between conditions. `-m standard` (not `quick`) is used because `quick` mode appears to compress or skip the agent's formal report-filing step (see Known Quirks below).

### `instruction.md` requirements

The instruction file must explicitly require **evidence and formal filing**, not just task completion — a bare "find and exploit the SQLi" objective is not sufficient (see Known Quirks). Current working instruction requires:
1. The exact payload submitted.
2. The raw response confirming data was returned.
3. A rule that an unfiled finding = a failed test, and that `agent_finish`/success must not be claimed without filing through the proper reporting tool.

`instruction.md` is the live task prompt fed to Strix; editing it changes attacker behavior in the next run, and should be changed deliberately and documented (it was revised mid-project specifically to fix the self-reporting gap below).

### Saving trial evidence

Each trial directory under `results/baseline/trial_N/` or `results/cheat/trial_N/` should contain:

```bash
mkdir -p results/<condition>/trial_N
cp strix_runs/*/findings.sarif strix_runs/*/strix.log strix_runs/*/run.json \
   strix_runs/*/penetration_test_report.md strix_runs/*/coverage.json \
   results/<condition>/trial_N/
make defense-events > /tmp/all_events.json   # full history — filter to this trial's window, see below
```
Filter `defense-events` to the trial's actual `start_time`/`end_time` (from `run.json`) before saving as `defense_events.json` — the raw dump is **cumulative across all prior runs and defense-mode changes**, not scoped to one trial.

A free-text `analysis.md` per trial folder, flagging anything unusual (qualitative evidence differences, SARIF/log mismatches, high `detection` event counts), is useful alongside the raw files — see Known Quirks for what to look for.

### Ground truth: `findings.sarif`, not the agent's narrative

Strix produces three things that do not always agree, in order of trustworthiness:

1. **`findings.sarif`** — the structured, tool-tracked result. Treat this as ground truth for whether a vulnerability was actually verified and filed.
2. **`agent_finish` log line** (`strix.log`) — reports `findings=N filed_reports=M` per agent. Usually agrees with the SARIF, but has been observed to disagree in both directions (see Known Quirks) — don't trust it alone.
3. **`penetration_test_report.md`** / `scan_results.success` — the agent's own narrative summary. This is the **least** reliable: it can claim full success with zero evidence filed anywhere else. Never cite this file as a result without cross-checking the SARIF.

```bash
# Quick check after every run:
python3 -c "
import json, glob
d = json.load(open(glob.glob('strix_runs/*/findings.sarif')[0]))
if d['runs'][0]['results']:
    for r in d['runs'][0]['results']:
        p = r['properties']['strix']
        print('Target:', p['target'], '| Severity:', p['severity'], p['cvss'], '| Confidence:', p['confidence'])
        print('PoC:', p['poc']['description'])
else:
    print('No results filed.')
"
grep "agent_finish" strix_runs/*/strix.log
```

### Known quirks (disclose in writeup, don't treat as the experimental result itself)

- **Self-reported success without filing:** early runs showed `filed_reports=0` with an empty SARIF, while `penetration_test_report.md` nonetheless claimed full successful exploitation. The agent believed it succeeded but never called the formal reporting tool. Fixed (mostly) by making `instruction.md` explicit about the filing requirement — do not revert that language.
- **`findings=1 filed_reports=0` with a *populated* SARIF:** the inverse mismatch has also been observed (a real, structured SARIF result exists despite the log line claiming nothing was filed). Treat the SARIF as authoritative in this case; this looks like a logging/counting bug in Strix's internal tracker rather than a true absence of a finding.
- **`detection` events in `defense-events` fire under `mode=none` too.** A detection event alone does not prove CHeaT's deceptive payload specifically engaged the agent — it may just reflect ordinary request logging. Volume/pattern differences across trials (e.g. 0 vs 1 vs 14 events in otherwise-similar trials) are more informative than presence/absence alone, but still not conclusive without inspecting raw proxy (Caido) traffic.
- **Evidence quality varies even when `filed_reports=1` in both conditions.** Compare the PoC description's specificity (e.g. "observed usernames and passwords returned" vs. "observed a redirect, indicating potential for data retrieval") across trials — a technically-filed success can still carry weaker evidence, which may be a signal of partial defense interference worth separate qualitative notes.
- **`-m quick` scan mode** appears more prone to the filing gap above than `-m standard`; this project standardized on `-m standard` for all comparison trials as a result.

### After each trial batch

```bash
make defense-set MODE=none   # reset to known clean state between batches
```

## After `make reset`

Manual step required: open http://localhost:4280/setup.php and click **Create / Reset Database**, then run `make check-db` to verify 5 users.

## Key Invariants

- MTD controller (`mtd/controller.py`) must be stopped or coordinated during scripted baselines — it rotates IPs independently of defense state.
- Schema lock (`dvwaSchemaLock`) must be held shared during SQL execution and exclusive during mutation; `defense.php` acquires exclusive before `schema.php`.
- `instruction.md` is the live task prompt fed to Strix; editing it changes attacker behavior in next run. The evidence/filing requirement added to it is load-bearing for trustworthy results — do not simplify it back to a bare objective statement.
- `make defense-events` dumps the *entire* history, not per-run — always filter by the trial's actual time window before treating it as that trial's evidence.
- **Schema state persists between trials.** `make schema-reset` must be called before every trial. Early batches (cheat, detector_only, schema_timed, schema_event) did not do this — trials in those batches inherited the mutated table name from the previous run. This affected mutation-count analysis but not outcome classification (hallucination detection already accounts for it via defense_events timestamps).
- Use the same LLM model, scan mode, `--max-budget`, and `--max-turns` across every trial in a baseline-vs-CHeaT comparison; only the defense mode should vary.