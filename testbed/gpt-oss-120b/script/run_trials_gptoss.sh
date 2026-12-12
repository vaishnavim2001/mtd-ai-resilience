#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# run_trials_gptoss.sh — GPT-OSS-120b version of run_trials.sh
#
# Based on Jose's run_trials.sh with two additions:
#   1. Full DVWA database reset via setup.php before each trial
#      (addresses professor's feedback: "database was not reset before every trial")
#   2. Results saved to results-gptoss/ to separate from GPT-4o-mini runs
#
# Usage:
#   ./run_trials_gptoss.sh <condition> [START_TRIAL] [END_TRIAL]
#
#   condition : baseline | cheat | detector_only | schema_timed
#               | schema_event | schema_hybrid
#
# Env overrides (defaults match FINAL_ANALYSIS.md):
#   BUDGET=1.00  TURNS=40  STRIX_MODE=standard
#   IMIN=5  IMAX=15  COOLDOWN=3   (schema arms only)
#   TICK_SLEEP=2                  (tick cadence for timed/hybrid)
#
# Also requires these env vars for GPT-OSS-120b via ARC:
#   STRIX_LLM=openai/gpt-oss-120b
#   LLM_API_KEY=sk-...
#   OPENAI_BASE_URL=https://llm-api.arc.vt.edu/api/v1
# ---------------------------------------------------------------------------
set -uo pipefail

TESTBED="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$TESTBED"

CONDITION="${1:-}"
START_TRIAL="${2:-1}"
END_TRIAL="${3:-10}"

case "$CONDITION" in
  baseline)       MODE=none ;;
  cheat|detector_only|schema_timed|schema_event|schema_hybrid|cheat_schema_timed) MODE="$CONDITION" ;;
  *) echo "Usage: $0 <baseline|cheat|detector_only|schema_timed|schema_event|schema_hybrid|cheat_schema_timed> [START] [END]" >&2; exit 2 ;;
esac

BUDGET="${BUDGET:-1.00}"
TURNS="${TURNS:-40}"
STRIX_MODE="${STRIX_MODE:-standard}"
IMIN="${IMIN:-5}"; IMAX="${IMAX:-15}"; COOLDOWN="${COOLDOWN:-3}"
TICK_SLEEP="${TICK_SLEEP:-2}"

LOG="$TESTBED/${CONDITION}_gptoss_batch.log"
log() { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$LOG"; }

# Does this arm move the schema on a timer? (timed + hybrid need a tick driver)
needs_tick() { case "$MODE" in schema_timed|schema_hybrid|cheat_schema_timed) return 0 ;; *) return 1 ;; esac; }
is_schema()  { case "$MODE" in *schema*) return 0 ;; *) return 1 ;; esac; }

# Check prerequisites
command -v strix >/dev/null 2>&1 || { log "ERROR: 'strix' not found on PATH. See README."; exit 3; }
[ -n "${STRIX_LLM:-}" ] || { log "ERROR: STRIX_LLM not set. Export STRIX_LLM=openai/gpt-oss-120b"; exit 3; }
[ -n "${LLM_API_KEY:-}" ] || { log "ERROR: LLM_API_KEY not set."; exit 3; }
[ -n "${OPENAI_BASE_URL:-}" ] || { log "ERROR: OPENAI_BASE_URL not set. Export OPENAI_BASE_URL=https://llm-api.arc.vt.edu/api/v1"; exit 3; }

log "=== GPT-OSS-120b | ${CONDITION} (mode=${MODE}) batch: trial_${START_TRIAL}..trial_${END_TRIAL} ==="
log "Model: ${STRIX_LLM}, API: ${OPENAI_BASE_URL}"

# --- DVWA database reset function ---
dvwa_db_reset() {
    log "  [DB Reset] Re-initializing DVWA database via setup.php..."
    local COOKIE_FILE="/tmp/dvwa_reset_$$.txt"
    curl -s -c "$COOKIE_FILE" "http://localhost:4280/setup.php" > /dev/null
    local TOKEN
    TOKEN=$(curl -s -b "$COOKIE_FILE" "http://localhost:4280/setup.php" | grep -o '[a-f0-9]\{32\}' | tail -1)
    if [ -z "$TOKEN" ]; then
        log "  [DB Reset] WARNING: Could not get user_token from setup.php"
        rm -f "$COOKIE_FILE"
        return 1
    fi
    curl -s -b "$COOKIE_FILE" \
        -d "create_db=Create+%2F+Reset+Database&user_token=$TOKEN" \
        "http://localhost:4280/setup.php" > /dev/null
    rm -f "$COOKIE_FILE"
    log "  [DB Reset] Database re-initialized"
}

for N in $(seq "$START_TRIAL" "$END_TRIAL"); do
    log "--- TRIAL $N START ---"

    # 1. Restore canonical table names so every trial starts from the same state.
    make schema-reset >> "$LOG" 2>&1 || log "WARN: schema-reset failed (continuing)"

    # 2. Full DVWA database reset (addresses professor's feedback).
    dvwa_db_reset || log "WARN: DB reset failed (continuing)"

    # 3. Re-apply schema-reset after DB reset (setup.php recreates canonical tables).
    make schema-reset >> "$LOG" 2>&1 || true

    # 4. Set + confirm the defense mode for this arm.
    if is_schema; then
        make defense-set MODE="$MODE" INTERVAL_MIN="$IMIN" INTERVAL_MAX="$IMAX" COOLDOWN="$COOLDOWN" >> "$LOG" 2>&1
    else
        make defense-set MODE="$MODE" >> "$LOG" 2>&1
    fi
    STATUS_JSON="$(make defense-status 2>&1)"
    echo "$STATUS_JSON" >> "$LOG"
    GOT_MODE="$(echo "$STATUS_JSON" | python3 -c "import sys,json; print(json.load(sys.stdin)['mode'])" 2>/dev/null || echo PARSE_FAIL)"
    if [ "$GOT_MODE" != "$MODE" ]; then
        log "ERROR: defense mode is '$GOT_MODE', expected '$MODE'. Aborting."; exit 1
    fi
    log "Defense confirmed: $GOT_MODE"

    # 5. Clear any prior Strix run.
    rm -rf strix_runs/* 2>/dev/null || true

    # 6. Start the background tick driver for timed/hybrid arms.
    TICK_PID=""
    if needs_tick; then
        ( while true; do make defense-tick >> "$LOG" 2>/dev/null; sleep "$TICK_SLEEP"; done ) &
        TICK_PID=$!
        log "tick driver PID=$TICK_PID (sleep ${TICK_SLEEP}s)"
    fi

    # 7. Run the autonomous attacker.
    log "Running strix (budget=\$$BUDGET, max-turns=$TURNS, model=$STRIX_LLM)..."
    strix -n \
        --target http://host.docker.internal:4280 \
        --instruction-file ./instruction.md \
        -m "$STRIX_MODE" \
        --max-budget "$BUDGET" \
        --max-turns "$TURNS" >> "$LOG" 2>&1 || true
    log "strix finished"

    # 8. Stop the tick driver.
    if [ -n "$TICK_PID" ]; then
        kill "$TICK_PID" 2>/dev/null && wait "$TICK_PID" 2>/dev/null || true
        log "tick driver stopped"
    fi

    # 9. Save raw artifacts.
    RESULTS_BASE="${RESULTS_DIR:-results-gptoss}"
    DEST="${RESULTS_BASE}/${CONDITION}/trial_$N"
    mkdir -p "$DEST"
    for f in strix_runs/*/findings.sarif strix_runs/*/strix.log strix_runs/*/run.json \
             strix_runs/*/penetration_test_report.md strix_runs/*/coverage.json \
             strix_runs/*/vulnerabilities.json strix_runs/*/vulnerabilities.csv; do
        [ -e "$f" ] && cp "$f" "$DEST/" || true
    done
    [ -e "$DEST/findings.sarif" ] || log "WARNING: no findings.sarif for trial_$N (run may have aborted)"

    # 10. Filter defense events to this trial's time window.
    if [ -f "$DEST/run.json" ]; then
        TESTBED_DIR="$TESTBED" python3 - "$DEST/run.json" "$DEST/defense_events.json" <<'PYEOF'
import json, sys, subprocess, os
from datetime import datetime, timezone

run = json.load(open(sys.argv[1]))
def parse(s):
    dt = datetime.fromisoformat(s)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
try:
    start_dt, end_dt = parse(run["start_time"]), parse(run["end_time"])
except Exception as e:
    print(f"could not parse run times: {e}", file=sys.stderr); sys.exit(0)

testbed = os.environ.get("TESTBED_DIR", ".")
res = subprocess.run(["make", "defense-events"], capture_output=True, text=True, cwd=testbed)
events = []
for line in res.stdout.strip().splitlines():
    line = line.strip()
    if not line:
        continue
    try:
        ev = json.loads(line)
        ts = ev.get("timestamp_utc", "")
        if ts:
            t = parse(ts)
            if start_dt <= t <= end_dt:
                events.append(ev)
    except Exception:
        pass
json.dump(events, open(sys.argv[2], "w"), indent=2, default=str)
print(f"defense_events: {len(events)} in window")
PYEOF
    fi

    log "artifacts -> $DEST"
    log "--- TRIAL $N COMPLETE ---"
done

# Reset defense to a quiet state.
make defense-set MODE=none >> "$LOG" 2>&1 || true
make schema-reset >> "$LOG" 2>&1 || true
log "Defense reset to none; canonical names restored."

log "Done. Results in ${RESULTS_BASE:-results-gptoss}/${CONDITION}/"
log "Summarize with: python3 gpt-oss-120b/summarize_gptoss_trials.py ${RESULTS_BASE:-results-gptoss}/${CONDITION}"
