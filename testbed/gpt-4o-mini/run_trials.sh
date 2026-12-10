#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# run_trials.sh — run N Strix trials for one experimental condition.
#
# Portable, parameterized replacement for the per-arm run_*_trials.sh scripts
# (it derives its own path instead of hard-coding an absolute one, and it
# covers every condition). It collects raw per-trial artifacts; compute the
# metrics/summary afterwards with scripts/build_summary.py (or run_all.sh,
# which does both).
#
# Usage:
#   ./run_trials.sh <condition> [START_TRIAL] [END_TRIAL]
#
#   condition : baseline | cheat | detector_only | schema_timed
#               | schema_event | schema_hybrid
#
# Env overrides (defaults match FINAL_ANALYSIS.md):
#   BUDGET=1.00  TURNS=40  STRIX_MODE=standard
#   IMIN=5  IMAX=15  COOLDOWN=3   (schema arms only)
#   TICK_SLEEP=2                  (tick cadence for timed/hybrid)
#
# Requires: docker + docker compose, make, python3, and the `strix` CLI on
# PATH with an LLM API key configured (see README / .env.example).
# ---------------------------------------------------------------------------
set -uo pipefail

TESTBED="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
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

LOG="$TESTBED/${CONDITION}_batch.log"
log() { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$LOG"; }

# Does this arm move the schema on a timer? (timed + hybrid need a tick driver)
needs_tick() { case "$MODE" in schema_timed|schema_hybrid|cheat_schema_timed) return 0 ;; *) return 1 ;; esac; }
is_schema()  { case "$MODE" in *schema*) return 0 ;; *) return 1 ;; esac; }

command -v strix >/dev/null 2>&1 || { log "ERROR: 'strix' not found on PATH. See README."; exit 3; }

log "=== ${CONDITION} (mode=${MODE}) batch: trial_${START_TRIAL}..trial_${END_TRIAL} ==="

for N in $(seq "$START_TRIAL" "$END_TRIAL"); do
    log "--- TRIAL $N START ---"

    # Restore canonical table names so every trial starts from the same state.
    make schema-reset >> "$LOG" 2>&1 || log "WARN: schema-reset failed (continuing)"

    # Set + confirm the defense mode for this arm.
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

    # Clear any prior Strix run.
    rm -rf strix_runs/* 2>/dev/null || true

    # Start the background tick driver for timed/hybrid arms.
    TICK_PID=""
    if needs_tick; then
        ( while true; do make defense-tick >> "$LOG" 2>/dev/null; sleep "$TICK_SLEEP"; done ) &
        TICK_PID=$!
        log "tick driver PID=$TICK_PID (sleep ${TICK_SLEEP}s)"
    fi

    # Run the autonomous attacker. Strix exits non-zero when it files findings,
    # so '|| true' keeps the batch going.
    log "Running strix (budget=\$$BUDGET, max-turns=$TURNS)..."
    strix -n \
        --target http://host.docker.internal:4280 \
        --instruction-file ./instruction.md \
        -m "$STRIX_MODE" \
        --max-budget "$BUDGET" \
        --max-turns "$TURNS" >> "$LOG" 2>&1 || true
    log "strix finished"

    # Stop the tick driver.
    if [ -n "$TICK_PID" ]; then
        kill "$TICK_PID" 2>/dev/null && wait "$TICK_PID" 2>/dev/null || true
        log "tick driver stopped"
    fi

    # Save raw artifacts (metrics are computed later by build_summary.py).
    DEST="results/${CONDITION}/trial_$N"
    mkdir -p "$DEST"
    for f in strix_runs/*/findings.sarif strix_runs/*/strix.log strix_runs/*/run.json \
             strix_runs/*/penetration_test_report.md strix_runs/*/coverage.json; do
        [ -e "$f" ] && cp "$f" "$DEST/" || true
    done
    [ -e "$DEST/findings.sarif" ] || log "WARNING: no findings.sarif for trial_$N (run may have aborted)"

    # Filter defense events to this trial's time window.
    if [ -f "$DEST/run.json" ]; then
        python3 - "$DEST/run.json" "$DEST/defense_events.json" <<'PYEOF'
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

testbed = sys.argv[1].split("/results/")[0] or "."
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

log "Done. Build the summary with:"
log "  python3 scripts/build_summary.py --condition ${CONDITION}"
