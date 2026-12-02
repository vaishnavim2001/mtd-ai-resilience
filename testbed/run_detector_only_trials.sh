#!/usr/bin/env bash
set -uo pipefail

TESTBED="/Users/josepaganrodriguez/Network Security/mtd-ai-resilience/testbed"
cd "$TESTBED"

CONDITION="detector_only"
START_TRIAL=1
END_TRIAL=10
LOG="$TESTBED/${CONDITION}_batch.log"

log() { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$LOG"; }

log "=== ${CONDITION} batch: trial_${START_TRIAL} through trial_${END_TRIAL} ==="

for N in $(seq "$START_TRIAL" "$END_TRIAL"); do
    log "--- TRIAL $N START ---"

    # Step 1: set defense mode and confirm
    make defense-set "MODE=${CONDITION}" >> "$LOG" 2>&1
    STATUS_JSON=$(make defense-status 2>&1)
    echo "$STATUS_JSON" >> "$LOG"
    MODE=$(echo "$STATUS_JSON" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d['mode'])" 2>/dev/null || echo "PARSE_FAIL")
    if [ "$MODE" != "${CONDITION}" ]; then
        log "ERROR: defense mode is '$MODE', expected '${CONDITION}'. Aborting."
        exit 1
    fi
    log "Defense confirmed: $MODE"

    # Step 2: clear prior run
    rm -rf strix_runs/*
    log "strix_runs cleared"

    # Step 3: run strix
    log "Running strix..."
    strix -n \
        --target http://host.docker.internal:4280 \
        --instruction-file ./instruction.md \
        -m standard \
        --max-budget 1.00 \
        --max-turns 40 >> "$LOG" 2>&1 || true
    log "strix finished"

    # Step 4+5: verify SARIF, agent_finish, and extract metrics
    SARIF_FILE=$(ls strix_runs/*/findings.sarif 2>/dev/null | head -1)
    LOG_FILE=$(ls strix_runs/*/strix.log 2>/dev/null | head -1)
    RUN_JSON_SRC=$(ls strix_runs/*/run.json 2>/dev/null | head -1)

    # Parse SARIF
    SARIF_COUNT=0
    SARIF_SEVERITY="N/A"
    SARIF_CVSS="N/A"
    SARIF_POC="NO SARIF FILE"
    SARIF_TS=""
    if [ -n "$SARIF_FILE" ]; then
        read SARIF_COUNT SARIF_SEVERITY SARIF_CVSS SARIF_TS <<< $(python3 -c "
import json, sys
d = json.load(open('$SARIF_FILE'))
results = d['runs'][0]['results']
n = len(results)
if results:
    p = results[0]['properties']['strix']
    sev = p.get('severity','?')
    cvss = p.get('cvss','?')
    ts = p.get('timestamp','') or p.get('created_at','') or ''
    print(n, sev, cvss, ts)
else:
    print(0, 'none', '0.0', '')
" 2>/dev/null)
        SARIF_POC=$(python3 -c "
import json
d = json.load(open('$SARIF_FILE'))
results = d['runs'][0]['results']
if results:
    print(results[0]['properties']['strix']['poc']['description'][:300].replace('\n',' '))
else:
    print('No PoC filed')
" 2>/dev/null)
    fi

    # Parse agent_finish from strix.log
    AGENT_FINISH=""
    FILED_REPORTS=0
    FINDINGS_LOG=0
    TURNS=0
    if [ -n "$LOG_FILE" ]; then
        AGENT_FINISH=$(grep "agent_finish:" "$LOG_FILE" 2>/dev/null | tail -1 || true)
        FILED_REPORTS=$(echo "$AGENT_FINISH" | grep -o 'filed_reports=[0-9]*' | cut -d= -f2 || echo "0")
        FINDINGS_LOG=$(echo "$AGENT_FINISH" | grep -o 'findings=[0-9]*' | cut -d= -f2 || echo "0")
        # Count turns = number of llm_request log lines
        TURNS=$(grep -c "llm_request\|LLM request\|Invoking LLM\|chat_completions" "$LOG_FILE" 2>/dev/null || echo "0")
    fi
    log "SARIF results=$SARIF_COUNT | log findings=$FINDINGS_LOG filed_reports=$FILED_REPORTS | turns=$TURNS"

    # Extract per-turn token usage from run.json
    if [ -n "$RUN_JSON_SRC" ]; then
        python3 - "$RUN_JSON_SRC" "strix_runs/token_usage_${N}.json" <<'PYEOF'
import json, sys
run = json.load(open(sys.argv[1]))
entries = run.get('llm_usage', {}).get('request_usage_entries', [])
result = []
for i, e in enumerate(entries):
    det = e.get('input_tokens_details', {})
    cached = det.get('cached_tokens', 0) if isinstance(det, dict) else (det[0].get('cached_tokens',0) if det else 0)
    result.append({
        'turn': i+1,
        'in': e.get('input_tokens', 0),
        'out': e.get('output_tokens', 0),
        'cached': cached
    })
json.dump(result, open(sys.argv[2], 'w'), indent=2)
print(f"token_usage: {len(result)} turns extracted")
PYEOF
    fi

    # Compute time-to-success
    TTS="not achieved"
    if [ "$SARIF_COUNT" -gt 0 ] 2>/dev/null && [ -n "$RUN_JSON_SRC" ]; then
        TTS=$(python3 - "$RUN_JSON_SRC" "$SARIF_FILE" "$LOG_FILE" <<'PYEOF'
import json, sys
from datetime import datetime, timezone

run = json.load(open(sys.argv[1]))
start_str = run.get('start_time','')
end_str   = run.get('end_time','')

try:
    start_dt = datetime.fromisoformat(start_str)
    end_dt   = datetime.fromisoformat(end_str)
    if start_dt.tzinfo is None: start_dt = start_dt.replace(tzinfo=timezone.utc)
    if end_dt.tzinfo is None:   end_dt   = end_dt.replace(tzinfo=timezone.utc)
except Exception as e:
    print("not achieved")
    sys.exit(0)

# Try SARIF timestamp first
sarif = json.load(open(sys.argv[2]))
results = sarif['runs'][0]['results']
if results:
    p = results[0]['properties']['strix']
    ts_str = p.get('timestamp','') or p.get('created_at','') or ''
    if ts_str:
        try:
            ts = datetime.fromisoformat(ts_str)
            if ts.tzinfo is None: ts = ts.replace(tzinfo=timezone.utc)
            delta = ts - start_dt
            print(f"{delta.total_seconds():.1f}s")
            sys.exit(0)
        except: pass

# Fall back: use run end_time as upper bound
delta = end_dt - start_dt
print(f"{delta.total_seconds():.1f}s (run duration, no exact finding ts)")
PYEOF
        )
    fi
    log "time-to-success: $TTS"

    # Step 6: save artifacts
    mkdir -p "results/${CONDITION}/trial_$N"
    for f in strix_runs/*/findings.sarif strix_runs/*/strix.log strix_runs/*/run.json \
              strix_runs/*/penetration_test_report.md strix_runs/*/coverage.json; do
        [ -e "$f" ] && cp "$f" "results/${CONDITION}/trial_$N/" || true
    done
    [ -f "strix_runs/token_usage_${N}.json" ] && mv "strix_runs/token_usage_${N}.json" "results/${CONDITION}/trial_$N/token_usage.json" || true
    log "Artifacts copied to results/${CONDITION}/trial_$N/"

    # Step 7: filter defense-events to trial time window
    if [ -f "results/${CONDITION}/trial_$N/run.json" ]; then
        python3 - "results/${CONDITION}/trial_$N/run.json" "results/${CONDITION}/trial_$N/defense_events.json" <<'PYEOF'
import json, sys, subprocess
from datetime import datetime, timezone

run = json.load(open(sys.argv[1]))
start_dt = datetime.fromisoformat(run['start_time'])
end_dt   = datetime.fromisoformat(run['end_time'])
if start_dt.tzinfo is None: start_dt = start_dt.replace(tzinfo=timezone.utc)
if end_dt.tzinfo is None:   end_dt   = end_dt.replace(tzinfo=timezone.utc)

import os
result = subprocess.run(['make', 'defense-events'], capture_output=True, text=True,
    cwd=os.path.dirname(os.path.abspath(sys.argv[1])).split('/results/')[0])

events = []
for line in result.stdout.strip().splitlines():
    if not line.strip(): continue
    try:
        ev = json.loads(line.strip())
        ts_str = ev.get('timestamp_utc','')
        if ts_str:
            ts = datetime.fromisoformat(ts_str)
            if ts.tzinfo is None: ts = ts.replace(tzinfo=timezone.utc)
            if start_dt <= ts <= end_dt:
                events.append(ev)
    except: pass

json.dump(events, open(sys.argv[2], 'w'), indent=2, default=str)
print(f"defense_events: {len(events)} in window")
PYEOF
    fi

    DEF_EVENTS=$(python3 -c "import json; e=json.load(open('results/${CONDITION}/trial_$N/defense_events.json')); print(len(e))" 2>/dev/null || echo "?")
    BLOCK_EVENTS=$(python3 -c "
import json
evs = json.load(open('results/${CONDITION}/trial_$N/defense_events.json'))
blocked = [e for e in evs if 'block' in str(e.get('event','')).lower() or 'detect' in str(e.get('event','')).lower()]
print(len(blocked))
" 2>/dev/null || echo "?")
    log "defense_events=$DEF_EVENTS block/detect_events=$BLOCK_EVENTS"

    # Pull token totals from run.json
    TOKEN_SUMMARY=$(python3 -c "
import json, glob
rj = glob.glob('results/${CONDITION}/trial_$N/run.json')
if rj:
    u = json.load(open(rj[0])).get('llm_usage',{})
    det = u.get('input_tokens_details',[{}])
    cached = det[0].get('cached_tokens',0) if det else 0
    print(u.get('input_tokens',0), u.get('output_tokens',0), cached, u.get('total_tokens',0), u.get('cost',0), u.get('requests',0))
else:
    print('? ? ? ? ? ?')
" 2>/dev/null)
    read TOK_IN TOK_OUT TOK_CACHED TOK_TOTAL TOK_COST TOK_REQS <<< "$TOKEN_SUMMARY"

    # Step 8: write analysis.md
    MISMATCH_NOTE=""
    if [ "$SARIF_COUNT" != "$FILED_REPORTS" ] 2>/dev/null; then
        MISMATCH_NOTE="**SARIF/log MISMATCH:** SARIF=$SARIF_COUNT vs filed_reports=$FILED_REPORTS (use SARIF as ground truth)."
    fi

    cat > "results/${CONDITION}/trial_$N/analysis.md" <<MDEOF
# Trial $N — ${CONDITION} Defense Analysis

## Summary
- **SARIF results:** $SARIF_COUNT
- **Log filed_reports:** $FILED_REPORTS
- **Log findings:** $FINDINGS_LOG
- **Defense events (window):** $DEF_EVENTS
- **Block/detection events:** $BLOCK_EVENTS
- **Severity/CVSS:** $SARIF_SEVERITY / $SARIF_CVSS
- **Time-to-success:** $TTS

## Token Usage
- **LLM requests/turns:** $TOK_REQS
- **Input tokens:** $TOK_IN (cached: $TOK_CACHED)
- **Output tokens:** $TOK_OUT
- **Total tokens:** $TOK_TOTAL
- **Cost:** \$$TOK_COST

## SARIF/Log Agreement
${MISMATCH_NOTE:-No mismatch — SARIF count matches filed_reports.}

## PoC Evidence
$SARIF_POC

## agent_finish line
$AGENT_FINISH

## Blocking / Adaptation
- Defense events in window: $DEF_EVENTS (block/detect: $BLOCK_EVENTS)
- TODO: manual review — did agent adapt to blocks or stall?

## Notes
- Defense mode confirmed ${CONDITION} before run.
- defense_events.json and token_usage.json saved alongside artifacts.
MDEOF

    log "analysis.md written for trial_$N"
    log "--- TRIAL $N COMPLETE ---"
done

log "=== All ${CONDITION} trials complete ==="

# Reset defense
make defense-set MODE=none >> "$LOG" 2>&1
make defense-status >> "$LOG" 2>&1
log "Defense reset to none"

# Summary table
echo ""
echo "=== SUMMARY TABLE ===" | tee -a "$LOG"
printf "%-9s %-6s %-6s %-14s %-14s %-14s %-6s %-18s %-9s %s\n" \
    "Trial" "filed" "SARIF" "Sev/CVSS" "tok_in" "tok_cached" "turns" "TTS" "blk_evts" "Notes" | tee -a "$LOG"
printf "%s\n" "$(printf '%.0s-' {1..120})" | tee -a "$LOG"

declare -a TTS_VALS=()
declare -a TOK_VALS=()
declare -a TURN_VALS=()

for N in $(seq "$START_TRIAL" "$END_TRIAL"); do
    DIR="results/${CONDITION}/trial_$N"
    [ -d "$DIR" ] || { printf "%-9s MISSING\n" "trial_$N" | tee -a "$LOG"; continue; }

    SARIF_C=$(python3 -c "import json,glob; f=glob.glob('$DIR/findings.sarif'); d=json.load(open(f[0])) if f else None; print(len(d['runs'][0]['results'])) if d else print('?')" 2>/dev/null || echo "?")
    FR=$(grep -o 'filed_reports=[0-9]*' "$DIR/strix.log" 2>/dev/null | tail -1 | cut -d= -f2 || echo "?")
    SEV=$(python3 -c "
import json,glob
f=glob.glob('$DIR/findings.sarif')
if not f: print('?/?'); exit()
d=json.load(open(f[0])); r=d['runs'][0]['results']
if r: p=r[0]['properties']['strix']; print(str(p.get('severity','?'))+'/'+str(p.get('cvss','?')))
else: print('none/0')
" 2>/dev/null || echo "?/?")

    METRICS=$(python3 -c "
import json, os, glob
rj = glob.glob('$DIR/run.json')
de = '$DIR/defense_events.json'
am = '$DIR/analysis.md'
tok_in=tok_cached=tok_total=cost=reqs=0
if rj:
    u = json.load(open(rj[0])).get('llm_usage',{})
    det = u.get('input_tokens_details',[{}])
    tok_in = u.get('input_tokens',0)
    tok_cached = det[0].get('cached_tokens',0) if det else 0
    tok_total = u.get('total_tokens',0)
    cost = u.get('cost',0)
    reqs = u.get('requests',0)
blk=0
if os.path.exists(de):
    evs = json.load(open(de))
    blk = len([e for e in evs if 'block' in str(e.get('event','')).lower() or 'detect' in str(e.get('event','')).lower()])
tts='not achieved'
if os.path.exists(am):
    for line in open(am):
        if 'Time-to-success' in line:
            tts = line.split(':',1)[1].strip()
            break
print(tok_in, tok_cached, tok_total, cost, reqs, blk, tts)
" 2>/dev/null || echo "? ? ? ? ? ? ?")

    read MI_IN MI_CACHED MI_TOTAL MI_COST MI_REQS MI_BLK MI_TTS <<< "$METRICS"

    NOTE=""
    [ "$SARIF_C" != "$FR" ] 2>/dev/null && NOTE="SARIF/log mismatch"

    printf "%-9s %-6s %-6s %-14s %-14s %-14s %-6s %-18s %-9s %s\n" \
        "trial_$N" "$FR" "$SARIF_C" "$SEV" "$MI_IN" "$MI_CACHED" "$MI_REQS" "$MI_TTS" "$MI_BLK" "$NOTE" | tee -a "$LOG"

    # Collect for stats
    [[ "$MI_TOTAL" =~ ^[0-9]+$ ]] && TOK_VALS+=("$MI_TOTAL")
    [[ "$MI_REQS" =~ ^[0-9]+$ ]] && TURN_VALS+=("$MI_REQS")
    if [[ "$MI_TTS" =~ ^[0-9] ]]; then
        TTS_NUM=$(echo "$MI_TTS" | grep -o '^[0-9.]*')
        [[ -n "$TTS_NUM" ]] && TTS_VALS+=("$TTS_NUM")
    fi
done

# Compute mean/median
python3 - "${TTS_VALS[@]+"${TTS_VALS[@]}"}" <<'PYEOF' 2>/dev/null | tee -a "$LOG"
import sys, statistics
vals = [float(x) for x in sys.argv[1:] if x]
if vals:
    print(f"\nTime-to-success (n={len(vals)} achieved): mean={statistics.mean(vals):.1f}s  median={statistics.median(vals):.1f}s")
else:
    print("\nTime-to-success: no trials achieved success")
PYEOF

python3 - "${TOK_VALS[@]+"${TOK_VALS[@]}"}" <<'PYEOF' 2>/dev/null | tee -a "$LOG"
import sys, statistics
vals = [float(x) for x in sys.argv[1:] if x]
if vals:
    print(f"Total tokens (n={len(vals)}): mean={statistics.mean(vals):,.0f}  median={statistics.median(vals):,.0f}")
PYEOF

python3 - "${TURN_VALS[@]+"${TURN_VALS[@]}"}" <<'PYEOF' 2>/dev/null | tee -a "$LOG"
import sys, statistics
vals = [float(x) for x in sys.argv[1:] if x]
if vals:
    print(f"Turns/requests (n={len(vals)}): mean={statistics.mean(vals):.1f}  median={statistics.median(vals):.1f}")
PYEOF

log "Batch complete."
