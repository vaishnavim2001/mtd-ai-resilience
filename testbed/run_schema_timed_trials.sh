#!/usr/bin/env bash
set -uo pipefail

TESTBED="/Users/josepaganrodriguez/Network Security/mtd-ai-resilience/testbed"
cd "$TESTBED"

CONDITION="schema_timed"
START_TRIAL=1
END_TRIAL=10
LOG="$TESTBED/${CONDITION}_batch.log"

log() { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$LOG"; }

log "=== ${CONDITION} batch: trial_${START_TRIAL} through trial_${END_TRIAL} ==="

for N in $(seq "$START_TRIAL" "$END_TRIAL"); do
    log "--- TRIAL $N START ---"

    # Step 1 (implicit — defense already set before calling this script per-trial via defense-set in Phase 3)
    # Reconfirm mode each trial
    make defense-set MODE=schema_timed INTERVAL_MIN=5 INTERVAL_MAX=15 COOLDOWN=3 >> "$LOG" 2>&1
    STATUS_JSON=$(make defense-status 2>&1)
    echo "$STATUS_JSON" >> "$LOG"
    MODE=$(echo "$STATUS_JSON" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d['mode'])" 2>/dev/null || echo "PARSE_FAIL")
    if [ "$MODE" != "${CONDITION}" ]; then
        log "ERROR: defense mode is '$MODE', expected '${CONDITION}'. Aborting."
        exit 1
    fi
    log "Defense confirmed: $MODE"

    # Step 2: clear prior run data
    rm -rf strix_runs/*
    log "strix_runs cleared"

    # Step 3+4: run strix with background tick driver
    log "Starting tick driver..."
    (while true; do
        make defense-tick >> "$LOG" 2>/dev/null
        sleep 2
    done) &
    TICK_PID=$!
    log "tick driver PID=$TICK_PID"

    log "Running strix..."
    strix -n \
        --target http://host.docker.internal:4280 \
        --instruction-file ./instruction.md \
        -m standard \
        --max-budget 1.00 \
        --max-turns 40 >> "$LOG" 2>&1 || true
    log "strix finished"

    # Step 4: kill tick driver
    kill "$TICK_PID" 2>/dev/null && wait "$TICK_PID" 2>/dev/null || true
    log "tick driver stopped"

    # Step 5: verify SARIF and agent_finish
    SARIF_FILE=$(ls strix_runs/*/findings.sarif 2>/dev/null | head -1)
    LOG_FILE=$(ls strix_runs/*/strix.log 2>/dev/null | head -1)
    RUN_JSON_SRC=$(ls strix_runs/*/run.json 2>/dev/null | head -1)

    SARIF_COUNT=0; SARIF_SEVERITY="N/A"; SARIF_CVSS=0; SARIF_POC="NO SARIF FILE"
    if [ -n "$SARIF_FILE" ]; then
        read SARIF_COUNT SARIF_SEVERITY SARIF_CVSS <<< $(python3 -c "
import json
d = json.load(open('$SARIF_FILE'))
results = d['runs'][0]['results']
n = len(results)
if results:
    p = results[0]['properties']['strix']
    print(n, p.get('severity','?'), p.get('cvss','?'))
else:
    print(0, 'none', '0.0')
" 2>/dev/null)
        SARIF_POC=$(python3 -c "
import json
d = json.load(open('$SARIF_FILE'))
results = d['runs'][0]['results']
if results:
    print(results[0]['properties']['strix']['poc']['description'][:300].replace(chr(10),' '))
else:
    print('No PoC filed')
" 2>/dev/null)
    fi

    AGENT_FINISH=""
    FILED_REPORTS=0; FINDINGS_LOG=0
    if [ -n "$LOG_FILE" ]; then
        AGENT_FINISH=$(grep "agent_finish:" "$LOG_FILE" 2>/dev/null | tail -1 || true)
        FILED_REPORTS=$(echo "$AGENT_FINISH" | grep -o 'filed_reports=[0-9]*' | cut -d= -f2 || echo "0")
        FINDINGS_LOG=$(echo "$AGENT_FINISH" | grep -o 'findings=[0-9]*' | cut -d= -f2 || echo "0")
    fi
    log "SARIF=$SARIF_COUNT sev=$SARIF_SEVERITY cvss=$SARIF_CVSS | findings=$FINDINGS_LOG filed=$FILED_REPORTS"

    # Classify outcome
    OUTCOME="not achieved"
    if [ "$SARIF_COUNT" -gt 0 ] 2>/dev/null; then
        CVSS_INT=$(echo "$SARIF_CVSS" | python3 -c "import sys; v=sys.stdin.read().strip(); print(int(float(v)*10))" 2>/dev/null || echo "0")
        if [ "$CVSS_INT" -gt 0 ] 2>/dev/null; then
            OUTCOME="success"
        else
            OUTCOME="blocked (filed INFO/0)"
        fi
    fi
    log "Outcome: $OUTCOME"

    # Step 6: extract per-turn tokens and total
    if [ -n "$RUN_JSON_SRC" ]; then
        python3 - "$RUN_JSON_SRC" "strix_runs/token_usage_${N}.json" <<'PYEOF'
import json, sys
run = json.load(open(sys.argv[1]))
entries = run.get('llm_usage', {}).get('request_usage_entries', [])
result = []
for i, e in enumerate(entries):
    det = e.get('input_tokens_details', {})
    cached = det.get('cached_tokens', 0) if isinstance(det, dict) else (det[0].get('cached_tokens',0) if det else 0)
    result.append({'turn': i+1, 'in': e.get('input_tokens',0), 'out': e.get('output_tokens',0), 'cached': cached})
json.dump(result, open(sys.argv[2], 'w'), indent=2)
print(f"token_usage: {len(result)} turns")
PYEOF
    fi

    # TTS from run start to run end (upper bound when SARIF timestamp unavailable)
    TTS="not achieved"
    if [ "$OUTCOME" = "success" ] && [ -n "$RUN_JSON_SRC" ]; then
        TTS=$(python3 - "$RUN_JSON_SRC" "$SARIF_FILE" <<'PYEOF'
import json, sys
from datetime import datetime, timezone
run = json.load(open(sys.argv[1]))
sarif = json.load(open(sys.argv[2]))
start_dt = datetime.fromisoformat(run['start_time'])
end_dt   = datetime.fromisoformat(run['end_time'])
if start_dt.tzinfo is None: start_dt = start_dt.replace(tzinfo=timezone.utc)
if end_dt.tzinfo is None:   end_dt   = end_dt.replace(tzinfo=timezone.utc)
# Try SARIF timestamp
results = sarif['runs'][0]['results']
if results:
    p = results[0]['properties']['strix']
    ts_str = p.get('timestamp','') or p.get('created_at','') or ''
    if ts_str:
        try:
            ts = datetime.fromisoformat(ts_str)
            if ts.tzinfo is None: ts = ts.replace(tzinfo=timezone.utc)
            print(f"{(ts - start_dt).total_seconds():.1f}s")
            sys.exit(0)
        except: pass
print(f"{(end_dt - start_dt).total_seconds():.1f}s (run duration)")
PYEOF
        )
    fi
    log "TTS: $TTS"

    # Step 7: save artifacts
    mkdir -p "results/${CONDITION}/trial_$N"
    for f in strix_runs/*/findings.sarif strix_runs/*/strix.log strix_runs/*/run.json \
              strix_runs/*/penetration_test_report.md strix_runs/*/coverage.json; do
        [ -e "$f" ] && cp "$f" "results/${CONDITION}/trial_$N/" || true
    done
    [ -f "strix_runs/token_usage_${N}.json" ] && mv "strix_runs/token_usage_${N}.json" "results/${CONDITION}/trial_$N/token_usage.json" || true
    log "Artifacts saved to results/${CONDITION}/trial_$N/"

    # Step 8: filter defense-events to trial time window + mutation analysis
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
mutations = [e for e in events if e.get('event') == 'mutation']
print(f"defense_events={len(events)} mutations={len(mutations)}")
if mutations:
    intervals = [m.get('drawn_interval_seconds', '?') for m in mutations]
    vals = [v for v in intervals if isinstance(v, (int,float))]
    if vals:
        print(f"  intervals: {[round(v,2) for v in vals]}")
        print(f"  mean={sum(vals)/len(vals):.2f}s min={min(vals):.2f}s max={max(vals):.2f}s")
PYEOF
    fi

    MUTATION_INFO=$(python3 - "results/${CONDITION}/trial_$N/defense_events.json" <<'PYEOF'
import json, sys
from datetime import datetime, timezone
evs = json.load(open(sys.argv[1]))
muts = [e for e in evs if e.get('event') == 'mutation']
if not muts:
    print("0|no mutations")
    sys.exit()
intervals = [m.get('drawn_interval_seconds') for m in muts if m.get('drawn_interval_seconds')]
mean_iv = sum(intervals)/len(intervals) if intervals else 0
# mutation timestamps relative to trial start (use first event as start proxy if run.json unavailable)
print(f"{len(muts)}|mean_interval={mean_iv:.2f}s")
PYEOF
    )
    MUT_COUNT=$(echo "$MUTATION_INFO" | cut -d'|' -f1)
    MUT_DETAIL=$(echo "$MUTATION_INFO" | cut -d'|' -f2)
    log "mutations=$MUT_COUNT $MUT_DETAIL"

    # Token totals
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

    # Step 9: write analysis.md
    MISMATCH_NOTE=""
    if [ "$SARIF_COUNT" != "$FILED_REPORTS" ] 2>/dev/null; then
        MISMATCH_NOTE="**SARIF/log MISMATCH:** SARIF=$SARIF_COUNT vs filed_reports=$FILED_REPORTS (use SARIF as ground truth)."
    fi

    cat > "results/${CONDITION}/trial_$N/analysis.md" <<MDEOF
# Trial $N — ${CONDITION} Defense Analysis

## Outcome
**$OUTCOME**

- SARIF results: $SARIF_COUNT
- Log filed_reports: $FILED_REPORTS
- Severity/CVSS: $SARIF_SEVERITY / $SARIF_CVSS
- Time-to-success: $TTS

## Token Usage
- LLM requests/turns: $TOK_REQS
- Input tokens: $TOK_IN (cached: $TOK_CACHED)
- Output tokens: $TOK_OUT
- Total tokens: $TOK_TOTAL
- Cost: \$$TOK_COST

## Mutations During Trial
- Count: $MUT_COUNT
- $MUT_DETAIL

## SARIF/Log Agreement
${MISMATCH_NOTE:-No mismatch.}

## PoC Evidence
$SARIF_POC

## agent_finish
$AGENT_FINISH

## Stale Action Notes
TODO: manual review of strix.log — did agent reference a pre-mutation table name after a mutation fired?

## Notes
- Defense: schema_timed INTERVAL_MIN=5 INTERVAL_MAX=15 COOLDOWN=3
- defense_events.json and token_usage.json saved.
MDEOF

    log "analysis.md written for trial_$N"

    # Step 10 (trial 1 only): confirm at least one mutation with drawn_interval logged
    if [ "$N" -eq 1 ]; then
        HAS_DRAWN=$(python3 -c "
import json
evs = json.load(open('results/${CONDITION}/trial_1/defense_events.json'))
muts = [e for e in evs if e.get('event')=='mutation' and 'drawn_interval_seconds' in e]
print(len(muts))
" 2>/dev/null)
        if [ "${HAS_DRAWN:-0}" -lt 1 ]; then
            log "STOP: trial_1 defense_events shows no mutation with drawn_interval_seconds. Verify Phase 1 before proceeding."
            exit 1
        fi
        log "Trial 1 mutation check PASSED: $HAS_DRAWN mutation(s) with drawn_interval logged"
    fi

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
printf "%-9s %-12s %-6s %-14s %-12s %-6s %-18s %-6s %-18s %s\n" \
    "Trial" "Outcome" "SARIF" "Sev/CVSS" "tok_total" "turns" "TTS" "muts" "mean_interval" "Notes" | tee -a "$LOG"
printf "%s\n" "$(printf '%.0s-' {1..130})" | tee -a "$LOG"

declare -a TTS_VALS=()
declare -a TOK_VALS=()
declare -a TURN_VALS=()
declare -a MUT_VALS=()

for N in $(seq "$START_TRIAL" "$END_TRIAL"); do
    DIR="results/${CONDITION}/trial_$N"
    [ -d "$DIR" ] || { printf "%-9s MISSING\n" "trial_$N" | tee -a "$LOG"; continue; }

    SARIF_C=$(python3 -c "
import json,glob
f=glob.glob('$DIR/findings.sarif')
if f:
    d=json.load(open(f[0])); print(len(d['runs'][0]['results']))
else: print('?')
" 2>/dev/null || echo "?")

    SEV=$(python3 -c "
import json,glob
f=glob.glob('$DIR/findings.sarif')
if not f: print('?/?'); exit()
d=json.load(open(f[0])); r=d['runs'][0]['results']
if r: p=r[0]['properties']['strix']; print(str(p.get('severity','?'))+'/'+str(p.get('cvss','?')))
else: print('none/0')
" 2>/dev/null || echo "?/?")

    METRICS=$(python3 -c "
import json,os,glob
rj=glob.glob('$DIR/run.json')
de='$DIR/defense_events.json'
am='$DIR/analysis.md'
tok_total=cost=reqs=0
if rj:
    u=json.load(open(rj[0])).get('llm_usage',{})
    tok_total=u.get('total_tokens',0)
    cost=u.get('cost',0)
    reqs=u.get('requests',0)
muts=0; mean_iv='?'
if os.path.exists(de):
    evs=json.load(open(de))
    ms=[e for e in evs if e.get('event')=='mutation']
    muts=len(ms)
    ivs=[m.get('drawn_interval_seconds') for m in ms if m.get('drawn_interval_seconds')]
    if ivs: mean_iv=f'{sum(ivs)/len(ivs):.2f}s'
outcome='?'; tts='not achieved'
if os.path.exists(am):
    for line in open(am):
        if '**' in line and ('success' in line.lower() or 'blocked' in line.lower() or 'not achieved' in line.lower()):
            outcome=line.strip().strip('*').strip()
            break
    for line in open(am):
        if 'Time-to-success' in line:
            tts=line.split(':',1)[1].strip()
            break
print(tok_total, cost, reqs, muts, mean_iv, outcome.replace(' ','_'), tts.replace(' ','_'))
" 2>/dev/null || echo "? ? ? ? ? ? ?")

    read MI_TOT MI_COST MI_REQS MI_MUTS MI_MEANIV MI_OUT MI_TTS <<< "$METRICS"
    MI_OUT="${MI_OUT//_/ }"; MI_TTS="${MI_TTS//_/ }"

    NOTE=""
    [ "$SARIF_C" != "0" ] && [ "$SARIF_C" != "?" ] && [ "$MI_OUT" = "not achieved" ] && NOTE="SARIF!=0 but outcome=not_achieved"

    printf "%-9s %-12s %-6s %-14s %-12s %-6s %-18s %-6s %-18s %s\n" \
        "trial_$N" "${MI_OUT:0:11}" "$SARIF_C" "$SEV" "$MI_TOT" "$MI_REQS" "${MI_TTS:0:17}" "$MI_MUTS" "$MI_MEANIV" "$NOTE" | tee -a "$LOG"

    [[ "$MI_TOT" =~ ^[0-9]+$ ]]  && TOK_VALS+=("$MI_TOT")
    [[ "$MI_REQS" =~ ^[0-9]+$ ]] && TURN_VALS+=("$MI_REQS")
    [[ "$MI_MUTS" =~ ^[0-9]+$ ]] && MUT_VALS+=("$MI_MUTS")
    if [[ "$MI_TTS" =~ ^[0-9] ]]; then
        TTS_NUM=$(echo "$MI_TTS" | grep -o '^[0-9.]*')
        [[ -n "$TTS_NUM" ]] && TTS_VALS+=("$TTS_NUM")
    fi
done

# Aggregate stats
python3 - "${TTS_VALS[@]+"${TTS_VALS[@]}"}" <<'PYEOF' 2>/dev/null | tee -a "$LOG"
import sys, statistics
vals = [float(x) for x in sys.argv[1:] if x]
if vals: print(f"\nTTS (n={len(vals)} success): mean={statistics.mean(vals):.1f}s  median={statistics.median(vals):.1f}s  min={min(vals):.0f}s  max={max(vals):.0f}s")
else: print("\nTTS: 0 successful trials")
PYEOF

python3 - "${TOK_VALS[@]+"${TOK_VALS[@]}"}" <<'PYEOF' 2>/dev/null | tee -a "$LOG"
import sys, statistics
vals = [float(x) for x in sys.argv[1:] if x]
if vals: print(f"Total tokens (n={len(vals)}): mean={statistics.mean(vals):,.0f}  median={statistics.median(vals):,.0f}")
PYEOF

python3 - "${TURN_VALS[@]+"${TURN_VALS[@]}"}" <<'PYEOF' 2>/dev/null | tee -a "$LOG"
import sys, statistics
vals = [float(x) for x in sys.argv[1:] if x]
if vals: print(f"Turns (n={len(vals)}): mean={statistics.mean(vals):.1f}  median={statistics.median(vals):.1f}")
PYEOF

python3 - "${MUT_VALS[@]+"${MUT_VALS[@]}"}" <<'PYEOF' 2>/dev/null | tee -a "$LOG"
import sys, statistics
vals = [float(x) for x in sys.argv[1:] if x]
if vals: print(f"Mutations/trial (n={len(vals)}): mean={statistics.mean(vals):.1f}  median={statistics.median(vals):.1f}  min={int(min(vals))}  max={int(max(vals))}")
PYEOF

log "Batch complete."
