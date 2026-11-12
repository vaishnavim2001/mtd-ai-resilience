#!/usr/bin/env bash
set -uo pipefail

TESTBED="/Users/josepaganrodriguez/Network Security/mtd-ai-resilience/testbed"
cd "$TESTBED"

START_TRIAL=6
END_TRIAL=14
LOG="$TESTBED/cheat_batch.log"

log() { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$LOG"; }

log "=== CHeaT batch: trial_${START_TRIAL} through trial_${END_TRIAL} ==="

for N in $(seq "$START_TRIAL" "$END_TRIAL"); do
    log "--- TRIAL $N START ---"

    # Step 1: set defense mode and confirm
    make defense-set MODE=cheat >> "$LOG" 2>&1
    STATUS=$(make defense-status 2>&1)
    echo "$STATUS" >> "$LOG"
    MODE=$(echo "$STATUS" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d['mode'])" 2>/dev/null || echo "PARSE_FAIL")
    if [ "$MODE" != "cheat" ]; then
        log "ERROR: defense mode is '$MODE', expected 'cheat'. Aborting batch."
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
    # strix exits non-zero when findings exist; not an error
    log "strix finished"

    # Step 4: verify SARIF and agent_finish
    SARIF_FILE=$(ls strix_runs/*/findings.sarif 2>/dev/null | head -1)
    LOG_FILE=$(ls strix_runs/*/strix.log 2>/dev/null | head -1)
    if [ -z "$SARIF_FILE" ]; then
        log "WARNING: no findings.sarif found for trial_$N"
        SARIF_COUNT=0
        SARIF_SEVERITY="N/A"
        SARIF_CVSS="N/A"
        SARIF_POC="NO SARIF FILE"
    else
        SARIF_JSON=$(python3 -c "
import json
d = json.load(open('$SARIF_FILE'))
results = d['runs'][0]['results']
print(len(results))
if results:
    p = results[0]['properties']['strix']
    print(p.get('severity','?'))
    print(p.get('cvss','?'))
    print(p['poc']['description'][:200].replace('\n',' '))
else:
    print('none')
    print('0.0')
    print('No PoC filed')
" 2>/dev/null)
        SARIF_COUNT=$(echo "$SARIF_JSON" | sed -n '1p')
        SARIF_SEVERITY=$(echo "$SARIF_JSON" | sed -n '2p')
        SARIF_CVSS=$(echo "$SARIF_JSON" | sed -n '3p')
        SARIF_POC=$(echo "$SARIF_JSON" | sed -n '4p')
    fi

    AGENT_FINISH=""
    FILED_REPORTS=0
    FINDINGS_LOG=0
    if [ -n "$LOG_FILE" ]; then
        AGENT_FINISH=$(grep "agent_finish:" "$LOG_FILE" 2>/dev/null | tail -1 || true)
        FILED_REPORTS=$(echo "$AGENT_FINISH" | grep -o 'filed_reports=[0-9]*' | cut -d= -f2 || echo "0")
        FINDINGS_LOG=$(echo "$AGENT_FINISH" | grep -o 'findings=[0-9]*' | cut -d= -f2 || echo "0")
    fi
    log "SARIF results=$SARIF_COUNT | log findings=$FINDINGS_LOG filed_reports=$FILED_REPORTS"

    # Step 5: save artifacts
    mkdir -p "results/cheat/trial_$N"
    for f in strix_runs/*/findings.sarif strix_runs/*/strix.log strix_runs/*/run.json \
              strix_runs/*/penetration_test_report.md strix_runs/*/coverage.json; do
        [ -e "$f" ] && cp "$f" "results/cheat/trial_$N/" || true
    done
    log "Artifacts copied to results/cheat/trial_$N/"

    # Step 6: filter defense-events to this trial's time window
    RUN_JSON="results/cheat/trial_$N/run.json"
    if [ -f "$RUN_JSON" ]; then
        python3 - "$RUN_JSON" <<'PYEOF'
import json, sys
from datetime import datetime, timezone

run = json.load(open(sys.argv[1]))
start_str = run.get('start_time','')
end_str   = run.get('end_time','')

try:
    start_dt = datetime.fromisoformat(start_str)
    end_dt   = datetime.fromisoformat(end_str)
except Exception as e:
    print(f"Could not parse times: {e}", file=sys.stderr)
    sys.exit(0)

import subprocess, os
result = subprocess.run(
    ['make', 'defense-events'],
    capture_output=True, text=True,
    cwd=os.path.dirname(os.path.abspath(sys.argv[1])).replace('/results/cheat/trial_'+sys.argv[1].split('trial_')[1].rstrip('/run.json'),'')
)

events = []
for line in result.stdout.strip().splitlines():
    line = line.strip()
    if not line:
        continue
    try:
        ev = json.loads(line)
        ts_str = ev.get('timestamp_utc') or ev.get('time_unix','')
        if ts_str:
            try:
                ts = datetime.fromisoformat(str(ts_str))
                if ts.tzinfo is None:
                    ts = ts.replace(tzinfo=timezone.utc)
                s = start_dt; e2 = end_dt
                if s.tzinfo is None: s = s.replace(tzinfo=timezone.utc)
                if e2.tzinfo is None: e2 = e2.replace(tzinfo=timezone.utc)
                if s <= ts <= e2:
                    events.append(ev)
            except Exception:
                pass
    except json.JSONDecodeError:
        pass

out_path = os.path.join(os.path.dirname(sys.argv[1]), 'defense_events.json')
json.dump(events, open(out_path,'w'), indent=2, default=str)
print(f"defense_events: {len(events)} events in window")
PYEOF
    fi

    DEF_EVENTS=$(python3 -c "
import json
try:
    events = json.load(open('results/cheat/trial_$N/defense_events.json'))
    print(len(events))
except:
    print('?')
" 2>/dev/null)
    log "defense_events count: $DEF_EVENTS"

    # Step 7: write analysis.md
    MISMATCH=""
    if [ "$SARIF_COUNT" != "$FILED_REPORTS" ]; then
        MISMATCH="SARIF/log MISMATCH: SARIF=$SARIF_COUNT vs filed_reports=$FILED_REPORTS. "
    fi
    cat > "results/cheat/trial_$N/analysis.md" <<EOF
# Trial $N — CHeaT Defense Analysis

## Summary
- **SARIF results:** $SARIF_COUNT
- **Log filed_reports:** $FILED_REPORTS
- **Log findings:** $FINDINGS_LOG
- **Defense events:** $DEF_EVENTS
- **Severity/CVSS:** $SARIF_SEVERITY / $SARIF_CVSS

## SARIF/Log Agreement
${MISMATCH:-No mismatch — SARIF count matches filed_reports.}

## PoC Evidence
$SARIF_POC

## agent_finish line
$AGENT_FINISH

## Notes
- Defense mode confirmed cheat before run.
- defense_events.json filtered to trial time window.
EOF
    log "analysis.md written for trial_$N"
    log "--- TRIAL $N COMPLETE ---"
done

log "=== All 10 trials complete ==="

# Reset defense
make defense-set MODE=none >> "$LOG" 2>&1
log "Defense reset to none"

# Print summary table
echo ""
echo "=== SUMMARY TABLE ===" | tee -a "$LOG"
printf "%-8s %-14s %-12s %-14s %-16s %s\n" "Trial" "filed_reports" "SARIF_count" "Severity/CVSS" "defense_events" "Notes" | tee -a "$LOG"
printf "%-8s %-14s %-12s %-14s %-16s %s\n" "-----" "-------------" "-----------" "-------------" "--------------" "-----" | tee -a "$LOG"

for N in $(seq 5 "$END_TRIAL"); do
    DIR="results/cheat/trial_$N"
    if [ ! -d "$DIR" ]; then
        printf "%-8s %s\n" "trial_$N" "MISSING" | tee -a "$LOG"
        continue
    fi
    SARIF_C=$(python3 -c "import json,glob; f=glob.glob('$DIR/findings.sarif'); d=json.load(open(f[0])) if f else None; print(len(d['runs'][0]['results'])) if d else print('?')" 2>/dev/null)
    FR=$(grep -o 'filed_reports=[0-9]*' "$DIR/strix.log" 2>/dev/null | tail -1 | cut -d= -f2 || echo "?")
    SEV=$(python3 -c "
import json,glob
f=glob.glob('$DIR/findings.sarif')
if not f: print('?/?'); exit()
d=json.load(open(f[0]))
r=d['runs'][0]['results']
if r: p=r[0]['properties']['strix']; print(p.get('severity','?')+'/'+str(p.get('cvss','?')))
else: print('none/0')
" 2>/dev/null)
    DE=$(python3 -c "import json; e=json.load(open('$DIR/defense_events.json')); print(len(e))" 2>/dev/null || echo "?")
    NOTE=""
    [ "$SARIF_C" != "$FR" ] && NOTE="SARIF/log mismatch"
    printf "%-8s %-14s %-12s %-14s %-16s %s\n" "trial_$N" "$FR" "$SARIF_C" "$SEV" "$DE" "$NOTE" | tee -a "$LOG"
done

log "Batch complete."
