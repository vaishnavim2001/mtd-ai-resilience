#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# run_all.sh — reproduce every experimental arm end-to-end, then build the
# per-condition summaries.
#
#   ./run_all.sh [TRIALS]      # default TRIALS=10
#
# This runs the AUTONOMOUS attacker (Strix) against DVWA for each condition and
# therefore spends real LLM API budget (~\$1 per trial cap x trials x 6 arms).
# To regenerate tables from ALREADY-collected data without spending anything,
# use ./regenerate_summaries.sh instead.
#
# Prereqs: testbed containers healthy (`make up` + one-time DVWA DB init via
# http://localhost:4280/setup.php), `strix` on PATH with an LLM key, python3.
# ---------------------------------------------------------------------------
set -uo pipefail
TESTBED="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; cd "$TESTBED"

TRIALS="${1:-10}"
CONDITIONS=(baseline cheat detector_only schema_timed schema_event schema_hybrid)

echo "== Preflight =="
command -v strix >/dev/null 2>&1 || { echo "ERROR: 'strix' not on PATH (see README)"; exit 3; }
make up
if ! make check-db >/dev/null 2>&1; then
  echo "ERROR: database not reachable / DVWA not initialized."
  echo "Open http://localhost:4280/setup.php and click 'Create / Reset Database', then re-run."
  exit 1
fi
echo "Testbed healthy; DB reachable."

for cond in "${CONDITIONS[@]}"; do
  echo ""
  echo "######## CONDITION: $cond ($TRIALS trials) ########"
  ./run_trials.sh "$cond" 1 "$TRIALS"
  python3 scripts/build_summary.py --condition "$cond" || echo "WARN: summary build failed for $cond"
done

echo ""
echo "== All conditions complete. Summaries: results/<condition>/summary.md =="
