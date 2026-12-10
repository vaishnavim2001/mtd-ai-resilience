#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# regenerate_summaries.sh — rebuild every per-condition summary.md (and the
# per-trial metrics.json) from data ALREADY under results/. Spends no API
# budget and does not touch the testbed. Safe to re-run; it only reads trial
# artifacts and (re)writes metrics.json + summary.md. Missing conditions are
# skipped with a notice.
# ---------------------------------------------------------------------------
set -uo pipefail
TESTBED="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; cd "$TESTBED"

# condition_folder:trial_prefix  (baseline's historical data lives in results/raw/ with a baseline_trial_ prefix)
JOBS=(
  "raw:baseline_trial_"
  "cheat:trial_"
  "detector_only:trial_"
  "schema_timed:trial_"
  "schema_event:trial_"
  "schema_hybrid:trial_"
  "baseline:trial_"
)

for job in "${JOBS[@]}"; do
  cond="${job%%:*}"; prefix="${job##*:}"
  if [ -d "results/$cond" ] && ls -d "results/$cond/${prefix}"* >/dev/null 2>&1; then
    echo "== building summary: results/$cond (prefix ${prefix}) =="
    python3 scripts/build_summary.py --condition "$cond" --trial-prefix "$prefix" \
      || echo "WARN: build failed for $cond"
  else
    echo "-- skip: no results/$cond/${prefix}* trials found"
  fi
done
echo "Done. See results/<condition>/summary.md and testbed/results/FINAL_ANALYSIS.md"
