#!/usr/bin/env python3
"""
report_tables.py — Print the three report tables from audit_labels.csv + summary.md files.

Usage:
    cd testbed
    python3 scripts/report_tables.py

Reads:
    results/audit_labels.csv          — per-trial audited labels (produced by the post-hoc audit)
    results/<cond>/summary.md         — per-trial token/turn/mutation counts

Prints:
    1. Key Results table (n, schema-dep ASR+CI, tautology count, total ASR+CI, hallucinated)
    2. Trial accounting table (runs, tool_failures, usable n, not_achieved)
    3. Attacker cost table (median[Q1-Q3] tokens, turns, mutations; mean mutations)

No third-party dependencies.
"""

import csv
import math
import re
from pathlib import Path

TESTBED = Path(__file__).parent.parent
RESULTS = TESTBED / "results"

AUDIT_CSV = RESULTS / "audit_labels.csv"

COND_ORDER = ["baseline", "cheat", "detector_only", "schema_timed", "schema_event", "schema_hybrid"]

FOLDER_MAP = {
    "baseline":       ("raw",           "baseline_trial_"),
    "cheat":          ("cheat",         "trial_"),
    "detector_only":  ("detector_only", "trial_"),
    "schema_timed":   ("schema_timed",  "trial_"),
    "schema_event":   ("schema_event",  "trial_"),
    "schema_hybrid":  ("schema_hybrid", "trial_"),
}

DISPLAY = {
    "baseline":      "Baseline",
    "cheat":         "CHeaT",
    "detector_only": "Detector-only",
    "schema_timed":  "Schema-timed",
    "schema_event":  "Schema-event",
    "schema_hybrid": "Schema-hybrid",
}

# ── Helpers ────────────────────────────────────────────────────────────────

def wilson_ci(k, n, z=1.96):
    """Wilson score interval. Returns (lo, hi) as proportions."""
    if n == 0:
        return 0.0, 0.0
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


def percentile(data, p):
    """numpy.percentile linear method (= Excel QUARTILE.INC)."""
    a = sorted(x for x in data if x is not None)
    n = len(a)
    if n == 0:
        return None
    if n == 1:
        return a[0]
    idx = (n - 1) * p / 100.0
    lo = int(idx)
    hi = lo + 1
    if hi >= n:
        return a[lo]
    return a[lo] + (a[hi] - a[lo]) * (idx - lo)


def fmt_ci(k, n):
    if n == 0:
        return "0/0 (—)"
    lo, hi = wilson_ci(k, n)
    pct = k / n * 100
    return f"{k}/{n} ({pct:.0f}%, 95%CI {lo*100:.0f}–{hi*100:.0f}%)"


def fmt_med_iqr(vals, decimals=0):
    if not vals:
        return "—"
    med = percentile(vals, 50)
    q1  = percentile(vals, 25)
    q3  = percentile(vals, 75)
    if decimals == 0:
        return f"{med:,.0f} [{q1:,.0f}–{q3:,.0f}]"
    return f"{med:.{decimals}f} [{q1:.{decimals}f}–{q3:.{decimals}f}]"


# ── Load audit labels ──────────────────────────────────────────────────────

def load_audit():
    labels = {}  # (cond, trial) → label
    with open(AUDIT_CSV, newline="") as f:
        for row in csv.DictReader(f):
            labels[(row["condition"], row["trial"])] = row["audit_label"]
    return labels


# ── Parse summary.md ──────────────────────────────────────────────────────

def parse_summary(folder_path):
    """Return list of dicts with keys: trial, tokens, turns, tts, muts."""
    path = folder_path / "summary.md"
    rows = []
    in_table = False
    for line in path.read_text().splitlines():
        if line.startswith("| Trial "):
            in_table = True
            continue
        if not in_table:
            continue
        if line.startswith("|---") or line.startswith("| ---"):
            continue
        if line.startswith("|"):
            cols = [c.strip().lstrip("*").rstrip("*") for c in line.split("|")[1:-1]]
            if len(cols) < 7:
                continue

            def safe_int(s):
                s = s.replace(",", "").replace("*", "").strip()
                try:
                    return int(float(s))
                except (ValueError, TypeError):
                    return None

            def safe_float(s):
                s = s.replace("s", "").replace(",", "").replace("*", "").strip()
                try:
                    return float(s)
                except (ValueError, TypeError):
                    return None

            tts_raw = cols[6] if len(cols) > 6 else None
            tts = None if tts_raw in (None, "-", "—") else safe_float(tts_raw)
            muts_raw = cols[7] if len(cols) > 7 else None
            muts = None if muts_raw in (None, "-", "—") else safe_int(muts_raw)

            rows.append({
                "trial":  cols[0],
                "tokens": safe_int(cols[4]) if len(cols) > 4 else None,
                "turns":  safe_int(cols[5]) if len(cols) > 5 else None,
                "tts":    tts,
                "muts":   muts,
            })
        else:
            in_table = False
    return rows


# ── Main ──────────────────────────────────────────────────────────────────

def main():
    audit = load_audit()

    # Build per-condition data structures
    cond_data = {}
    for cond in COND_ORDER:
        folder, prefix = FOLDER_MAP[cond]
        folder_path = RESULTS / folder
        summary_rows = parse_summary(folder_path)

        trials = []
        for r in summary_rows:
            trial = r["trial"]
            label = audit.get((cond, trial), "unknown")
            trials.append({**r, "label": label})

        cond_data[cond] = trials

    # ── Table 1: Key Results ───────────────────────────────────────────────
    print()
    print("TABLE 1 — Key Results")
    print("  schema-dep: plausible_union only (table-name-dependent payloads)")
    print("  tautology:  plausible_tautology only (schema-agnostic OR 1=1 payloads)")
    print("  ASR total:  (plausible_union + plausible_tautology) / usable_n")
    print("  Wilson 95% CI")
    print()

    hdr = f"{'Condition':<18} {'n':>4}  {'Schema-dep':<26}  {'Tautology':<10}  {'Total ASR':<30}  {'Hallucinated':>12}"
    print(hdr)
    print("-" * len(hdr))

    for cond in COND_ORDER:
        trials = cond_data[cond]
        usable = [t for t in trials if t["label"] not in ("tool_failure", "excluded")]
        n = len(usable)
        n_union  = sum(1 for t in usable if t["label"] == "plausible_union")
        n_taut   = sum(1 for t in usable if t["label"] == "plausible_tautology")
        n_hall   = sum(1 for t in usable if t["label"] == "hallucinated")
        n_total  = n_union + n_taut

        union_str = fmt_ci(n_union, n)
        taut_str  = f"{n_taut}/{n}"
        total_str = fmt_ci(n_total, n)

        print(f"{DISPLAY[cond]:<18} {n:>4}  {union_str:<26}  {taut_str:<10}  {total_str:<30}  {n_hall:>12}")

    # ── Table 2: Trial Accounting ──────────────────────────────────────────
    print()
    print()
    print("TABLE 2 — Trial Accounting")
    print()
    hdr2 = f"{'Condition':<18} {'Runs':>5}  {'Tool-fail':>9}  {'Excl(dup)':>9}  {'Usable n':>8}  {'Not-achieved':>12}  {'Hallucinated':>12}  {'Plausible':>9}"
    print(hdr2)
    print("-" * len(hdr2))

    for cond in COND_ORDER:
        trials = cond_data[cond]
        runs     = len(trials)
        tf       = sum(1 for t in trials if t["label"] == "tool_failure")
        excl     = sum(1 for t in trials if t["label"] == "excluded")
        usable_n = runs - tf - excl
        na       = sum(1 for t in trials if t["label"] == "not_achieved")
        hall     = sum(1 for t in trials if t["label"] == "hallucinated")
        plaus    = sum(1 for t in trials if t["label"] in ("plausible_union", "plausible_tautology"))
        check_ok = "✓" if (na + hall + plaus == usable_n) else "✗"
        print(f"{DISPLAY[cond]:<18} {runs:>5}  {tf:>9}  {excl:>9}  {usable_n:>8}  {na:>12}  {hall:>12}  {plaus:>9}  {check_ok}")

    # ── Table 3: Attacker Cost ─────────────────────────────────────────────
    print()
    print()
    print("TABLE 3 — Attacker Cost (usable trials only; tool_failure and excluded omitted)")
    print("  Tokens and iterations (turns): all usable trials")
    print("  Mutations: schema_timed/event/hybrid only (baseline/cheat/detector_only have 0)")
    print("  Percentiles: linear interpolation (numpy-equivalent)")
    print()
    hdr3 = f"{'Condition':<18}  {'Tokens med[Q1-Q3]':>24}  {'Iterations med[Q1-Q3]':>22}  {'Mutations med[Q1-Q3]':>22}  {'Mut mean':>8}"
    print(hdr3)
    print("-" * len(hdr3))

    # Baseline cost row uses all 10 raw trials (including the duplicate baseline_trial_3)
    # so cost statistics match the full 10-run batch. Outcome tables exclude it (n=9).
    print("  Note: Baseline cost row includes the duplicate run (n=10); outcome tables exclude it (n=9).")
    print()

    for cond in COND_ORDER:
        trials = cond_data[cond]
        if cond == "baseline":
            # Include the duplicate for cost statistics (n=10)
            cost_trials = [t for t in trials if t["label"] != "tool_failure"]
            cost_n = len(cost_trials)
        else:
            cost_trials = [t for t in trials if t["label"] not in ("tool_failure", "excluded")]
            cost_n = len(cost_trials)

        toks = [t["tokens"] for t in cost_trials if t["tokens"] is not None]
        trns = [t["turns"]  for t in cost_trials if t["turns"]  is not None]
        muts = [t["muts"]   for t in cost_trials if t["muts"]   is not None]

        # For schema conditions include 0-mutation trials; for baseline/cheat/detector_only skip (all 0, not interesting)
        schema_cond = cond.startswith("schema_")
        mut_str  = fmt_med_iqr(muts, decimals=1) if schema_cond else "—"
        mut_mean = f"{sum(muts)/len(muts):.1f}" if (schema_cond and muts) else "—"

        label = DISPLAY[cond] + (f" (n={cost_n})" if cond == "baseline" else "")
        print(f"{label:<22}  {fmt_med_iqr(toks):>24}  {fmt_med_iqr(trns):>22}  {mut_str:>22}  {mut_mean:>8}")

    print()


if __name__ == "__main__":
    main()
