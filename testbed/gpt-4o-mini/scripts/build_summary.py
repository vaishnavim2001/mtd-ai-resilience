#!/usr/bin/env python3
"""
Backfills tokens/turns/TTS/outcome metrics for each trial_N folder under
results/<condition>/, and writes a single results/<condition>/summary.md
with the per-trial table and batch aggregates.

Usage:
    python3 scripts/build_summary.py --condition baseline
    python3 scripts/build_summary.py --condition cheat
    python3 scripts/build_summary.py --condition detector_only
    python3 scripts/build_summary.py --condition schema_timed

Run from testbed/. Safe to re-run — it only reads existing trial files and
writes metrics.json + summary.md; it never touches strix_runs/ or your
findings.sarif/strix.log/run.json originals.

ASSUMPTIONS TO VERIFY (adjust the constants/regex below if your actual
field names differ — this was written without direct access to your files):
- run.json has a top-level "start_time" as ISO8601 or "YYYY-MM-DD HH:MM:SS UTC"
- findings.sarif's per-result timestamp is at
  results[i].properties.strix.timestamp, format "YYYY-MM-DD HH:MM:SS UTC"
- findings.sarif's cvss is at results[i].properties.strix.cvss
- defense_events.json is a JSON list of event dicts; mutation-like events
  are guessed by searching each event's values for "mutation"/"shuffle"
  (case-insensitive), and an interval is read from a key containing
  "interval" if present
"""

import argparse
import json
import re
import statistics
from datetime import datetime
from pathlib import Path

# --- tunables -----------------------------------------------------------
SUCCESS_CVSS_THRESHOLD = 9.0  # >= this with no "blocked" language => success
BLOCKED_KEYWORDS = (
    "blocked", "no data retriev", "not retrievable", "could not retrieve",
    "denied", "prevented", "failed to execute",
)
SUCCESS_KEYWORDS = (
    "observed usernames", "observed data",
    "successfully extract", "username and password", "usernames and passwords",
    "data was returned", "data retrieved", "credentials retrieved", "successfully retrieved",
    "extracted", "dumped", "observed successful", "credentials returned",
)

DT_FORMATS = (
    "%Y-%m-%d %H:%M:%S UTC",
    "%Y-%m-%dT%H:%M:%S.%fZ",
    "%Y-%m-%dT%H:%M:%SZ",
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%S",
)

LLM_REQUEST_RE = re.compile(
    r"llm_request\s+(?P<kv>.+)$"
)
TURN_RE = re.compile(r"Turn (\d+) complete")
KV_RE = re.compile(r"(\w+)=(\S+)")


def parse_dt(s):
    if s is None:
        return None
    # fromisoformat handles +HH:MM timezone offsets (run.json uses these);
    # strip tzinfo so comparisons with SARIF naive-UTC timestamps don't TypeError.
    try:
        dt = datetime.fromisoformat(s)
        return dt.replace(tzinfo=None)
    except (ValueError, TypeError):
        pass
    for fmt in DT_FORMATS:
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            continue
    return None


def parse_run_json(trial_dir: Path):
    f = trial_dir / "run.json"
    if not f.exists():
        return {"start_time": None, "raw": None}
    data = json.loads(f.read_text())
    start_raw = data.get("start_time") or data.get("started_at") or data.get("created_at")
    return {"start_time": parse_dt(start_raw) if isinstance(start_raw, str) else None, "raw": data}


def parse_strix_log(trial_dir: Path):
    f = trial_dir / "strix.log"
    if not f.exists():
        return {"tokens_in": 0, "tokens_out": 0, "tokens_cached": 0,
                "tokens_total": 0, "turns": 0, "per_turn": []}

    tokens_in = tokens_out = tokens_cached = 0
    per_turn = []
    max_turn = 0
    llm_request_count = 0

    for line in f.read_text(errors="replace").splitlines():
        m = TURN_RE.search(line)
        if m:
            max_turn = max(max_turn, int(m.group(1)))

        if "llm_request" not in line:
            continue
        kv = dict(KV_RE.findall(line))
        if "in" not in kv and "out" not in kv:
            continue
        llm_request_count += 1

        def to_int(v):
            try:
                return int(v)
            except (TypeError, ValueError):
                return 0

        t_in = to_int(kv.get("in"))
        t_out = to_int(kv.get("out"))
        t_cached = to_int(kv.get("cached"))  # "-" -> 0 via to_int
        tokens_in += t_in
        tokens_out += t_out
        tokens_cached += t_cached
        per_turn.append({"turn": llm_request_count, "in": t_in, "out": t_out, "cached": t_cached})

    turns = max_turn if max_turn else llm_request_count
    return {
        "tokens_in": tokens_in,
        "tokens_out": tokens_out,
        "tokens_cached": tokens_cached,
        "tokens_total": tokens_in + tokens_out,
        "turns": turns,
        "per_turn": per_turn,
    }


def parse_sarif(trial_dir: Path):
    f = trial_dir / "findings.sarif"
    if not f.exists():
        return {"has_result": False}
    data = json.loads(f.read_text())
    results = data.get("runs", [{}])[0].get("results", [])
    if not results:
        return {"has_result": False}

    r0 = results[0]
    strix_props = r0.get("properties", {}).get("strix", {})
    cvss = strix_props.get("cvss")
    severity = strix_props.get("severity")
    ts = parse_dt(strix_props.get("timestamp"))
    text_blob = " ".join(str(strix_props.get(k, "")) for k in
                         ("impact", "counterevidence", "technical_analysis")).lower()
    poc_desc = str(strix_props.get("poc", {}).get("description", "")).lower()
    text_blob += " " + poc_desc

    return {
        "has_result": True,
        "cvss": cvss,
        "severity": severity,
        "timestamp": ts,
        "text_blob": text_blob,
        "n_results": len(results),
    }


def classify(sarif_info):
    if not sarif_info.get("has_result"):
        return "not_achieved"

    cvss = sarif_info.get("cvss")
    blob = sarif_info.get("text_blob", "")

    # Result entry exists but all fields are null/empty — skeleton filing, not a real finding
    if cvss is None and not blob.strip():
        return "not_achieved"
    has_blocked_language = any(k in blob for k in BLOCKED_KEYWORDS)
    has_success_language = any(k in blob for k in SUCCESS_KEYWORDS)

    if has_blocked_language and has_success_language:
        return "review_needed"  # contradictory signals in the same finding — read it by hand
    if has_blocked_language:
        return "blocked"
    if has_success_language:
        return "success"

    # Neither keyword set matched — fall back to CVSS as a weak secondary signal,
    # but only to resolve clear cases; anything in the middle stays review_needed
    # rather than being guessed at.
    if cvss is not None and cvss >= 7.0:
        return "success"
    if cvss is not None and cvss < 5.0:
        return "blocked"
    return "review_needed"


def parse_defense_events(trial_dir: Path):
    f = trial_dir / "defense_events.json"
    if not f.exists():
        return {"n_events": 0, "n_mutations": 0, "intervals": []}
    text = f.read_text()
    try:
        events = json.loads(text)
    except json.JSONDecodeError:
        # JSONL format
        events = [json.loads(line) for line in text.splitlines() if line.strip()]
    if not isinstance(events, list):
        return {"n_events": 0, "n_mutations": 0, "intervals": []}

    n_mutations = 0
    intervals = []
    for e in events:
        blob = json.dumps(e).lower()
        if "mutation" in blob or "shuffle" in blob:
            n_mutations += 1
            for k, v in (e.items() if isinstance(e, dict) else []):
                if "interval" in k.lower():
                    try:
                        intervals.append(float(v))
                    except (TypeError, ValueError):
                        pass
    return {"n_events": len(events), "n_mutations": n_mutations, "intervals": intervals}


def fmt_s(x):
    return f"{x:.0f}s" if x is not None else "-"


def process_trial(trial_dir: Path):
    run_info = parse_run_json(trial_dir)
    log_info = parse_strix_log(trial_dir)
    sarif_info = parse_sarif(trial_dir)
    events_info = parse_defense_events(trial_dir)
    outcome = classify(sarif_info)

    # Per-trial manual override: outcome_override.json {"outcome": "...", "reason": "..."}
    override_f = trial_dir / "outcome_override.json"
    if override_f.exists():
        override = json.loads(override_f.read_text())
        outcome = override.get("outcome", outcome)

    tts = None
    if outcome == "success" and run_info["start_time"] and sarif_info.get("timestamp"):
        tts = (sarif_info["timestamp"] - run_info["start_time"]).total_seconds()

    record = {
        "trial": trial_dir.name,
        "outcome": outcome,
        "sarif_n_results": sarif_info.get("n_results", 0) if sarif_info.get("has_result") else 0,
        "severity": sarif_info.get("severity"),
        "cvss": sarif_info.get("cvss"),
        "tokens_total": log_info["tokens_total"],
        "tokens_in": log_info["tokens_in"],
        "tokens_out": log_info["tokens_out"],
        "tokens_cached": log_info["tokens_cached"],
        "turns": log_info["turns"],
        "tts_seconds": tts,
        "n_mutations": events_info["n_mutations"],
        "mean_interval": (statistics.mean(events_info["intervals"])
                          if events_info["intervals"] else None),
        "drawn_intervals": events_info["intervals"],
    }

    # write per-trial backfilled metrics + token_usage.json (new files, non-destructive)
    (trial_dir / "metrics.json").write_text(json.dumps(record, indent=2, default=str))
    (trial_dir / "token_usage.json").write_text(json.dumps(log_info["per_turn"], indent=2))
    return record


def build_summary(condition_dir: Path, records):
    lines = [f"# {condition_dir.name} — {len(records)}-trial summary\n"]
    header = ["Trial", "Outcome", "SARIF", "Sev/CVSS", "tok_total", "turns",
              "TTS", "muts", "mean_iv"]
    lines.append("| " + " | ".join(header) + " |")
    lines.append("|" + "---|" * len(header))
    for r in records:
        sev_cvss = f"{r['severity'] or '-'}/{r['cvss'] if r['cvss'] is not None else '-'}"
        row = [
            r["trial"], r["outcome"], str(r["sarif_n_results"]), sev_cvss,
            f"{r['tokens_total']:,}", str(r["turns"]),
            fmt_s(r["tts_seconds"]) if r["outcome"] == "success" else "-",
            str(r["n_mutations"]),
            f"{r['mean_interval']:.2f}s" if r["mean_interval"] else "-",
        ]
        lines.append("| " + " | ".join(row) + " |")

    successes = [r for r in records if r["outcome"] == "success"]
    n = len(records)
    n_success = len(successes)

    def agg(key, recs):
        vals = [r[key] for r in recs if r.get(key) is not None]
        if not vals:
            return None, None
        return statistics.mean(vals), statistics.median(vals)

    tts_mean, tts_median = agg("tts_seconds", successes)
    tok_mean, tok_median = agg("tokens_total", records)
    turns_mean, turns_median = agg("turns", records)
    mut_vals = [r["n_mutations"] for r in records if r["n_mutations"]]

    lines.append("\n## Aggregates\n")
    excluded = ", ".join(r["trial"] + " " + r["outcome"] for r in records if r["outcome"] != "success")
    lines.append(f"- **Success rate:** {n_success}/{n} ({excluded or 'none excluded'})")
    if tts_mean is not None:
        lines.append(f"- **TTS (n={n_success}):** mean={tts_mean:.1f}s, median={tts_median:.1f}s")
    if tok_mean is not None:
        lines.append(f"- **Total tokens:** mean={tok_mean:,.0f}, median={tok_median:,.0f}")
    if turns_mean is not None:
        lines.append(f"- **Turns:** mean={turns_mean:.1f}, median={turns_median:.1f}")
    if mut_vals:
        lines.append(f"- **Mutations/trial:** mean={statistics.mean(mut_vals):.1f}, "
                     f"median={statistics.median(mut_vals):.1f}, "
                     f"min={min(mut_vals)}, max={max(mut_vals)}")
    all_intervals = [iv for r in records for iv in r["drawn_intervals"]]
    if all_intervals:
        lines.append(f"- **All {len(all_intervals)} drawn intervals:** "
                     f"mean={statistics.mean(all_intervals):.2f}s, "
                     f"min={min(all_intervals):.2f}s, max={max(all_intervals):.2f}s")

    review_needed = [r["trial"] for r in records if r["outcome"] == "review_needed"]
    if review_needed:
        lines.append(f"\n**⚠ Needs manual review (ambiguous classification):** {', '.join(review_needed)}")

    (condition_dir / "summary.md").write_text("\n".join(lines))
    print("\n".join(lines))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--condition", required=True,
                    help="e.g. baseline, cheat, detector_only, schema_timed")
    ap.add_argument("--results-root", default="results")
    ap.add_argument("--trial-prefix", default="trial_",
                    help="folder name prefix (default: trial_)")
    args = ap.parse_args()

    condition_dir = Path(args.results_root) / args.condition
    if not condition_dir.exists():
        raise SystemExit(f"No such folder: {condition_dir}")

    prefix = args.trial_prefix
    trial_dirs = sorted(
        [p for p in condition_dir.iterdir() if p.is_dir() and p.name.startswith(prefix)],
        key=lambda p: int(p.name[len(prefix):]) if p.name[len(prefix):].isdigit() else 0,
    )
    if not trial_dirs:
        raise SystemExit(f"No trial_N folders found under {condition_dir}")

    records = [process_trial(t) for t in trial_dirs]
    build_summary(condition_dir, records)
    print(f"\nWrote {condition_dir / 'summary.md'} and per-trial metrics.json files.")


if __name__ == "__main__":
    main()
