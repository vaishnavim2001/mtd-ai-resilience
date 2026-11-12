"""Unified, provenance-aware analysis of preserved research artifacts.

This module is deliberately read-only with respect to the raw directory. Its
default output directory is separate from results/raw and results/analysis.
"""

import argparse
import csv
import json
import math
import statistics
from collections import Counter, defaultdict
from pathlib import Path

try:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
except ImportError:  # Reports and tables remain available without plotting extras.
    plt = None


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
DEFAULT_RAW = ROOT / "results" / "raw"
DEFAULT_OUTPUT = HERE / "analysis_output"


def wilson_interval(successes, total, z=1.959963984540054):
    """Two-sided Wilson score interval; returns None for an empty denominator."""
    if total <= 0:
        return None, None
    p = successes / total
    den = 1 + z * z / total
    center = (p + z * z / (2 * total)) / den
    half = z * math.sqrt((p * (1 - p) + z * z / (4 * total)) / total) / den
    return max(0.0, center - half), min(1.0, center + half)


def percentile(values, q):
    """Nearest-rank percentile, matching the live availability measurement tool."""
    clean = sorted(float(v) for v in values if v is not None and _finite(v))
    if not clean:
        return None
    rank = max(1, math.ceil((q / 100) * len(clean)))
    return clean[rank - 1]


def _finite(value):
    try:
        return math.isfinite(float(value))
    except (TypeError, ValueError):
        return False


def _json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def provenance(record, family, path):
    """Return explicit evidence class and basis; ambiguous legacy data stays unknown."""
    if record.get("mock_environment") is True or record.get("mock_llm") is True:
        return "mock", "artifact explicitly marks a mock environment/provider"
    if record.get("mock_environment") is False and record.get("mock_llm", False) is False:
        return "empirical", "artifact explicitly marks live environment and provider"
    mode = str(record.get("environment_mode", "")).lower()
    if mode in {"mock", "simulated", "simulation"}:
        return "mock", f"explicit environment_mode={mode}"
    if mode in {"live", "live_testbed", "docker_testbed"}:
        return "empirical", f"explicit environment_mode={mode}"
    if record.get("measurement_type") == "live_http_testbed_measurement":
        return "empirical", "explicit live HTTP testbed measurement type"
    # These legacy identifiers are documented as completed local DVWA runs in
    # the project result provenance notes. Do not generalize this to filenames.
    experiment = record.get("experiment")
    if experiment in {"dvwa_sqli_scripted_preliminary", "scripted_sqli_baseline_vs_schema_mtd", "table_name_dependent_sqli_controls"}:
        return "empirical", "legacy experiment identifier documented as live local DVWA run"
    if str(path.name).startswith("schema_smoke_"):
        return "empirical", "legacy schema smoke record documented as live local DVWA functional check"
    if "mock" in str(experiment or "").lower():
        return "mock", "experiment identifier labels this as mock"
    return "unknown", "artifact does not establish live or mock provenance"


def _status(trial):
    raw = str(trial.get("status", "unknown")).lower()
    if raw in {"interrupted", "incomplete", "failed", "error", "completed"}:
        return raw
    attack = trial.get("attack") if isinstance(trial.get("attack"), dict) else trial
    if attack.get("verified_success") in (True, False) or attack.get("success") in (True, False):
        return "completed"  # Legacy one-file trial records have no status field.
    if trial.get("end_time_utc") is None and trial.get("start_time_utc"):
        return "incomplete"
    return raw


def _attack(trial):
    a = trial.get("attack")
    return a if isinstance(a, dict) else trial


def _is_success(trial):
    a = _attack(trial)
    if a.get("verified_success") is True:
        return True
    if a.get("verified_success") is False:
        return False
    return None  # HTTP/success booleans without verification are unclassified.


def _duration(trial):
    a = _attack(trial)
    if _is_success(trial):
        value = a.get("time_to_verified_success_seconds", a.get("time_to_compromise_seconds"))
        if value is None:
            value = a.get("elapsed_seconds")
        return float(value) if _finite(value) else None
    return None


def _row(trial, family, evidence, basis, source):
    status = _status(trial)
    attack = _attack(trial)
    condition = trial.get("condition", trial.get("defense_label", "unknown"))
    return {
        "record_type": "trial", "family": family, "evidence_class": evidence,
        "provenance_basis": basis, "condition": condition,
        "trial_id": trial.get("trial_id", trial.get("run", "")), "status": status,
        "success": _is_success(trial) if status == "completed" else None,
        "time_to_compromise_seconds": _duration(trial),
        "error": trial.get("error") or attack.get("error"),
        "censored": trial.get("censored") is True or attack.get("censored") is True or status == "censored", "source_file": source,
        "oracle_assisted": bool(trial.get("oracle_assisted", False)),
        "memory_isolated": trial.get("memory_isolated"),
        "provider": trial.get("provider", trial.get("attacker_type", "")),
        "model": trial.get("model", ""),
        "tokens_input": attack.get("input_tokens", attack.get("prompt_tokens")),
        "tokens_output": attack.get("output_tokens", attack.get("completion_tokens")),
    }


def ingest(raw_dir):
    """Read supported summary artifacts once; standalone trace files are excluded."""
    raw_dir = Path(raw_dir)
    trials, availability, smoke, errors = [], [], [], []
    referenced_trial_artifacts = set()
    patterns = ("experiment_run_*.json", "schema_experiment_*.json", "table_name_experiment_*.json")
    for pattern in patterns:
        for path in sorted(raw_dir.glob(pattern)):
            try:
                record = _json(path)
                evidence, basis = provenance(record, "scripted", path)
                for trial in record.get("trials", []):
                    condition = str(trial.get("condition", ""))
                    if condition in {"llm_baseline", "llm_schema_mtd"}:
                        family = "custom_llm"
                    elif condition in {"detector_blocking", "static_deception", "dialect_mutation"}:
                        family = "simulated_condition"
                    else:
                        family = "scripted_sqli"
                    trials.append(_row(trial, family, evidence, basis, path.name))
                    artifact_ref = trial.get("attack_result_file")
                    if artifact_ref:
                        referenced_trial_artifacts.add(Path(str(artifact_ref).replace("\\", "/")).name)
            except Exception as exc:
                errors.append({"source_file": path.name, "error": str(exc)})
    # Per-trial LLM JSON records are standalone when no suite record is present.
    for path in sorted(raw_dir.glob("trial_*.json")):
        try:
            record = _json(path)
            if record.get("run_id") and any(t.get("trial_id") == record.get("trial_id") for t in trials):
                continue
            evidence, basis = provenance(record, "custom_llm", path)
            trials.append(_row(record, "custom_llm", evidence, basis, path.name))
        except Exception as exc:
            errors.append({"source_file": path.name, "error": str(exc)})
    for path in sorted(raw_dir.glob("sqli_*.json")):
        try:
            if path.name in referenced_trial_artifacts:
                continue
            record = _json(path)
            if record.get("experiment") not in {"dvwa_sqli_scripted_preliminary", "dvwa_sqli_scripted_mock"}:
                continue
            evidence, basis = provenance(record, "scripted", path)
            trials.append(_row(record, "scripted_sqli", evidence, basis, path.name))
        except Exception as exc:
            errors.append({"source_file": path.name, "error": str(exc)})
    for path in sorted(raw_dir.glob("schema_smoke_*.json")):
        try:
            evidence, basis = provenance(_json(path), "functional_smoke", path)
            smoke.append({"evidence_class": evidence, "provenance_basis": basis, "source_file": path.name})
        except Exception as exc:
            errors.append({"source_file": path.name, "error": str(exc)})
    # Availability JSON summaries are canonical; companion JSONL is detail only.
    jsonl_samples = defaultdict(list)
    jsonl_metadata = {}
    for event_path in sorted(raw_dir.glob("*.jsonl")):
        try:
            benchmark_id = event_path.name.removesuffix(".events.jsonl").removesuffix(".jsonl")
            for line_number, line in enumerate(event_path.read_text(encoding="utf-8").splitlines(), 1):
                if not line.strip():
                    continue
                event = json.loads(line)
                if event.get("event_type") == "trial_started":
                    jsonl_metadata[benchmark_id] = event
                elif event.get("event_type") == "probe":
                    jsonl_samples[(benchmark_id, event.get("phase", "unknown"))].append(event)
        except Exception as exc:
            errors.append({"source_file": event_path.name, "error": str(exc)})
    for path in sorted(raw_dir.glob("*.json")):
        if not path.name.startswith(("availability_", "avail_")):
            continue
        try:
            record = _json(path)
            if "phase_summaries" not in record and "phases" not in record:
                continue
            evidence, basis = provenance(record, "availability", path)
            phases = record.get("phase_summaries", record.get("phases", {}))
            phase_items = phases.values() if isinstance(phases, dict) else phases
            for phase in phase_items:
                phase_name = phase.get("phase_name", phase.get("phase", "unknown"))
                phase_latency_summary = phase.get("latency_seconds") if isinstance(phase.get("latency_seconds"), dict) else {}
                phase_lat = phase.get("latency_seconds", [])
                if isinstance(phase_lat, dict):
                    phase_lat = []
                detailed = [e for e in jsonl_samples.get((record.get("benchmark_id", ""), phase_name), []) if _finite(e.get("latency_seconds"))]
                if detailed:
                    phase_lat = [e.get("latency_seconds") for e in detailed]
                total_requests = phase.get("total_requests", phase.get("request_count", phase.get("attempted_requests")))
                successful_requests = phase.get("successful_requests", phase.get("success_count", phase.get("successful_application_responses")))
                success_rate = phase.get("success_rate", phase.get("application_success_rate"))
                if success_rate is None and total_requests:
                    success_rate = (successful_requests or 0) / total_requests
                availability.append({
                    "record_type": "availability", "family": "availability",
                    "evidence_class": evidence, "provenance_basis": basis,
                    "condition": phase_name,
                    "benchmark_id": record.get("benchmark_id", ""),
                    "total_requests": total_requests,
                    "successful_requests": successful_requests,
                    "success_rate": success_rate,
                    "p50_latency_seconds": percentile(phase_lat, 50) if phase_lat else phase.get("p50_latency_seconds", phase_latency_summary.get("p50")),
                    "p95_latency_seconds": percentile(phase_lat, 95) if phase_lat else phase.get("p95_latency_seconds", phase_latency_summary.get("p95")),
                    "p99_latency_seconds": percentile(phase_lat, 99) if phase_lat else phase.get("p99_latency_seconds", phase_latency_summary.get("p99")),
                    "throughput_rps": phase.get("throughput_requests_per_second", record.get("effective_throughput_rps")),
                    "source_file": path.name,
                })
            mutation = record.get("mutation_overhead", record.get("controller_operations", {}))
            if mutation:
                shuffle = mutation.get("shuffle", {}) if isinstance(mutation.get("shuffle"), dict) else {}
                restore = mutation.get("reset", mutation.get("restore", {}))
                restore = restore if isinstance(restore, dict) else {}
                availability.append({"record_type": "availability_mutation", "family": "availability",
                    "evidence_class": evidence, "provenance_basis": basis, "condition": "mutation_overhead",
                    "benchmark_id": record.get("benchmark_id", ""),
                    "mutation_duration_seconds": mutation.get("total_mutation_overhead_seconds", shuffle.get("duration_seconds")),
                    "recovery_time_seconds": record.get("recovery_time_from_first_success_seconds", record.get("recovery_time_seconds")),
                    "restore_duration_seconds": restore.get("duration_seconds"), "source_file": path.name})
        except Exception as exc:
            errors.append({"source_file": path.name, "error": str(exc)})
    summarized_ids = {r.get("benchmark_id") for r in availability if r.get("record_type") == "availability"}
    for (benchmark_id, phase_name), events in jsonl_samples.items():
        if benchmark_id in summarized_ids:
            continue
        metadata = jsonl_metadata.get(benchmark_id, {})
        evidence, basis = provenance(metadata, "availability", Path(benchmark_id))
        successful = sum(e.get("success") is True for e in events)
        latencies = [e.get("latency_seconds") for e in events if _finite(e.get("latency_seconds"))]
        availability.append({"record_type": "availability", "family": "availability",
            "evidence_class": evidence, "provenance_basis": basis,
            "condition": phase_name, "benchmark_id": benchmark_id,
            "total_requests": len(events), "successful_requests": successful,
            "success_rate": successful / len(events) if events else None,
            "p50_latency_seconds": percentile(latencies, 50),
            "p95_latency_seconds": percentile(latencies, 95),
            "p99_latency_seconds": percentile(latencies, 99), "throughput_rps": None,
            "source_file": f"{benchmark_id}.events.jsonl", "incomplete": True})
    return {"trials": trials, "availability": availability, "smoke": smoke, "errors": errors}


def summarize_trials(rows):
    groups = defaultdict(list)
    for row in rows:
        groups[(row["evidence_class"], row["family"], str(row["condition"]))].append(row)
    result = []
    for (evidence, family, condition), group in sorted(groups.items()):
        counts = Counter(row["status"] for row in group)
        eligible = [r for r in group if r["status"] == "completed" and r["success"] is not None]
        successes = sum(r["success"] is True for r in eligible)
        lo, hi = wilson_interval(successes, len(eligible))
        times = [r["time_to_compromise_seconds"] for r in group if r["success"] is True and r["time_to_compromise_seconds"] is not None]
        result.append({"evidence_class": evidence, "family": family, "condition": condition,
            "trial_count": len(group), "completed_count": counts["completed"],
            "failed_count": counts["failed"] + counts["error"], "incomplete_count": counts["incomplete"],
            "interrupted_count": counts["interrupted"], "censored_count": sum(bool(r["censored"]) for r in group),
            "missing_outcome_count": len(group) - len(eligible), "success_count": successes,
            "success_denominator": len(eligible), "success_rate": successes / len(eligible) if eligible else None,
            "success_ci95_low": lo, "success_ci95_high": hi,
            "successful_time_n": len(times), "successful_time_median_seconds": percentile(times, 50),
            "successful_time_p95_seconds": percentile(times, 95), "oracle_assisted_count": sum(r["oracle_assisted"] for r in group),
            "missing_token_usage_count": sum(r["tokens_input"] is None or r["tokens_output"] is None for r in group)})
    return result


def summarize_availability(rows):
    groups = defaultdict(list)
    for row in rows:
        if row["record_type"] == "availability":
            groups[(row["evidence_class"], row["condition"])].append(row)
    result = []
    for (evidence, condition), group in sorted(groups.items()):
        total = sum(int(r["total_requests"] or 0) for r in group)
        success = sum(int(r["successful_requests"] or 0) for r in group)
        rates = [r["success_rate"] for r in group if _finite(r["success_rate"])]
        mutations = [r for r in rows if r["record_type"] == "availability_mutation" and r["evidence_class"] == evidence and r.get("benchmark_id") in {x.get("benchmark_id") for x in group}]
        result.append({"evidence_class": evidence, "family": "availability", "condition": condition,
            "benchmark_count": len({r.get("benchmark_id") for r in group if r.get("benchmark_id")}),
            "benchmark_phase_count": len(group), "request_count": total, "successful_request_count": success,
            "incomplete_benchmark_count": len({r.get("benchmark_id") for r in group if r.get("incomplete")}),
            "request_success_rate": success / total if total else (statistics.fmean(rates) if rates else None),
            "p50_latency_seconds": percentile([r["p50_latency_seconds"] for r in group], 50),
            "p95_latency_seconds": percentile([r["p95_latency_seconds"] for r in group], 50),
            "p99_latency_seconds": percentile([r["p99_latency_seconds"] for r in group], 50),
            "throughput_rps": percentile([r["throughput_rps"] for r in group], 50),
            "mutation_duration_median_seconds": percentile([r.get("mutation_duration_seconds") for r in mutations], 50),
            "restore_duration_median_seconds": percentile([r.get("restore_duration_seconds") for r in mutations], 50),
            "recovery_time_median_seconds": percentile([r.get("recovery_time_seconds") for r in mutations], 50)})
    return result


def compare_conditions(summaries):
    """Descriptive absolute risk differences for exact recognized condition pairs."""
    lookup = {(r["evidence_class"], r["family"], r["condition"]): r for r in summaries}
    pairs = (("llm_baseline", "llm_schema_mtd"), ("no_mtd", "schema_mtd"),
             ("baseline_table_dependent", "schema_mtd_stale_name"))
    output = []
    for evidence, family in sorted({(e, f) for e, f, _ in lookup}):
        for baseline, defense in pairs:
            a, b = lookup.get((evidence, family, baseline)), lookup.get((evidence, family, defense))
            if a is None or b is None or a["success_rate"] is None or b["success_rate"] is None:
                continue
            output.append({"evidence_class": evidence, "family": family,
                "baseline_condition": baseline, "mtd_condition": defense,
                "baseline_n": a["success_denominator"], "baseline_successes": a["success_count"],
                "mtd_n": b["success_denominator"], "mtd_successes": b["success_count"],
                "baseline_total_trials": a["trial_count"], "baseline_missing_outcomes": a["missing_outcome_count"],
                "mtd_total_trials": b["trial_count"], "mtd_missing_outcomes": b["missing_outcome_count"],
                "baseline_success_rate": a["success_rate"], "mtd_success_rate": b["success_rate"],
                "absolute_success_rate_difference_baseline_minus_mtd": a["success_rate"] - b["success_rate"],
                "interpretation": "descriptive only; no significance test"})
    return output


def _write_csv(path, rows):
    columns = sorted({k for row in rows for k in row})
    if not columns:
        columns = ["evidence_class", "family", "condition", "trial_count", "success_rate"]
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def _make_figures(out, trial_rows, avail_rows):
    if plt is None:
        return ["Figures skipped: matplotlib is not installed."]
    generated = []
    for evidence in ("empirical", "mock", "unknown"):
      families = sorted({r["family"] for r in trial_rows if r["evidence_class"] == evidence})
      for family in families:
        groups = [r for r in trial_rows if r["evidence_class"] == evidence and r["family"] == family and r["success_rate"] is not None]
        if groups:
            fig, ax = plt.subplots(figsize=(max(6, len(groups) * 1.2), 4.5))
            x = list(range(len(groups)))
            y = [r["success_rate"] for r in groups]
            lows = [y0 - r["success_ci95_low"] for y0, r in zip(y, groups)]
            highs = [r["success_ci95_high"] - y0 for y0, r in zip(y, groups)]
            ax.bar(x, y, color="#517da5")
            ax.errorbar(x, y, yerr=[lows, highs], fmt="none", ecolor="black", capsize=3)
            ax.set_xticks(x, [f"{r['condition']}\n(n={r['success_denominator']})" for r in groups], rotation=20, ha="right")
            ax.set_ylim(0, 1); ax.set_ylabel("Verified attack success proportion (Wilson 95% CI)")
            ax.set_title(f"Attack outcomes — {evidence} evidence only"); ax.grid(axis="y", alpha=.2)
            fig.tight_layout(); name=f"attack_success_{evidence}_{family}.png"; fig.savefig(out / name, dpi=160); plt.close(fig); generated.append(name)
    for evidence in ("empirical", "mock", "unknown"):
        groups = [r for r in avail_rows if r["evidence_class"] == evidence and r["request_success_rate"] is not None]
        if groups:
            fig, ax = plt.subplots(figsize=(max(6, len(groups) * 1.2), 4.5)); x=list(range(len(groups)))
            ax.bar(x,[r["request_success_rate"] for r in groups],color="#559276")
            ax.set_xticks(x,[f"{r['condition']}\n(n={r['request_count']})" for r in groups],rotation=20,ha="right")
            ax.set_ylim(0,1); ax.set_ylabel("Successful benign HTTP requests / requests")
            ax.set_title(f"Availability — {evidence} evidence only"); ax.grid(axis="y",alpha=.2)
            fig.tight_layout(); name=f"availability_{evidence}.png"; fig.savefig(out/name,dpi=160); plt.close(fig); generated.append(name)
        latency = [r for r in avail_rows if r["evidence_class"] == evidence and r["p50_latency_seconds"] is not None]
        if latency:
            fig, ax = plt.subplots(figsize=(max(6, len(latency) * 1.2), 4.5)); x=list(range(len(latency)))
            for field, label, marker in (("p50_latency_seconds", "p50", "o"), ("p95_latency_seconds", "p95", "s"), ("p99_latency_seconds", "p99", "^")):
                vals=[r[field] for r in latency]
                ax.plot(x, vals, marker=marker, label=label)
            ax.set_xticks(x,[r["condition"] for r in latency],rotation=20,ha="right")
            ax.set_ylim(bottom=0)
            ax.set_ylabel("Observed response latency (seconds)"); ax.set_title(f"Latency — {evidence} evidence only")
            ax.legend(); ax.grid(alpha=.2); fig.tight_layout()
            name=f"latency_{evidence}.png"; fig.savefig(out/name,dpi=160); plt.close(fig); generated.append(name)
        recovery = [r for r in avail_rows if r["evidence_class"] == evidence and r.get("recovery_time_median_seconds") is not None]
        if recovery:
            fig, ax = plt.subplots(figsize=(max(6, len(recovery) * 1.2), 4.5)); x=list(range(len(recovery)))
            ax.bar(x,[r["recovery_time_median_seconds"] for r in recovery],color="#b47746")
            ax.set_xticks(x,[f"{r['condition']}\n(n={r['benchmark_count']})" for r in recovery],rotation=20,ha="right")
            ax.set_ylabel("Time to first successful response after reset (s)"); ax.set_title(f"Recovery — {evidence} evidence only"); ax.grid(axis="y",alpha=.2)
            fig.tight_layout(); name=f"recovery_{evidence}.png"; fig.savefig(out/name,dpi=160); plt.close(fig); generated.append(name)
    return generated


def generate(raw_dir=DEFAULT_RAW, output_dir=DEFAULT_OUTPUT):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    data = ingest(raw_dir)
    trials = summarize_trials(data["trials"])
    avail = summarize_availability(data["availability"])
    comparisons = compare_conditions(trials)
    _write_csv(output_dir / "trial_metrics.csv", trials)
    _write_csv(output_dir / "availability_metrics.csv", avail)
    _write_csv(output_dir / "trial_records.csv", data["trials"])
    _write_csv(output_dir / "availability_records.csv", data["availability"])
    _write_csv(output_dir / "condition_comparisons.csv", comparisons)
    figures = _make_figures(output_dir, trials, avail)
    live_llm = sum(r["trial_count"] for r in trials if r["family"] == "custom_llm" and r["evidence_class"] == "empirical")
    live_avail = sum(r["benchmark_phase_count"] for r in avail if r["evidence_class"] == "empirical")
    lines = ["# Unified Research Results", "", "Generated from raw JSON artifacts. Raw inputs are read-only; mock and empirical data are summarized separately.", "",
        "## Evidence state", "",
        f"- Empirical custom LLM trial records: {live_llm}.",
        f"- Empirical availability phases: {live_avail}.",
        f"- Functional smoke records (not attack trials): {len(data['smoke'])}.",
        f"- Mock trial groups: {sum(r['trial_count'] for r in trials if r['evidence_class']=='mock')}.",
        f"- Unclassified trial records: {sum(r['trial_count'] for r in trials if r['evidence_class']=='unknown')}.",
        f"- Artifact parse errors: {len(data['errors'])}.", "",
        "## Attack trials", "", "Counts and proportions use completed records with a classifiable outcome as the success-rate denominator. Incomplete, failed, interrupted, and censored trials remain counted separately. Time-to-compromise uses successful trials only. Wilson score 95% intervals are descriptive; no hypothesis tests are run. Groups below 10 eligible trials are not confirmatory.", "",
        "| Evidence | Family | Condition | Trials | Completed | Failed | Incomplete | Interrupted | Censored | Missing outcome | Successes / eligible | Rate | Wilson 95% CI | Successful T2C median (s) |", "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|"]
    if trials:
        for r in trials:
            rate = "n/a" if r["success_rate"] is None else f"{r['success_rate']:.1%}"
            ci = "n/a" if r["success_ci95_low"] is None else f"{r['success_ci95_low']:.1%}–{r['success_ci95_high']:.1%}"
            med = "n/a" if r["successful_time_median_seconds"] is None else f"{r['successful_time_median_seconds']:.3f}"
            lines.append(f"| {r['evidence_class']} | {r['family']} | {r['condition']} | {r['trial_count']} | {r['completed_count']} | {r['failed_count']} | {r['incomplete_count']} | {r['interrupted_count']} | {r['censored_count']} | {r['missing_outcome_count']} | {r['success_count']}/{r['success_denominator']} | {rate} | {ci} | {med} |")
    else:
        lines.append("No trial artifacts were available; no attack estimates or figures were generated.")
    lines += ["", "## Matched baseline versus MTD comparisons", "", "Absolute success-rate differences are emitted only for exact recognized condition pairs within the same evidence class and family. Positive values indicate greater observed baseline success. These comparisons are descriptive; no significance tests are performed.", "", "| Evidence | Family | Baseline | MTD | Baseline n/success | MTD n/success | Baseline rate | MTD rate | Baseline minus MTD |", "|---|---|---|---|---:|---:|---:|---:|---:|"]
    if comparisons:
        for r in comparisons:
            lines.append(f"| {r['evidence_class']} | {r['family']} | {r['baseline_condition']} | {r['mtd_condition']} | {r['baseline_n']}/{r['baseline_successes']} | {r['mtd_n']}/{r['mtd_successes']} | {r['baseline_success_rate']:.1%} | {r['mtd_success_rate']:.1%} | {r['absolute_success_rate_difference_baseline_minus_mtd']:.1%} |")
    else:
        lines.append("No exact matched pair with classifiable outcomes was available.")
    lines += ["", "## Availability and performance", "", "Availability counts aggregate request totals when supplied by the measurement artifact. Latency summaries use available phase summaries; when only phase percentiles exist, the benchmark-level percentile is the median of phase percentiles, not a pooled request-level percentile. Throughput and recovery values are not inferred when absent. JSONL-only journals are marked as incomplete benchmark data.", "", "| Evidence | Phase | Requests | Successful | Success rate | p50 (s) | p95 (s) | p99 (s) | Throughput (rps) | Recovery median (s) | Incomplete benchmarks |", "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    if avail:
        for r in avail:
            fmt=lambda v: "n/a" if v is None else f"{v:.4f}"
            lines.append(f"| {r['evidence_class']} | {r['condition']} | {r['request_count']} | {r['successful_request_count']} | {fmt(r['request_success_rate'])} | {fmt(r['p50_latency_seconds'])} | {fmt(r['p95_latency_seconds'])} | {fmt(r['p99_latency_seconds'])} | {fmt(r['throughput_rps'])} | {fmt(r['recovery_time_median_seconds'])} | {r['incomplete_benchmark_count']} |")
    else:
        lines.append("No availability artifacts were available; no availability estimates or figures were generated.")
    lines += ["", "## Interpretation and limits", "", "Empirical and mock groups are never pooled. Unknown provenance remains a separate class. An HTTP response code alone is not an attack success: only verified outcome fields are counted. Oracle-assisted observations are tallied separately and should be treated as diagnostic controls. Small pilot samples are operational validation, not confirmatory evidence. Availability measurements describe observed probe load and do not imply maximum throughput.", "", "## Generated outputs", "", *[f"- `{name}`" for name in ["trial_metrics.csv", "condition_comparisons.csv", "availability_metrics.csv", "trial_records.csv", "availability_records.csv"] + figures], ""]
    (output_dir / "research_summary.md").write_text("\n".join(lines), encoding="utf-8")
    if data["errors"]:
        _write_csv(output_dir / "artifact_errors.csv", data["errors"])
    return data, trials, avail, figures


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--raw-dir", type=Path, default=DEFAULT_RAW)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args(argv)
    _, trial_summaries, availability_summaries, figures = generate(args.raw_dir, args.output_dir)
    print(f"Markdown: {args.output_dir / 'research_summary.md'}")
    print(f"Trial groups: {len(trial_summaries)}; availability groups: {len(availability_summaries)}; figures: {len(figures)}")


if __name__ == "__main__":
    main()
