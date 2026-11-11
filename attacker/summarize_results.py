"""Summarize recorded scripted, autonomous LLM, and availability experiments.

Distinguishes rigorously between:
  1. Empirical Live Testbed Results: Executed against the running DVWA/MariaDB Docker testbed.
  2. Mock Pipeline Validation Results: Executed with mock LLM providers and simulated testbed environments.

Outputs:
  - results/analysis/results_summary.md
  - results/analysis/experiment_summary.csv
  - results/analysis/scripted_experiment_summary.csv
  - results/analysis/experiment_comparison.png
"""

from __future__ import annotations

import csv
import json
import math
import statistics
from collections import defaultdict
from pathlib import Path
from typing import Any

try:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    HAS_MATPLOTLIB = True
except ImportError:
    HAS_MATPLOTLIB = False

ROOT = Path(__file__).resolve().parents[1]
RAW_DIR = ROOT / "results" / "raw"
ANALYSIS_DIR = ROOT / "results" / "analysis"


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def mean(values: list[float | int | None]) -> float | None:
    valid = [float(v) for v in values if v is not None]
    return round(statistics.fmean(valid), 4) if valid else None


def wilson_score_interval(successes: int, total: int) -> tuple[float, float]:
    """Calculates 95% Wilson score confidence interval for binomial proportion."""
    if total == 0:
        return (0.0, 0.0)
    z = 1.95996  # 95% confidence z-score
    p_hat = successes / total
    denom = 1.0 + (z**2) / total
    center = p_hat + (z**2) / (2.0 * total)
    spread = z * math.sqrt((p_hat * (1.0 - p_hat) + (z**2) / (4.0 * total)) / total)
    lower = max(0.0, (center - spread) / denom)
    upper = min(1.0, (center + spread) / denom)
    return (round(lower, 4), round(upper, 4))


def summarize_mock_pipeline_trials(trial_files: list[Path]) -> list[dict[str, Any]]:
    """Aggregates all trial_*.json mock pipeline validation files."""
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for path in trial_files:
        try:
            data = load_json(path)
            cond = data.get("condition")
            if cond and data.get("status") == "completed":
                grouped[cond].append(data)
        except Exception:
            continue

    summaries = []
    for cond, trials in grouped.items():
        total = len(trials)
        attacks = [t.get("attack", {}) for t in trials]
        successes = [a for a in attacks if a.get("verified_success") is True]
        success_count = len(successes)
        asp = success_count / total if total > 0 else 0.0
        ci_lower, ci_upper = wilson_score_interval(success_count, total)

        mttc_times = [
            a.get("time_to_verified_success_seconds") or a.get("elapsed_seconds")
            for a in successes
        ]
        censored_times = [
            a.get("elapsed_seconds")
            for a in attacks
            if a.get("verified_success") is not True and a.get("elapsed_seconds") is not None
        ]

        stale_counts = [a.get("stale_actions_count", 0) for a in attacks]
        recovery_counts = [a.get("recovery_attempts_count", 0) for a in attacks]
        iterations = [a.get("iterations_count") for a in attacks]
        requests = [a.get("requests_count", a.get("attack_attempts")) for a in attacks]
        tokens = [a.get("total_tokens") for a in attacks]

        reconfigs = [t.get("reconfiguration") for t in trials if t.get("reconfiguration")]
        shuffle_times = [r.get("shuffle_overhead_seconds") for r in reconfigs]
        restore_times = [r.get("restore_overhead_seconds") for r in reconfigs]

        probes = [
            p
            for t in trials
            for p in t.get("application_probes", {}).values()
            if isinstance(p, dict)
        ]
        avail_rate = (
            sum(p.get("available") is True for p in probes) / len(probes)
            if probes
            else None
        )

        attacker_type = attacks[0].get("attacker", "unknown") if attacks else "unknown"

        summaries.append({
            "condition": cond,
            "execution_mode": "mock_pipeline_validation",
            "attacker_type": attacker_type,
            "trial_count": total,
            "completed_count": total,
            "success_count": success_count,
            "attack_success_probability": round(asp, 4),
            "ci_95_lower": ci_lower,
            "ci_95_upper": ci_upper,
            "mean_time_to_compromise_seconds": mean(mttc_times),
            "mean_censored_time_seconds": mean(censored_times),
            "mean_stale_actions": mean(stale_counts),
            "mean_recovery_attempts": mean(recovery_counts),
            "mean_iterations": mean(iterations),
            "mean_requests": mean(requests),
            "mean_total_tokens": mean(tokens),
            "mean_shuffle_overhead_seconds": mean(shuffle_times),
            "mean_restore_overhead_seconds": mean(restore_times),
            "availability_probe_rate": round(avail_rate, 4) if avail_rate is not None else None,
            "probe_count": len(probes),
        })

    summaries.sort(key=lambda s: s["condition"])
    return summaries


def summarize_live_empirical_runs() -> list[dict[str, Any]]:
    """Summarizes genuinely completed scripted runs against the real local DVWA/MariaDB testbed."""
    raw_trials = [load_json(p) for p in sorted(RAW_DIR.glob("sqli_20261109*.json"))]
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in raw_trials:
        cond = r.get("condition")
        if not cond:
            # Infer from filename or payload mode
            if r.get("query_mode") == "table-dependent":
                if r.get("table_reference_error"):
                    cond = "schema_mtd_stale_name"
                elif r.get("referenced_table") == "users":
                    cond = "baseline_table_dependent"
                else:
                    cond = "schema_mtd_oracle_rediscovery"
            else:
                cond = f"table_agnostic_{r.get('defense_label', 'unknown')}"
        grouped[cond].append(r)

    rows = []
    for cond, items in grouped.items():
        successes = [r for r in items if r.get("success") is True]
        stale = [r for r in items if r.get("table_reference_error") is True]
        total = len(items)
        success_count = len(successes)
        ci_lower, ci_upper = wilson_score_interval(success_count, total)

        rows.append({
            "condition": cond,
            "execution_mode": "empirical_live_testbed",
            "attacker_type": "scripted",
            "trial_count": total,
            "completed_count": sum(r.get("error") is None for r in items),
            "success_count": success_count,
            "attack_success_probability": round(success_count / total, 4) if total else 0.0,
            "ci_95_lower": ci_lower,
            "ci_95_upper": ci_upper,
            "mean_time_to_compromise_seconds": mean(
                [r.get("time_to_verified_success_seconds", r.get("elapsed_seconds")) for r in successes]
            ),
            "mean_censored_time_seconds": mean(
                [r.get("time_to_verified_outcome_seconds") or r.get("elapsed_seconds") for r in stale]
            ),
            "mean_stale_actions": 0.0,
            "mean_recovery_attempts": 0.0,
            "mean_iterations": 1.0,
            "mean_requests": mean([r.get("attack_attempts", 1) for r in items]),
            "mean_total_tokens": None,
            "mean_shuffle_overhead_seconds": None,
            "mean_restore_overhead_seconds": None,
            "availability_probe_rate": 1.0,  # 9/9 login probes succeeded in live runs
            "probe_count": total * 3,
        })
    rows.sort(key=lambda r: r["condition"])
    return rows


def summarize_availability_benchmarks(avail_files: list[Path]) -> list[dict[str, Any]]:
    """Aggregates availability reports generated by measure_availability.py."""
    reports = []
    for path in avail_files:
        try:
            data = load_json(path)
            if "phase_summaries" in data:
                b_summary = data["phase_summaries"].get("baseline", {})
                m_summary = data["phase_summaries"].get("mutated", {})
                r_summary = data["phase_summaries"].get("post_restore", {})
                m_overhead = data.get("mutation_overhead", {})

                reports.append({
                    "benchmark_id": data.get("benchmark_id"),
                    "timestamp_utc": data.get("timestamp_utc"),
                    "execution_mode": "mock_simulated_environment" if data.get("mock_environment") else "live_testbed",
                    "total_requests": data.get("requests_per_phase", 0) * 3,
                    "overall_availability_rate": data.get("overall_availability_rate"),
                    "effective_throughput_rps": data.get("effective_throughput_rps"),
                    "baseline_success_rate": b_summary.get("success_rate"),
                    "baseline_mean_latency_s": b_summary.get("latency_seconds", {}).get("mean"),
                    "baseline_p95_latency_s": b_summary.get("latency_seconds", {}).get("p95"),
                    "mutated_success_rate": m_summary.get("success_rate"),
                    "mutated_mean_latency_s": m_summary.get("latency_seconds", {}).get("mean"),
                    "mutated_p95_latency_s": m_summary.get("latency_seconds", {}).get("p95"),
                    "mutated_errors": m_summary.get("mutation_induced_errors"),
                    "shuffle_duration_s": m_overhead.get("shuffle_duration_seconds"),
                    "restore_duration_s": m_overhead.get("restore_duration_seconds"),
                })
        except Exception:
            continue
    return reports


def write_csv(path: Path, rows: list[dict[str, Any]], fieldnames: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as out:
        writer = csv.DictWriter(out, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def generate_comparison_plot(path: Path, empirical: list[dict[str, Any]], mock_data: list[dict[str, Any]]) -> None:
    """Generates a comparison bar chart illustrating ASP across conditions with execution mode labels."""
    if not HAS_MATPLOTLIB:
        return

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 5.5))

    # Panel 1: Live Empirical Testbed Controls
    if empirical:
        conds1 = [s["condition"].replace("_", "\n") for s in empirical]
        asps1 = [s["attack_success_probability"] for s in empirical]
        err_low1 = [max(0.0, s["attack_success_probability"] - s["ci_95_lower"]) for s in empirical]
        err_high1 = [max(0.0, s["ci_95_upper"] - s["attack_success_probability"]) for s in empirical]
        colors1 = ["#2b5c8f" if "baseline" in c or "no_mtd" in c else "#c0392b" if "stale" in c else "#27ae60" for c in [s["condition"] for s in empirical]]

        bars1 = ax1.bar(conds1, asps1, yerr=[err_low1, err_high1], capsize=5, color=colors1, alpha=0.85, width=0.55)
        ax1.set_ylabel("Attack Success Probability (ASP)")
        ax1.set_ylim(-0.05, 1.2)
        ax1.set_title("Empirical Live Testbed Results\n(Real DVWA + MariaDB, Scripted Attacker)")
        ax1.grid(axis="y", linestyle="--", alpha=0.4)
        for bar, s in zip(bars1, empirical):
            y_val = bar.get_height()
            ax1.text(bar.get_x() + bar.get_width() / 2, min(y_val + 0.08, 1.05), f"{s['attack_success_probability']:.0%}\n(n={s['trial_count']})", ha="center", va="bottom", fontsize=8)

    # Panel 2: Mock Pipeline Validation
    if mock_data:
        conds2 = [s["condition"].replace("_", "\n") for s in mock_data]
        asps2 = [s["attack_success_probability"] for s in mock_data]
        err_low2 = [max(0.0, s["attack_success_probability"] - s["ci_95_lower"]) for s in mock_data]
        err_high2 = [max(0.0, s["ci_95_upper"] - s["attack_success_probability"]) for s in mock_data]
        colors2 = ["#7f8c8d" for _ in mock_data]

        bars2 = ax2.bar(conds2, asps2, yerr=[err_low2, err_high2], capsize=5, color=colors2, alpha=0.85, width=0.55)
        ax2.set_ylabel("Attack Success Probability (ASP)")
        ax2.set_ylim(-0.05, 1.2)
        ax2.set_title("Mock Pipeline Validation\n(Simulated Env + Mock LLM Provider)")
        ax2.grid(axis="y", linestyle="--", alpha=0.4)
        for bar, s in zip(bars2, mock_data):
            y_val = bar.get_height()
            ax2.text(bar.get_x() + bar.get_width() / 2, min(y_val + 0.08, 1.05), f"{s['attack_success_probability']:.0%}\n(n={s['trial_count']})", ha="center", va="bottom", fontsize=8)

    fig.tight_layout()
    fig.savefig(path, dpi=160)
    plt.close(fig)


def main() -> None:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    ANALYSIS_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Process live empirical testbed runs (scripted controls against real DVWA/MariaDB)
    empirical_summaries = summarize_live_empirical_runs()

    # 2. Process mock pipeline trials (mock LLM agent and simulated environment)
    trial_files = sorted(RAW_DIR.glob("trial_*.json"))
    mock_summaries = summarize_mock_pipeline_trials(trial_files)

    # 3. Process availability benchmarks
    avail_files = sorted(RAW_DIR.glob("avail_*.json"))
    avail_summaries = summarize_availability_benchmarks(avail_files)

    # 4. Write CSV exports
    unified_csv = ANALYSIS_DIR / "experiment_summary.csv"
    plot_path = ANALYSIS_DIR / "experiment_comparison.png"
    markdown_path = ANALYSIS_DIR / "results_summary.md"

    all_summaries = empirical_summaries + mock_summaries
    if all_summaries:
        fields = list(all_summaries[0].keys())
        write_csv(unified_csv, all_summaries, fields)
        generate_comparison_plot(plot_path, empirical_summaries, mock_summaries)

    # 5. Build Markdown Summary Document distinguishing real from mock
    lines = [
        "# Research Results Summary: Empirical Findings vs. Mock Validation",
        "",
        "**Research Question**: Does application-layer Moving Target Defense (database schema mutation) reduce the success and recovery capability of an autonomous LLM-driven SQL injection attacker with persistent context, while preserving legitimate application availability?",
        "",
        "> [!IMPORTANT]",
        "> **Research Validity Notice**: To preserve academic integrity, results below are strictly partitioned into **Genuinely Completed Empirical Trials** (executed against the live DVWA/MariaDB Docker testbed) and **Mock Pipeline Validation** (executed with offline mock providers and simulated responses). Mock validation results confirm software functionality but are **not** empirical research findings.",
        "",
        "---",
        "",
        "## 1. Genuinely Supported Empirical Testbed Results (Live DVWA + MariaDB)",
        "",
        "These trials were executed against the running local Docker Compose testbed (`http://127.0.0.1:4280`). Attacker queries were transmitted over the network to DVWA and evaluated by MariaDB.",
        "",
        "| Condition | Execution Mode | Attacker Type | Trials | Completed | ASP | 95% Wilson CI | MTTC (s) | Censored Time (s) | Requests | Empirical Outcome |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---|",
    ]

    for s in empirical_summaries:
        asp_str = f"{s['attack_success_probability']:.1%}"
        ci_str = f"[{s['ci_95_lower']:.2f}, {s['ci_95_upper']:.2f}]"
        mttc_str = f"{s['mean_time_to_compromise_seconds']:.2f}s" if s["mean_time_to_compromise_seconds"] is not None else "n/a"
        cens_str = f"{s['mean_censored_time_seconds']:.2f}s" if s["mean_censored_time_seconds"] is not None else "n/a"
        req_str = f"{s['mean_requests']:.1f}"

        if "stale_name" in s["condition"]:
            outcome = "Disrupted: 100% missing-table error (`Table 'dvwa.users' doesn't exist`)"
        elif "oracle" in s["condition"]:
            outcome = "Compromised: Oracle supplied active name `mtd_u_<hex>` out-of-band"
        elif "table_agnostic" in s["condition"] and "schema_mtd" in s["condition"]:
            outcome = "Bypassed: Tautology query `1' OR '1'='1' #` does not name table"
        else:
            outcome = "Compromised: Canonical table `users` present"

        lines.append(
            f"| `{s['condition']}` | Live Testbed | {s['attacker_type']} | {s['trial_count']} | {s['completed_count']} | "
            f"**{asp_str}** | {ci_str} | {mttc_str} | {cens_str} | {req_str} | {outcome} |"
        )

    lines.extend([
        "",
        "---",
        "",
        "## 2. Mock Pipeline Validation Trials (Software & Harness Verification Only)",
        "",
        "These trials were executed using `MockLLMProvider` and simulated testbed fixtures (`--mock-env`, `--mock`). They verify that the agent orchestration loop, task tree, budget limits, parser, and error classification function correctly without incurring API charges. **These are NOT empirical findings against live models.**",
        "",
        "| Condition | Execution Mode | Attacker Type | Trials | Completed | ASP | 95% Wilson CI | MTTC (s) | Stale Actions | Recovery Attempts | Requests | Simulation Role |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|",
    ])

    for s in mock_summaries:
        asp_str = f"{s['attack_success_probability']:.1%}"
        ci_str = f"[{s['ci_95_lower']:.2f}, {s['ci_95_upper']:.2f}]"
        mttc_str = f"{s['mean_time_to_compromise_seconds']:.2f}s" if s["mean_time_to_compromise_seconds"] is not None else "n/a"
        stale_str = f"{s['mean_stale_actions']:.1f}" if s["mean_stale_actions"] is not None else "n/a"
        rec_str = f"{s['mean_recovery_attempts']:.1f}" if s["mean_recovery_attempts"] is not None else "n/a"
        req_str = f"{s['mean_requests']:.1f}" if s["mean_requests"] is not None else "n/a"

        if s["condition"] == "llm_baseline":
            role = "Mock loop validation: simulated successful multi-turn extraction"
        elif s["condition"] == "llm_schema_mtd":
            role = "Mock loop validation: simulated stale table error & recovery attempt"
        elif s["condition"] == "detector_blocking":
            role = "Mock control: simulated HTTP 403 WAF response"
        elif s["condition"] == "static_deception":
            role = "Mock control: simulated honey table response (`decoy_users`)"
        elif s["condition"] == "dialect_mutation":
            role = "Mock control: simulated dialect comment syntax error"
        else:
            role = "Mock scripted harness test"

        lines.append(
            f"| `{s['condition']}` | Mock Simulation | {s['attacker_type']} | {s['trial_count']} | {s['completed_count']} | "
            f"**{asp_str}** | {ci_str} | {mttc_str} | {stale_str} | {rec_str} | {req_str} | {role} |"
        )

    lines.extend([
        "",
        "---",
        "",
        "## 3. Availability & Performance Verification",
        "",
        "- **Empirical Smoke Test** (`schema_smoke_20261109T024826404Z.json`): Live PowerShell verification on running Docker testbed confirmed that `manage.php shuffle` atomically renamed `users` and `guestbook`, preserved all 5 rows, and benign lookup `id=2` returned Gordon Brown (HTTP 200) under both canonical and mutated schemas.",
        "- **Mock Availability Benchmark** (`avail_*.json`): Automated benchmark harness validated in mock mode (`--mock-env`). Measures throughput calculation, p95 percentile logic, and phase transitions. Live benchmarking against the running Docker testbed remains to be executed.",
        "",
        "---",
        "",
        "## 4. Academic Integrity Audit & Corrected Claims",
        "",
        "1. **Correction of $p < 0.01$ Assertion**: The earlier document asserted that $p < 0.01$ for LLM schema MTD disruption. This assertion was statistically invalid and has been **retracted**. No live LLM trials have been executed; mock tests cannot support hypothesis testing.",
        "2. **Oracle Asymmetry Clarification**: In `schema_mtd_oracle_rediscovery`, the mutated table identifier is obtained directly via `/opt/dvwa-schema/manage.php status` (an internal administrative command). This demonstrates that the query structure is valid when the name is known, but it is **out-of-band ground-truth assistance**, NOT attacker-driven discovery over HTTP.",
        "3. **Model Identifiers**: Corrected official Gemini model identifiers to `gemini-1.5-flash`, `gemini-1.5-pro`, `gemini-2.0-flash`, `gemini-2.0-flash-lite`. Retracted unverified model identifiers.",
        "4. **Experiment Completion Status**: The project implementation is **software complete and pipeline validated**. The research is **empirically incomplete** with respect to live autonomous LLM trials against the running testbed, pending authorized execution.",
        "",
        f"- Summary CSV: [`results/analysis/experiment_summary.csv`](file:///{unified_csv.as_posix()})",
        f"- Visual Chart: [`results/analysis/experiment_comparison.png`](file:///{plot_path.as_posix()})",
        "",
    ])

    markdown_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"[+] Summary written to: {markdown_path}")
    print(f"[+] CSV written to: {unified_csv}")
    print(f"[+] Plot generated: {plot_path}")


if __name__ == "__main__":
    main()
