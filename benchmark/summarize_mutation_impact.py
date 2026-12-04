#!/usr/bin/env python3
"""
Summarize mutation impact benchmark results.
Reads one or more CSV files and prints mean ± SD for each condition.

Usage:
  python summarize_mutation_impact.py results/*.csv
"""

import csv
import statistics
import sys
from collections import defaultdict


def summarize(files):
    # Group rows by (mode, interval)
    groups = defaultdict(list)
    for fname in files:
        with open(fname) as f:
            reader = csv.DictReader(f)
            for row in reader:
                key = (row["mode"], row["interval_s"])
                groups[key].append(row)

    print(f"{'Condition':<25} {'Trials':>6} "
          f"{'Fail Rate':>12} {'Mut CLI (ms)':>14} {'Mut Srv (ms)':>14} "
          f"{'p50 Lat (ms)':>14} {'p95 Lat (ms)':>14}")
    print("-" * 105)

    for key in sorted(groups.keys()):
        rows = groups[key]
        mode, interval = key
        label = f"{mode} ({interval}s)"
        n = len(rows)

        fail_rates = [float(r["failure_rate"]) * 100 for r in rows]
        cli_durs = [float(r["mutation_cli_duration_ms"]) for r in rows]
        srv_durs = [float(r["mutation_server_duration_ms"])
                    for r in rows if r["mutation_server_duration_ms"]]
        p50s = [float(r["p50_latency_ms"]) for r in rows]
        p95s = [float(r["p95_latency_ms"]) for r in rows]

        def fmt(vals):
            if not vals:
                return "N/A"
            m = statistics.mean(vals)
            s = statistics.stdev(vals) if len(vals) > 1 else 0
            return f"{m:.2f} ± {s:.2f}"

        print(f"{label:<25} {n:>6} "
              f"{fmt(fail_rates):>12} {fmt(cli_durs):>14} {fmt(srv_durs):>14} "
              f"{fmt(p50s):>14} {fmt(p95s):>14}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <csv_files...>")
        sys.exit(1)
    summarize(sys.argv[1:])
