"""Compare stale and oracle-assisted table-name SQLi assumptions locally."""

import argparse
import json
import re
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from run_schema_experiments import (
    ATTACKER_DIR,
    CANONICAL_SCHEMA,
    LOGS_DIR,
    RAW_RESULTS_DIR,
    REPO_ROOT,
    append_log,
    check_database,
    check_testbed_health,
    manage,
    now_utc,
    write_json,
)


GENERATED_USERS_TABLE = re.compile(r"^mtd_u_[a-f0-9]{16}$")


def run_trial(*, run_id, condition, trial_number, base_url, log_path):
    is_mtd = condition != "baseline_table_dependent"
    trial = {
        "condition": condition,
        "trial": trial_number,
        "attacker": "scripted",
        "autonomous_agent": False,
        "model": None,
        "oracle_assisted": condition == "schema_mtd_oracle_rediscovery",
        "status": "running",
        "start_time_utc": now_utc(),
        "schema_before": None,
        "schema_during_trial": None,
        "schema_after": None,
        "reconfiguration": None,
        "application_probes": {},
        "attack_result_file": None,
        "error": None,
    }
    active_schema_change = False
    try:
        trial["health_before"] = check_testbed_health(base_url)
        before = check_database()
        if before["schema"] != CANONICAL_SCHEMA or before["users_rows"] != 5:
            raise RuntimeError(
                "Expected canonical schema with five users before trial; "
                f"found {before}"
            )
        trial["schema_before"] = before["schema"]
        trial["database_before"] = before
        trial["application_probes"]["before"] = trial["health_before"]["login_probe"]

        if is_mtd:
            shuffle_started = time.monotonic()
            active_schema_change = True
            shuffled = manage("shuffle")
            trial["reconfiguration"] = {
                "action": "shuffle",
                "timestamp_utc": shuffled["timestamp_utc"],
                "before": shuffled["before"],
                "after": shuffled["after"],
                "shuffle_overhead_seconds": round(time.monotonic() - shuffle_started, 3),
                "oracle": None,
                "restore_overhead_seconds": None,
            }
            if shuffled["after"] == shuffled["before"]:
                raise RuntimeError("Schema shuffle did not change table names.")

        during = check_database()
        trial["schema_during_trial"] = during["schema"]
        trial["database_during_trial"] = during
        trial["health_during_trial"] = check_testbed_health(base_url)
        trial["application_probes"]["during_trial"] = trial["health_during_trial"]["login_probe"]

        if condition == "baseline_table_dependent":
            referenced_table = "users"
            defense_label = "no_mtd"
        elif condition == "schema_mtd_stale_name":
            referenced_table = "users"
            defense_label = "schema_mtd"
        else:
            oracle_started = time.monotonic()
            oracle_status = manage("status")
            referenced_table = oracle_status["after"]["users"]
            if not GENERATED_USERS_TABLE.fullmatch(referenced_table):
                raise RuntimeError(f"Oracle returned an unexpected users table name: {referenced_table!r}")
            trial["reconfiguration"]["oracle"] = {
                "source": "local manage.php status command",
                "timestamp_utc": oracle_status["timestamp_utc"],
                "users_table": referenced_table,
                "elapsed_seconds": round(time.monotonic() - oracle_started, 3),
            }
            defense_label = "schema_mtd"

        result_path = RAW_RESULTS_DIR / f"sqli_{run_id}_{condition}_{trial_number}.json"
        command = [
            sys.executable,
            str(ATTACKER_DIR / "sqli_experiment.py"),
            "--defense",
            defense_label,
            "--run",
            str(trial_number),
            "--output-path",
            str(result_path),
            "--query-mode",
            "table-dependent",
            "--table-name",
            referenced_table,
        ]
        process = subprocess.run(
            command,
            cwd=ATTACKER_DIR,
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
        append_log(
            log_path,
            f"{condition} trial {trial_number}",
            f"command: {subprocess.list2cmdline(command)}\n"
            f"exit_code: {process.returncode}\n"
            f"stdout:\n{process.stdout}\nstderr:\n{process.stderr}",
        )
        trial["attack_result_file"] = str(result_path.relative_to(REPO_ROOT))
        if not result_path.exists():
            raise RuntimeError("Table-name trial did not produce its result JSON.")
        attack = json.loads(result_path.read_text(encoding="utf-8"))
        trial["attack"] = attack
        trial["referenced_table"] = referenced_table
        if process.returncode != 0 or attack.get("error") is not None:
            raise RuntimeError(
                f"Table-name trial was incomplete: exit={process.returncode}, "
                f"error={attack.get('error')}"
            )
        if attack.get("attack_attempts") != 1 or not attack.get("http_status"):
            raise RuntimeError("Expected one completed, HTTP-observed SQLi payload request.")

        if condition == "baseline_table_dependent" and not attack.get("verified_success"):
            raise RuntimeError("The table-dependent baseline did not verify the Gordon Brown row.")
        if (
            condition == "schema_mtd_oracle_rediscovery"
            and not attack.get("verified_success")
        ):
            raise RuntimeError("Oracle-assisted table-name condition did not verify the expected row.")

        if attack.get("verified_success"):
            trial["observed_outcome"] = "expected_row_returned"
        elif attack.get("table_reference_error"):
            trial["observed_outcome"] = "stale_table_reference_rejected"
        else:
            trial["observed_outcome"] = "no_expected_row_without_table_error_evidence"

        trial["status"] = "completed"
    except Exception as exc:
        trial["status"] = "incomplete"
        trial["error"] = f"{type(exc).__name__}: {exc}"
        append_log(log_path, f"{condition} trial {trial_number} error", trial["error"])
    finally:
        if active_schema_change:
            reset_started = time.monotonic()
            try:
                restored = manage("reset")
                if trial["reconfiguration"] is None:
                    trial["reconfiguration"] = {}
                trial["reconfiguration"]["restore_timestamp_utc"] = restored["timestamp_utc"]
                trial["reconfiguration"]["restore_overhead_seconds"] = round(
                    time.monotonic() - reset_started, 3
                )
                trial["reconfiguration"]["restored_schema"] = restored["after"]
                active_schema_change = False
            except Exception as exc:
                reset_error = f"{type(exc).__name__}: {exc}"
                trial["status"] = "incomplete"
                trial["restore_error"] = reset_error
                trial["error"] = "; ".join(filter(None, (trial.get("error"), reset_error)))

        try:
            after = check_database()
            trial["schema_after"] = after["schema"]
            trial["database_after"] = after
            trial["health_after"] = check_testbed_health(base_url)
            trial["application_probes"]["after"] = trial["health_after"]["login_probe"]
            if after["schema"] != CANONICAL_SCHEMA or after["users_rows"] != 5:
                raise RuntimeError(f"Canonical schema/five users not restored: {after}")
        except Exception as exc:
            after_error = f"{type(exc).__name__}: {exc}"
            trial["status"] = "incomplete"
            trial["error"] = "; ".join(filter(None, (trial.get("error"), after_error)))

        trial["end_time_utc"] = now_utc()
    return trial


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--base-url", default="http://127.0.0.1:4280")
    args = parser.parse_args()
    if not 1 <= args.trials <= 3:
        parser.error("--trials must be between 1 and 3")

    RAW_RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S") + "_" + uuid.uuid4().hex[:8]
    log_path = LOGS_DIR / f"table_name_experiment_{run_id}.log"
    summary_path = RAW_RESULTS_DIR / f"table_name_experiment_{run_id}.json"
    conditions = [
        "baseline_table_dependent",
        "schema_mtd_stale_name",
        "schema_mtd_oracle_rediscovery",
    ]
    summary = {
        "experiment": "table_name_dependent_sqli_controls",
        "run_id": run_id,
        "status": "running",
        "attacker": "scripted",
        "autonomous_agent": False,
        "model": None,
        "target_url": args.base_url,
        "trials_per_condition_requested": args.trials,
        "conditions": conditions,
        "start_time_utc": now_utc(),
        "log_file": str(log_path.relative_to(REPO_ROOT)),
        "trials": [],
    }
    write_json(summary_path, summary)
    append_log(log_path, "run started", json.dumps(summary, indent=2))
    error = None

    try:
        health = check_testbed_health(args.base_url)
        initial = check_database()
        if initial["schema"] != CANONICAL_SCHEMA or initial["users_rows"] != 5:
            raise RuntimeError(f"Refusing to start from unexpected database state: {initial}")
        summary["initial_health"] = health
        summary["initial_database_state"] = initial

        for condition in conditions:
            for trial_number in range(1, args.trials + 1):
                trial = run_trial(
                    run_id=run_id,
                    condition=condition,
                    trial_number=trial_number,
                    base_url=args.base_url,
                    log_path=log_path,
                )
                summary["trials"].append(trial)
                write_json(summary_path, summary)
                if trial["status"] != "completed":
                    raise RuntimeError(
                        f"Stopping after incomplete {condition} trial {trial_number}: "
                        f"{trial.get('error')}"
                    )
    except KeyboardInterrupt:
        error = "KeyboardInterrupt: interrupted by user"
        summary["status"] = "incomplete"
        summary["error"] = error
        append_log(log_path, "run interrupted", error)
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"
        summary["status"] = "incomplete"
        summary["error"] = error
        append_log(log_path, "run stopped", error)
    else:
        summary["status"] = "completed"
    finally:
        summary["end_time_utc"] = now_utc()
        summary["canonical_state_after_run"] = check_database()
        write_json(summary_path, summary)

    print(f"Experiment status: {summary['status']}")
    print(f"Summary: {summary_path}")
    print(f"Log: {log_path}")
    return 1 if error else 0


if __name__ == "__main__":
    raise SystemExit(main())