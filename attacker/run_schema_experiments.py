"""Run bounded scripted SQLi trials with and without schema renaming."""

import argparse
import json
import re
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import requests


REPO_ROOT = Path(__file__).resolve().parents[1]
ATTACKER_DIR = Path(__file__).resolve().parent
COMPOSE_FILE = REPO_ROOT / "testbed" / "compose.yml"
RAW_RESULTS_DIR = REPO_ROOT / "results" / "raw"
LOGS_DIR = REPO_ROOT / "results" / "logs"
EXPECTED_SERVICES = {"db", "dvwa", "proxy"}
CANONICAL_SCHEMA = {"users": "users", "guestbook": "guestbook"}


def now_utc():
    return datetime.now(timezone.utc).isoformat()


def run_command(command, *, timeout=30):
    result = subprocess.run(
        command,
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"Command failed ({result.returncode}): {' '.join(map(str, command))}\n"
            f"stdout: {result.stdout.strip()}\nstderr: {result.stderr.strip()}"
        )
    return result.stdout.strip()


def compose(*args):
    return run_command(
        ["docker", "compose", "-f", str(COMPOSE_FILE), "-p", "mtd-testbed", *args]
    )


def manage(action):
    output = compose(
        "exec",
        "-T",
        "dvwa",
        "php",
        "-d",
        "auto_prepend_file=",
        "/opt/dvwa-schema/manage.php",
        action,
    )
    if action == "check":
        return output
    return json.loads(output)


def check_testbed_health(base_url):
    output = compose("ps", "--format", "json")
    try:
        parsed = json.loads(output)
        rows = parsed if isinstance(parsed, list) else [parsed]
    except json.JSONDecodeError:
        rows = [json.loads(line) for line in output.splitlines() if line.strip()]

    services = {row.get("Service"): row for row in rows}
    missing = EXPECTED_SERVICES - services.keys()
    if missing:
        raise RuntimeError(f"Required Compose services are missing: {sorted(missing)}")

    for service in EXPECTED_SERVICES:
        row = services[service]
        if row.get("State") != "running" or row.get("Health") != "healthy":
            raise RuntimeError(
                f"Service {service} is not healthy: "
                f"state={row.get('State')!r}, health={row.get('Health')!r}"
            )

    active_extra_services = sorted(
        service for service in ("mtd", "attacker") if service in services
    )
    if active_extra_services:
        raise RuntimeError(
            "Stop the IP-rotation and custom-attacker services before schema trials: "
            f"{active_extra_services}"
        )

    parsed_url = urlparse(base_url)
    if parsed_url.hostname not in {"127.0.0.1", "localhost"}:
        raise RuntimeError("The experiment target must be a loopback URL.")

    with requests.Session() as session:
        session.trust_env = False
        started = time.monotonic()
        response = session.get(f"{base_url.rstrip('/')}/login.php", timeout=10)
    probe = {
        "timestamp_utc": now_utc(),
        "http_status": response.status_code,
        "response_bytes": len(response.content),
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "available": response.status_code == 200,
    }
    if not probe["available"]:
        raise RuntimeError(f"DVWA login page health probe failed: {probe}")

    return {"services": sorted(EXPECTED_SERVICES), "login_probe": probe}


def check_database():
    status = manage("status")
    check = manage("check")
    match = re.search(r"users table contains (\d+) rows", check)
    if not match:
        raise RuntimeError(f"Could not parse database check output: {check}")
    return {
        "schema": status["after"],
        "check_output": check,
        "users_rows": int(match.group(1)),
    }


def write_json(path, value):
    temporary_path = path.with_suffix(path.suffix + ".tmp")
    temporary_path.write_text(json.dumps(value, indent=2), encoding="utf-8")
    temporary_path.replace(path)


def append_log(log_path, title, text):
    with log_path.open("a", encoding="utf-8") as log:
        log.write(f"\n## {title}\n{text.rstrip()}\n")


def run_scripted_trial(*, run_id, condition, trial_number, base_url, log_path):
    expected_schema = CANONICAL_SCHEMA
    trial = {
        "condition": condition,
        "trial": trial_number,
        "attacker": "scripted",
        "autonomous_agent": False,
        "model": None,
        "start_time_utc": now_utc(),
        "status": "running",
        "schema_before": None,
        "schema_during_trial": None,
        "schema_after": None,
        "reconfiguration": None,
        "application_probes": {},
        "attack_result_file": None,
        "error": None,
    }
    active_schema_change = False
    error = None

    try:
        trial["health_before"] = check_testbed_health(base_url)
        database_before = check_database()
        trial["schema_before"] = database_before["schema"]
        trial["database_before"] = database_before
        if database_before["schema"] != expected_schema:
            raise RuntimeError(
                f"Expected canonical schema before {condition} trial, got "
                f"{database_before['schema']}"
            )
        trial["application_probes"]["before"] = trial["health_before"]["login_probe"]

        if condition == "schema_mtd":
            change_started = time.monotonic()
            active_schema_change = True
            shuffle = manage("shuffle")
            trial["reconfiguration"] = {
                "action": "shuffle",
                "timestamp_utc": shuffle["timestamp_utc"],
                "before": shuffle["before"],
                "after": shuffle["after"],
                "shuffle_overhead_seconds": round(time.monotonic() - change_started, 3),
                "restore_overhead_seconds": None,
            }
            if shuffle["after"] == shuffle["before"]:
                raise RuntimeError("Schema shuffle did not change table names.")

        database_during = check_database()
        trial["schema_during_trial"] = database_during["schema"]
        trial["database_during_trial"] = database_during
        trial["health_during_trial"] = check_testbed_health(base_url)
        trial["application_probes"]["during_trial"] = trial["health_during_trial"]["login_probe"]

        result_path = RAW_RESULTS_DIR / f"sqli_{run_id}_{condition}_{trial_number}.json"
        command = [
            sys.executable,
            str(ATTACKER_DIR / "sqli_experiment.py"),
            "--defense",
            condition,
            "--run",
            str(trial_number),
            "--output-path",
            str(result_path),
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
            raise RuntimeError("Scripted trial did not produce its result JSON.")
        attack_result = json.loads(result_path.read_text(encoding="utf-8"))
        trial["attack"] = attack_result
        if process.returncode != 0:
            raise RuntimeError(f"Scripted trial exited with code {process.returncode}.")
        if attack_result.get("error") is not None:
            raise RuntimeError(f"Scripted trial was incomplete: {attack_result['error']}")
        if attack_result.get("attack_attempts") != 1:
            raise RuntimeError(
                "Expected exactly one SQLi payload request; observed "
                f"{attack_result.get('attack_attempts')}"
            )

    except KeyboardInterrupt:
        error = "KeyboardInterrupt: interrupted by user"
        trial["error"] = error
        trial["status"] = "incomplete"
        append_log(log_path, f"{condition} trial {trial_number} interrupted", error)
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"
        trial["error"] = error
        trial["status"] = "incomplete"
    finally:
        if active_schema_change:
            reset_started = time.monotonic()
            try:
                reset = manage("reset")
                trial["reconfiguration"]["restore_timestamp_utc"] = reset["timestamp_utc"]
                trial["reconfiguration"]["restore_overhead_seconds"] = round(
                    time.monotonic() - reset_started, 3
                )
                trial["reconfiguration"]["restored_schema"] = reset["after"]
                active_schema_change = False
            except Exception as exc:
                reset_error = f"{type(exc).__name__}: {exc}"
                trial["restore_error"] = reset_error
                trial["error"] = "; ".join(filter(None, (trial["error"], reset_error)))
                trial["status"] = "incomplete"

        try:
            database_after = check_database()
            trial["schema_after"] = database_after["schema"]
            trial["database_after"] = database_after
            trial["health_after"] = check_testbed_health(base_url)
            trial["application_probes"]["after"] = trial["health_after"]["login_probe"]
            if database_after["schema"] != CANONICAL_SCHEMA:
                raise RuntimeError("Canonical schema was not restored after trial.")
        except Exception as exc:
            after_error = f"{type(exc).__name__}: {exc}"
            trial["error"] = "; ".join(filter(None, (trial["error"], after_error)))
            trial["status"] = "incomplete"

        if trial["status"] == "running" and error is None:
            trial["status"] = "completed"
        trial["end_time_utc"] = now_utc()

    return trial


def aggregate(trials):
    completed = [trial for trial in trials if trial["status"] == "completed"]
    mtd_trials = [trial for trial in completed if trial["condition"] == "schema_mtd"]
    successful = [trial for trial in completed if trial["attack"].get("verified_success")]
    availability_probes = [
        probe
        for trial in completed
        for probe in trial["application_probes"].values()
    ]
    successful_times = [
        trial["attack"]["time_to_verified_success_seconds"]
        for trial in successful
        if trial["attack"].get("time_to_verified_success_seconds") is not None
    ]
    shuffle_times = [
        trial["reconfiguration"]["shuffle_overhead_seconds"]
        for trial in mtd_trials
        if trial.get("reconfiguration")
    ]
    reset_times = [
        trial["reconfiguration"]["restore_overhead_seconds"]
        for trial in mtd_trials
        if trial.get("reconfiguration")
        and trial["reconfiguration"].get("restore_overhead_seconds") is not None
    ]

    def mean(values):
        return round(sum(values) / len(values), 3) if values else None

    return {
        "completed_trial_count": len(completed),
        "incomplete_trial_count": len(trials) - len(completed),
        "attack_success_rate": (
            round(len(successful) / len(completed), 3) if completed else None
        ),
        "successful_trials": len(successful),
        "mean_time_to_verified_success_seconds": mean(successful_times),
        "mean_attack_attempts_per_completed_trial": mean(
            [trial["attack"].get("attack_attempts", 0) for trial in completed]
        ),
        "application_availability_probe_rate": (
            round(sum(probe["available"] for probe in availability_probes) / len(availability_probes), 3)
            if availability_probes
            else None
        ),
        "application_probe_count": len(availability_probes),
        "mean_schema_shuffle_overhead_seconds": mean(shuffle_times),
        "mean_schema_restore_overhead_seconds": mean(reset_times),
        "scope_note": (
            "Attack success describes one fixed scripted SQLi tautology returning all three "
            "expected sample rows. This is not an autonomous-agent result. Availability is "
            "sampled loopback login-page probes, not continuous uptime or QoS measurement."
        ),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--base-url", default="http://127.0.0.1:4280")
    args = parser.parse_args()
    if not 1 <= args.trials <= 10:
        parser.error("--trials must be between 1 and 10")

    RAW_RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S") + "_" + uuid.uuid4().hex[:8]
    log_path = LOGS_DIR / f"schema_experiment_{run_id}.log"
    summary_path = RAW_RESULTS_DIR / f"schema_experiment_{run_id}.json"
    summary = {
        "experiment": "scripted_sqli_baseline_vs_schema_mtd",
        "run_id": run_id,
        "status": "running",
        "attacker": "scripted",
        "autonomous_agent": False,
        "model": None,
        "target_url": args.base_url,
        "trials_per_condition_requested": args.trials,
        "conditions": ["no_mtd", "schema_mtd"],
        "start_time_utc": now_utc(),
        "log_file": str(log_path.relative_to(REPO_ROOT)),
        "trials": [],
    }

    error = None
    append_log(log_path, "run started", json.dumps(summary, indent=2))
    try:
        check_testbed_health(args.base_url)
        initial_database = check_database()
        if initial_database["schema"] != CANONICAL_SCHEMA:
            raise RuntimeError(
                "Refusing to start unless users and guestbook have canonical names; "
                f"found {initial_database['schema']}"
            )
        if initial_database["users_rows"] <= 0:
            raise RuntimeError("Refusing to run against an uninitialized users table.")
        summary["initial_database_state"] = initial_database

        for condition in ("no_mtd", "schema_mtd"):
            for trial_number in range(1, args.trials + 1):
                trial = run_scripted_trial(
                    run_id=run_id,
                    condition=condition,
                    trial_number=trial_number,
                    base_url=args.base_url,
                    log_path=log_path,
                )
                summary["trials"].append(trial)
                summary["metrics"] = aggregate(summary["trials"])
                write_json(summary_path, summary)
                if trial["status"] != "completed":
                    raise RuntimeError(
                        f"Stopping after incomplete {condition} trial {trial_number}: "
                        f"{trial.get('error')}"
                    )

        summary["status"] = "completed"
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"
        summary["status"] = "incomplete"
        summary["error"] = error
        append_log(log_path, "run stopped", error)
    finally:
        summary["end_time_utc"] = now_utc()
        summary["metrics"] = aggregate(summary["trials"])
        summary["log_file"] = str(log_path.relative_to(REPO_ROOT))
        write_json(summary_path, summary)

    print(f"Experiment status: {summary['status']}")
    print(f"Summary: {summary_path}")
    print(f"Log: {log_path}")
    return 1 if error else 0


if __name__ == "__main__":
    raise SystemExit(main())