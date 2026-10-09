import json
import os
from datetime import datetime, timezone


RESULTS_DIR = os.path.join(
    os.path.dirname(os.path.dirname(__file__)),
    "results",
    "raw"
)


def log_run(result):
    os.makedirs(RESULTS_DIR, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime(
        "%Y%m%dT%H%M%SZ"
    )

    filename = (
        f"{result['attacker']}_"
        f"{result['defense']}_"
        f"run_{result['run']}_"
        f"{timestamp}.json"
    )

    filepath = os.path.join(
        RESULTS_DIR,
        filename
    )

    with open(filepath, "w") as file:
        json.dump(
            result,
            file,
            indent=2
        )

    print(f"[LOGGER] Saved: {filepath}")