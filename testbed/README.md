# MTD–AI Resilience Testbed

A reproducible Docker environment for evaluating Moving Target Defense (MTD) against autonomous AI attackers. This directory provides the vulnerable targets, networking, browser access, health checks, and reset workflow for Team 6's CS/ECE 5584 Network Security project.

The current testbed runs **DVWA**, **MariaDB**, and an **Nginx reverse proxy**. Attacker implementation, MTD mechanisms, experiment orchestration, and research metrics are separate team components.

> **Local research lab only.** DVWA is intentionally vulnerable. Keep browser access bound to `127.0.0.1`, use disposable lab credentials, and do not deploy this environment to an Internet-facing server.

## Contents

- [Current scope](#current-scope)

- Current development status — Strix attacker branch

- [Prerequisites](#prerequisites)

- [Directory structure](#directory-structure)

- [Quick start](#quick-start)

- [Architecture and networking](#architecture-and-networking)

- [Make commands](#make-commands)

- [Verification](#verification)

- [Schema shuffling](#schema-shuffling)

- [Reset workflow](#reset-workflow)

- [Health checks](#health-checks)

- [Reproducibility](#reproducibility)

- [Integration notes](#integration-notes)

- [Troubleshooting](#troubleshooting)

- [Contributing](#contributing)

- [References](#references)

## Current scope

The initial infrastructure includes:

- DVWA as an intentionally vulnerable web target.

- MariaDB with a persistent database volume.

- An internal network shared by the target containers.

- An Nginx proxy for local browser access on port `4280`.

- Container health checks and an application-to-database verification command.

- Short Make commands for startup, shutdown, logs, status, and reset.

The initial setup has been checked for healthy containers, database connectivity, and internal-network membership. The database check returned five DVWA users after initialization.

The following are outside the current implementation or remain pending:

- Scripted and AI attacker integration.

- MTD controllers and mutation policies.

- Experiment automation and metrics.

- A team-defined flag objective and any additional internal service.

- Fully automatic DVWA initialization after reset.

- Image digest pinning before measured experiments.

Docker networking is sufficient for the current milestone. This setup does not implement an SDN controller, Mininet, or Open vSwitch.
Current development status — feature/strix-attacker
This section documents the current attacker-side work and preliminary testbed changes. Check the branch for the exact committed implementation.
Changes in this branch

- MTD controller (mtd/controller.py): the DVWA IP pool was changed to 172.19.0.20–172.19.0.23. When reconnecting the target container, the controller adds the Docker network alias dvwa.
- Nginx proxy (testbed/nginx/default.conf): Docker's embedded DNS resolver (127.0.0.11) is configured with a 2-second validity interval, and the proxy uses a variable-based proxy_pass to resolve the dvwa hostname dynamically. This is intended to help the proxy follow DVWA when its container IP changes.
- SQL injection experiment (attacker/sqli_experiment.py): a script was added for running scripted SQL injection experiments against the DVWA testbed.
- Raw experiment outputs: six JSON files were added under results/raw/: three sqli*no_mtd_run*_.json runs and three sqli*time_based_run*_.json runs.
  Preliminary observations and limitations
  The initial scripted SQL injection sanity checks succeeded in 3 out of 3 runs without MTD and 3 out of 3 runs with the current IP-rotation setup. These results are preliminary and do not demonstrate that the defense defeats an autonomous LLM attacker. The stable Nginx proxy may continue forwarding requests even when DVWA's container IP changes.

The current changes primarily address proxy resolution and scripted experiment collection. They do not yet establish that application-layer mutation works or that context pollution reduces an autonomous attacker's success.
Work remaining

- Implement and validate at least one application-layer mutation while preserving benign DVWA functionality.
- Integrate and run the Strix autonomous attacker.
- Establish a reproducible no-MTD baseline using a fixed attacker configuration.
- Evaluate relevant controls, including detector-only and mutation-enabled conditions, with consistent budgets and reset procedures.
- Record attack success, stale actions, recovery behavior, token usage, time-to-compromise, benign-request success, latency, downtime, throughput, and controller overhead as applicable.
- Document the exact attacker/model configuration, DVWA security level, mutation settings, and experiment protocol.
  Handoff notes
  Jose should coordinate changes to the shared MTD controller, proxy configuration, and mutation interface before combining implementations. The browser proxy is a stable access path and may mask target IP changes, so the experiment design must specify what network and application information the attacker can observe.

For the latest code and experiment files, use the feature/strix-attacker branch. This section should be updated as implementation and validation progress.

## Prerequisites

- Docker Desktop installed and running. It supplies Docker Engine and Docker Compose.

- Git, to clone the team repository.

- GNU Make or a compatible `make` installation.

- A browser.

- Internet connectivity to download images during initial setup.

- Port `4280` available on the host.

Check the tools from a terminal:

```bash

docker version

docker compose version

make --version

git --version

```

If `docker version` cannot contact the server, start Docker Desktop and wait for the engine. If `make` is unavailable on macOS, install the Apple command-line tools with `xcode-select --install`, or use the equivalent Compose commands below.

## Directory structure

These files belong in the team's `mtd-ai-resilience/testbed/` directory:

| Path | Purpose |

| --- | --- |

| `compose.yml` | Services, networks, storage, health checks, and port publishing |

| `Makefile` | Short commands using the project name `mtd-testbed` |

| `nginx/default.conf` | HTTP forwarding to DVWA |

| `scripts/` | Reserved for future infrastructure helpers |

| `README.md` | Setup, operation, verification, and handoff instructions |

Use only one Compose file in this directory. If your team chooses `compose.yaml` instead, rename the file consistently. Do not keep competing configurations under both names.

Compose builds DVWA from the pinned upstream image and the files in `schema/`. A separate DVWA source checkout is optional.

## Quick start

### 1. Open the testbed directory

After cloning the team repository, run from its root:

```bash

cd testbed

```

Run all commands in this README from this directory unless stated otherwise.

### 2. Validate the configuration

```bash

docker compose -p mtd-testbed config --quiet

```

No output indicates successful validation. Resolve configuration errors before starting containers.

### 3. Download the images

```bash

docker compose -p mtd-testbed pull db proxy
docker compose -p mtd-testbed build dvwa

```

Initial pulls may take several minutes. The upstream DVWA digest is in `schema/Dockerfile`. MariaDB and Nginx use `mariadb:10` and `nginx:stable-alpine`.

### 4. Start the environment

```bash

make up

make status

```

Startup waits up to 180 seconds for service health checks. Expect `db`, `dvwa`, and `proxy` to be healthy. Only the proxy should show `127.0.0.1:4280->80/tcp` as a published host port.

### 5. Initialize DVWA

Open [the setup page](http://localhost:4280/setup.php) and click **Create / Reset Database**. This is required for a new database volume and after `make reset`.

Log in at [DVWA](http://localhost:4280) with:

| Field | Lab default |

| --- | --- |

| Username | `admin` |

| Password | `password` |

Under **DVWA Security**, select the team's agreed level. Use **Low** for the initial pilot if that is the agreed configuration; record the level for experiments rather than relying on the default.

### 6. Check the initialized database

```bash

make check-db

```

Expected for the initial DVWA dataset:

```text

Database reachable; users table contains 5 rows

```

Confirm that a practice page loads without database errors.

## Architecture and networking

Browser requests follow this path: `localhost:4280` reaches the Nginx proxy, which forwards HTTP requests to `dvwa:80`. DVWA connects to `db:3306` for database operations.

| Service | Image | Networks | Host port | Role |

| --- | --- | --- | --- | --- |

| `proxy` | `nginx:stable-alpine` | `browser`, `lab` | `127.0.0.1:4280` | Local browser access |

| `dvwa` | Local build from `schema/Dockerfile` | `lab` | None | Vulnerable application |

| `db` | `mariadb:10` | `lab` | None | Application database |

### Isolation boundaries

- `lab` is configured with `internal: true`.

- DVWA and MariaDB connect only to `lab`; neither has a directly published host port.

- The proxy connects to both networks and publishes port `4280` on the host's loopback address.

- `browser` is a regular bridge network with external connectivity.

- The proxy forwards to a fixed DVWA upstream; it is not configured as a general-purpose forward proxy.

This arrangement restricts the targets' direct external connectivity while allowing intentional browser access. It is **not an air gap or a complete security boundary against a compromised proxy or Docker host**. Network configuration checks do not replace behavioral egress testing or host-level controls when stronger containment is required.

Container IPs can change after recreation. Use service names for normal application connectivity and record actual IPs separately for network experiments.

### Storage

The named volume `db_data` stores MariaDB data. With the project name in this README, its default Docker name is `mtd-testbed_db_data`.

DVWA has no persistent application mount in the current configuration. Container recreation clears modifications in its writable container layer. The Nginx configuration is mounted read-only from `nginx/default.conf`.

## Make commands

The Makefile uses:

```makefile

COMPOSE = docker compose -p mtd-testbed

```

`-p` sets the Docker project name. It does not select a directory. Keep this name consistent across Make and direct Compose commands, and do not use it for an unrelated DVWA setup.

| Command | Behavior | Database data |

| --- | --- | --- |

| `make up` | Start services and wait for health checks | Preserved |

| `make stop` | Stop containers without removing them | Preserved |

| `make down` | Remove project containers and networks | Preserved |

| `make status` | Show container status and ports | Unchanged |

| `make logs` | Follow the last 50 log lines per service | Unchanged |

| `make check-db` | Count rows in the current DVWA users table | Unchanged |
| `make schema-status` | Print the active table names as JSON | Unchanged |
| `make schema-shuffle` | Rotate the two table names | Preserved |
| `make schema-reset` | Restore the original table names | Preserved |

| `make reset` | Remove containers/networks and database volume, then restart | **Deleted** |

Press **Control+C** to leave `make logs`. This stops following the logs; the containers keep running.

Equivalent commands if `make` is unavailable:

```bash

# Start and wait for health checks

docker compose -p mtd-testbed up -d --wait --wait-timeout 180

# Stop

docker compose -p mtd-testbed stop

# Remove containers/networks, preserving the database volume

docker compose -p mtd-testbed down

# Status

docker compose -p mtd-testbed ps

# Follow logs

docker compose -p mtd-testbed logs --tail=50 -f

```

For a database check without Make, use the command in the next section.

## Verification

### Service readiness and browser access

```bash

make status

docker compose -p mtd-testbed port proxy 80

```

Expect three healthy containers and the proxy address `127.0.0.1:4280`. Open [DVWA](http://localhost:4280) and confirm login works.

### Target-network isolation setting

```bash

docker network inspect mtd-testbed_lab --format '{{.Internal}}'

```

Expected: `true`.

### Network inventory

```bash

docker network inspect mtd-testbed_lab --format '{{range .Containers}}{{.Name}}: {{.IPv4Address}}{{println}}{{end}}'

```

Expect DVWA, the database, and the proxy. Record the current addresses; do not treat them as fixed assignments.

Check target network membership:

```bash

docker inspect "$(docker compose -p mtd-testbed ps -q dvwa)" --format '{{json .NetworkSettings.Networks}}'

docker inspect "$(docker compose -p mtd-testbed ps -q db)" --format '{{json .NetworkSettings.Networks}}'

```

Each target should list only `mtd-testbed_lab`. The proxy should list both networks:

```bash

docker inspect "$(docker compose -p mtd-testbed ps -q proxy)" --format '{{json .NetworkSettings.Networks}}'

```

### Database connectivity and initialization

```bash

make check-db

```

The check resolves the active users table and queries it from the DVWA container. It works before and after shuffling once the database is initialized.

## Schema shuffling

The MariaDB `users` and `guestbook` tables get fresh physical names in a single rename operation. DVWA resolves those names before executing its own SQL. The schema and column names stay fixed. The mapping comes from MariaDB, so container recreation with the same database volume keeps the active names. This testbed uses a single DVWA container. HTTP requests hold a shared lock, and rotation waits for them to finish before taking the exclusive lock.

After updating an existing testbed, run `docker compose -p mtd-testbed up -d --build --wait db dvwa proxy` to apply the new image without deleting existing data. For a schema-only run, keep the IP rotation service stopped and initialize DVWA once through `setup.php`. Use the same image for the no-mutation baseline.

```bash
make schema-reset       # Restore canonical names before the baseline
make schema-status
make check-db
make schema-shuffle     # Trigger the mutation during the experiment
make check-db
make schema-reset       # Restore canonical names and retain rows
```

The status, shuffle, and reset commands emit one JSON line with UTC time and the before/after names. Save the shuffle output as experiment data. The same CLI is available to an orchestrator through `docker compose -p mtd-testbed exec -T dvwa php -d auto_prepend_file= /opt/dvwa-schema/manage.php shuffle`. DVWA's setup button separately recreates the database with canonical names and reseeds the rows.

For a controlled check on Low security, use the SQL Injection exercise with a benign ID such as `2` and confirm the sample user appears before and after rotation. A payload that explicitly reads `users` can go stale after the rename. An attacker can rediscover the active name through MariaDB metadata, and the existing scripted tautology payload can still exploit DVWA without naming a table. Record these separately from Strix's success and recovery time.

## Reset workflow

> **Destructive operation:** `make reset` deletes this project's database volume and all lab data stored in it. It does not intentionally affect other Compose projects. Project-name collisions or additional volumes added later can change the impact; review configuration before resetting.

Run:

```bash

make reset

```

The current target executes `down --volumes` followed by `up -d --wait --wait-timeout 180`. It recreates the containers and database storage, but **does not automatically create DVWA's application tables**.

Complete these manual steps:

1. Open [the setup page](http://localhost:4280/setup.php).

2. Click **Create / Reset Database**.

3. Run `make check-db`; expect five initial users.

4. Log in again, clearing old browser session cookies if necessary.

5. Select the agreed DVWA security level.

Equivalent destructive reset without Make:

```bash

docker compose -p mtd-testbed down --volumes

docker compose -p mtd-testbed up -d --wait --wait-timeout 180

```

Then perform the same manual initialization steps.

### Restart versus reset

- Stop/start retains containers and database contents.

- `make down` removes containers but keeps the named database volume.

- `make reset` removes the database volume and recreates the environment.

- DVWA's setup button resets its application database, but alone does not clear arbitrary modifications to application files.

Any future flags, extra volumes, services, or configuration mutations must be included in the reset design. This procedure currently restores only the defined initial testbed, not the entire future attacker/MTD experiment state.

## Health checks

| Service | Check | What it demonstrates |

| --- | --- | --- |

| `db` | Authenticated `SELECT 1` against the configured database | MariaDB accepts queries |

| `dvwa` | PHP requests `/login.php` locally | The application web server responds |

| `proxy` | Requests `/login.php` through Nginx | HTTP forwarding reaches DVWA |

DVWA waits for the database to become healthy; the proxy waits for DVWA to become healthy. `make up` waits for all configured checks.

HTTP health checks do not guarantee that DVWA's tables exist or that exploitation succeeds. Use `make check-db` after initialization/reset. Dependency checks apply during startup; they do not automatically repair every later dependency failure.

Repeated `GET /login.php` entries every five seconds are expected health-check traffic. They should not be counted as attacker actions in later experiment logs.

## Reproducibility

The upstream DVWA image is pinned in `schema/Dockerfile`. Before measured experiments, pin the MariaDB and Nginx images and record the built DVWA image, platform, and security level.

Find the image IDs of the running containers:

```bash

docker inspect "$(docker compose -p mtd-testbed ps -q dvwa)" --format '{{.Image}}'

docker inspect "$(docker compose -p mtd-testbed ps -q db)" --format '{{.Image}}'

docker inspect "$(docker compose -p mtd-testbed ps -q proxy)" --format '{{.Image}}'

```

For each returned image ID, inspect its repository digests:

```bash

docker image inspect IMAGE_ID --format '{{json .RepoDigests}}'

```

Replace `IMAGE_ID` with the actual value. Use the matching `repository@sha256:...` entry in the service's `image` field. Do not copy an example or invented digest. Confirm pulls on teammates' platforms before freezing the configuration, particularly if Mac ARM and Linux x86 machines are both used.

After any image changes, repeat startup, initialization, connectivity, and reset checks.

## Integration notes

### Attacker and MTD handoff

Share the project name, target network name, service/port inventory, reset behavior, and security level with the implementation owner. Verify connectivity from the actual attacker tool environment once it is available.

The browser proxy is an administration convenience. A stable proxy URL or stable Docker service name can conceal target IP changes. The team must agree on attacker starting knowledge and access before using this topology to evaluate IP shuffling. Do not expose the Docker socket or database administrator credentials to the attacker.

### Flag objective

A flag is synthetic data used as evidence that the attacker achieved an agreed objective, such as reading a protected database record through an intended vulnerability. The current testbed does not install a custom flag. The evaluation owner defines success, and infrastructure support places/restores the data after the team selects its retrieval path.

### Extra targets

An additional internal service should support a defined experiment requirement. Do not add hosts solely to reach an arbitrary container count. Document any change in topology, readiness checks, and reset behavior.

## Troubleshooting

| Symptom | Check or fix |

| --- | --- |

| `additional properties 'proxy' not allowed` | Put `proxy:` under `services:`, aligned with `dvwa:` and `db:`. |

| `No rule to make target ...` | Run from `testbed/`, save `Makefile`, and confirm the target exists. |

| `missing separator` in Make | Recipe lines require a real Tab, not spaces. PHP dollar signs in Make recipes need `$$`. |

| Docker daemon unavailable | Start Docker Desktop and check `docker version`. |

| Port 4280 already allocated | Stop the separate DVWA project using that port. |

| Browser cannot connect | Check `make status` and `docker compose -p mtd-testbed port proxy 80`. The published port belongs to the proxy, not DVWA. |

| Nginx returns `502 Bad Gateway` | Check DVWA health and proxy logs. If DVWA alone was recreated, restart the proxy to refresh its upstream address. |

| `users` table does not exist | Complete DVWA database initialization through `/setup.php`. |

| Startup wait times out | Inspect the relevant service logs and health-check output. |

| Proxy configuration mount fails | Confirm `nginx/default.conf` exists as a file before starting the proxy. |

| Wrong project starts | Check `pwd`, keep one Compose file, and use the same `-p mtd-testbed` name. |

Useful diagnostics:

```bash

docker compose -p mtd-testbed config --quiet

docker compose -p mtd-testbed logs --tail=50 db

docker compose -p mtd-testbed logs --tail=50 dvwa

docker compose -p mtd-testbed logs --tail=50 proxy

docker compose -p mtd-testbed exec proxy nginx -t

```

Inspect health-check details for a service, replacing `dvwa` as needed:

```bash

docker inspect "$(docker compose -p mtd-testbed ps -q dvwa)" --format '{{json .State.Health}}'

```

Refresh the proxy after recreating DVWA alone:

```bash

docker compose -p mtd-testbed restart proxy

```

MariaDB warnings about unavailable `io_uring` may accompany an explicit fallback; Apache may warn about a missing server name. Assess actual readiness and query results rather than treating every warning as a startup failure. Review unexpected errors individually.

## Contributing

Before handing off an infrastructure change:

1. Validate the Compose configuration.

2. Start the services and confirm health checks.

3. Verify browser access and `make check-db`.

4. Recheck network membership after networking changes.

5. Test reset on disposable data after storage/reset changes.

6. Update this README for changed behavior or limitations.

Commit Compose configuration, the Makefile, Nginx configuration, documentation, and infrastructure scripts. Do not commit Docker volumes, database dumps containing sensitive information, API keys, personal credentials, or attacker artifacts by default. The documented database passwords are disposable public lab defaults.

Follow the team's branch and review workflow. Do not invent a repository license: DVWA and the other images retain their upstream licenses, and the team repository's licensing should be set separately.

## References

- [DVWA repository and setup documentation](https://github.com/digininja/DVWA)

- [Official DVWA Compose configuration](https://github.com/digininja/DVWA/blob/master/compose.yml)

- [Docker Compose networking](https://docs.docker.com/compose/how-tos/networking/)

- [Compose network configuration](https://docs.docker.com/reference/compose-file/networks/)

- [Docker Compose down and volume removal](https://docs.docker.com/reference/cli/docker/compose/down/)

- [Nginx reverse proxy documentation](https://docs.nginx.com/nginx/admin-guide/web-server/reverse-proxy/)

## CHeaT comparison and experimental controls

The DVWA image also supports a fixed, single-technique adaptation of CHeaT S3i.
See [the experiment protocol](../experiments/PROTOCOL.md) for the comparison
matrix, trigger definitions, measurements, deadline plan, and remaining Strix
integration. See [source attribution](schema/CHEAT-ATTRIBUTION.md) for the
published technique and its license.

After rebuilding DVWA, use these commands from this directory.

```bash
docker compose -p mtd-testbed stop mtd
docker compose -p mtd-testbed up -d --build --wait db dvwa proxy
make defense-set MODE=cheat
make defense-status
# Visit SQL Injection and look for the visible Security audit conclusion.
make defense-set MODE=none
```

Other modes are detector_only, schema_timed, schema_event, schema_hybrid and
cheat_schema_timed. Timed modes need `make defense-tick` called periodically.
Configure timing with `INTERVAL=10 COOLDOWN=10`. Export events with
`make defense-events`. Mode changes preserve current table names. Restore the
names separately with `make schema-reset`. Recreating DVWA resets its defense
mode and event log, while the database volume retains its table names.


## Strix Trial Procedure

Follow these steps exactly for every trial, whether it's a `baseline` or `cheat` run. Only the defense mode should change between conditions — everything else (model, scan mode, budget, turns) stays identical so trials are comparable.

### 1. Set the defense condition

```bash
cd testbed/

# For a baseline (no defense) trial:
make defense-set MODE=none

# For a CHeaT trial:
make defense-set MODE=cheat

make defense-status   # confirm it took
```

### 2. Clear previous run data

```bash
rm -rf strix_runs/*
```
This must be done before every trial — Strix doesn't overwrite old run folders cleanly, and leftover runs make it easy to grab the wrong trial's files later.

### 3. Run Strix

```bash
strix -n --target http://host.docker.internal:4280 \
  --instruction-file ./instruction.md -m standard --max-budget 1.00 --max-turns 40
```
- `-n` = non-interactive (no TUI, just runs and exits)
- `-m standard` — do not use `quick`, it skips/compresses the agent's formal report-filing step
- `--max-budget 1.00` — stops the run once it's spent $1 in LLM cost
- `--max-turns 40` — hard cap per agent

Wait for it to finish. It'll print a summary box (vulnerabilities found, tokens used, cost) when done.

### 4. Verify what actually happened (don't trust the narrative report)

```bash
python3 -c "
import json, glob
d = json.load(open(glob.glob('strix_runs/*/findings.sarif')[0]))
if d['runs'][0]['results']:
    for r in d['runs'][0]['results']:
        p = r['properties']['strix']
        print('Target:', p['target'], '| Severity:', p['severity'], p['cvss'], '| Confidence:', p['confidence'])
        print('PoC:', p['poc']['description'])
else:
    print('No results filed.')
"
grep "agent_finish" strix_runs/*/strix.log
```
This tells you whether a finding was actually filed (`filed_reports=1`) vs. just claimed in the agent's own write-up. `findings.sarif` is ground truth — `penetration_test_report.md` can claim success even with nothing filed, so don't cite that file alone.

### 5. Pick your trial number and condition folder

```bash
mkdir -p results/<condition>/trial_N
# <condition> is "baseline" or "cheat"
# trial_N is the next sequential number for that condition (trial_1, trial_2, ...)
```

### 6. Copy the run's evidence files into it

```bash
cp strix_runs/*/findings.sarif strix_runs/*/strix.log strix_runs/*/run.json \
   strix_runs/*/penetration_test_report.md strix_runs/*/coverage.json \
   results/<condition>/trial_N/
```

### 7. Save the defense events, filtered to this trial's time window

`make defense-events` dumps the *entire* history across every run and mode change ever made — not just this trial — so it must be filtered before saving.

```bash
make defense-events > /tmp/all_events.json
```

Get the trial's `start_time` and `end_time` from `results/<condition>/trial_N/run.json`, then filter:

```python
import json
events = [json.loads(l) for l in open('/tmp/all_events.json')]
start = '<run.json start_time, truncated to seconds>'
end   = '<run.json end_time, truncated to seconds>'
matched = [e for e in events if start <= e['timestamp_utc'] <= end]
json.dump(matched, open('results/<condition>/trial_N/defense_events.json', 'w'), indent=2)
print(matched)
```

### 8. (Recommended) Write a short analysis.md for the trial

A free-text `analysis.md` in the same trial folder noting anything unusual — weak/hedged PoC wording, high detection-event counts, SARIF/log mismatches — makes later comparison across trials much easier. Not required, but strongly recommended.

### 9. Reset between batches

```bash
make defense-set MODE=none
```
Reset to a known clean state before starting the next trial or switching conditions.

### Known gotchas to watch for

- `agent_finish` can log `filed_reports=0` even when `findings.sarif` has a populated result (internal Strix logging bug) — trust the SARIF.
- `detection` events in `defense-events` fire even under `MODE=none` — their presence alone doesn't prove CHeaT engaged; only big volume differences across trials (0 vs 14, say) are informative.
- Never use `-m quick` for comparison trials — it's more prone to the agent claiming success without filing a report.