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

The following remain pending:

- Complete a Strix agent turn and controlled autonomous SQLi trial. The LLM preflight succeeds, but the first agent request is currently rejected because it needs about 53,079 tokens while Ollama is running the model with a 4,096-token context.

- Resolve the Strix/Ollama context requirement without exhausting host memory. The model metadata reports a 262,144-token maximum, but only about 1.2 GB of physical memory was free while the model was loaded; no context increase has been applied.

- Test attacker-driven SQL metadata rediscovery separately. The current rediscovery condition uses the local management command as a controlled oracle and is not evidence that an attacker can discover names through SQLi.

- Measure continuous latency/downtime and additional reconfiguration strategies before making QoS or adaptive-attacker claims.

- Fully automate DVWA initialization after a destructive reset and pin image digests before measured experiments.

Docker networking is sufficient for this testbed. It does not implement an SDN controller, Mininet, or Open vSwitch.

Current development status — feature/schema-shuffling-strix

This section records the current branch state and separates prior IP-rotation results from the application-layer schema defense.

Implemented components

- `mtd/controller.py` retains the time-based IP-rotation controller for the DVWA address pool 172.19.0.20–172.19.0.23. It is a network-layer control, not the schema MTD.

- `testbed/nginx/default.conf` uses Docker DNS with a 2-second validity interval and variable-based `proxy_pass` so the proxy can resolve a changing DVWA address.

- `testbed/schema/manage.php`, `schema.php`, `request.php`, and `patch.php` rename the MariaDB `users` and `guestbook` tables and let DVWA resolve their active names at request time.

- `testbed/scripts/schema-smoke.ps1` runs a reversible functional check and writes a uniquely named JSON result under `results/raw/`.

- `attacker/sqli_experiment.py` and the existing raw results cover scripted SQLi checks, not autonomous Strix behavior.

- `attacker/run_schema_experiments.py` runs bounded baseline and schema-renamed scripted trials with health guards and safe restoration.

- `attacker/run_table_name_experiments.py` compares a canonical table reference, a stale reference after shuffle, and a current name supplied through the local management oracle.

- `attacker/summarize_results.py` generates a CSV, Markdown summary, and plot from recorded JSON.

Prior scripted results

The five `no_mtd_scripted` records are command-injection runs, not SQLi. The pre-existing three `sqli_no_mtd` and three `sqli_time_based` records are scripted SQLi; `time_based` means IP rotation through the stable proxy, not schema shuffling. None are Strix trials.

Current verification

- Strix 1.7.0 reads `%USERPROFILE%\.strix\cli-config.json` as UTF-8 JSON. A UTF-8 BOM made the loader ignore the file and fall back to the 30-second default. The file is now BOM-free, and a fresh process resolves `LLM_PREFLIGHT_TIMEOUT=90`, `STRIX_LLM=ollama/qwen3:4b-instruct`, and `LLM_API_BASE=http://127.0.0.1:11434`.

- Host-side `localhost` and `127.0.0.1` inference returned `OK`; `host.docker.internal` did not connect from the Windows host. That hostname is appropriate for a container caller, not this host-run Strix preflight.

- Strix's installed preflight helper passed with the resolved 90-second setting. The bounded agent smoke run then failed before making any target request: Ollama returned HTTP 400 because 53,079 input tokens exceed the active 4,096-token context. Its run record and log are preserved under `attacker/strix_runs/host-docker-internal-4280_4217/`.

- A schema smoke run renamed both tables, retained five users, and preserved DVWA login and a benign ID=2 lookup. It restored canonical table names. The raw record is `../results/raw/schema_smoke_20261109T024826404Z.json`.

- The controlled scripted comparison completed three baseline and three schema-renamed trials. The fixed payload returned all expected rows in 3/3 trials in both conditions. Mean end-to-end time to the verified result, including login/setup, was 0.162 seconds for baseline and 0.104 seconds with renamed tables. Mean shuffle/restore wall times were 0.443/0.386 seconds. All 9/9 sampled login-page probes passed per condition. This table-agnostic payload does not test stale-name disruption. The run is `20261109T034540_c4240932`; see `../results/analysis/results_summary.md`.

- The table-name-dependent comparison completed 3/3 baseline successes, 0/3 successes with stale `users`, and 3/3 successes using the current name from the local status oracle. All three stale-name responses included `Table 'dvwa.users' doesn't exist` in the response body despite HTTP 200. All 9/9 login probes passed per condition; the database retained five users and was restored to canonical names after every trial. This is oracle-assisted scripted evidence, not autonomous attacker rediscovery. The run is `20261109T040424_fa4e5b23`.

Strix/Ollama Windows configuration

Use `http://127.0.0.1:11434` for host-run Strix. Keep `LLM_PREFLIGHT_TIMEOUT`, `STRIX_LLM`, and `LLM_API_BASE` in the user config or the actual launching-process environment. Environment variables override the JSON file, and a previously open terminal can retain stale values. Save the JSON as UTF-8 without a BOM; the installed loader silently treats a BOM parse error as an empty config. Proxy bypass values in this JSON are not exported to HTTPX; if a proxy is enabled, set `NO_PROXY` in the Windows environment. No active Windows proxy was found during this check.

The 90-second preflight timeout only bounds the small readiness request; it does not change model context capacity. Do not raise Ollama's context setting without checking available memory and the impact on other local Ollama users.

Work remaining

- Complete a harmless Strix agent request, then run bounded baseline and schema-MTD trials after resolving the context/memory blocker.

- Compare whether an attacker can rediscover renamed tables through database metadata and whether stale assumptions measurably change outcomes.

- Add repeated-trial summaries and measured latency, availability, and reconfiguration costs. Do not interpret the current functional smoke test as evidence of attack prevention.

The browser proxy is a stable access path and can mask DVWA IP changes. Experiments must state which network and application-layer information the attacker can observe.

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

The MariaDB `users` and `guestbook` tables get fresh physical names in a single rename operation: `mtd_u_` or `mtd_g_` plus 16 lowercase hex characters generated by `bin2hex(random_bytes(8))`. No columns or row data are changed. At image build, `patch.php` tokenizes and rewrites selected DVWA PHP SQL templates; at request time, `request.php` reads the active names from MariaDB `information_schema` and places them in `$GLOBALS['dvwaSchemaNames']`. The live low-security SQLi source was verified to query through `sqli_users`, which resolves to the current users table. This is application-integrated query remapping, not only a database rename demonstration.

Mutation is triggered manually with `manage.php shuffle`; there is no periodic or event-based schema scheduler. The Compose `mtd` service rotates the DVWA container IP and does not trigger schema mutation. The mapping comes from MariaDB, so container recreation with the same database volume keeps the active names. This testbed uses a single DVWA container. HTTP requests hold a shared lock, and rotation waits for them to finish before taking the exclusive lock.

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

For the bounded scripted baseline-versus-schema-MTD comparison, start with a healthy, initialized testbed and canonical table names. From the repository root in PowerShell, run:

```powershell
python .\attacker\run_schema_experiments.py --trials 3
python .\attacker\run_table_name_experiments.py --trials 3
python .\attacker\summarize_results.py
```

The runner refuses non-loopback targets, unhealthy services, active IP-rotation/custom-attacker services, or a noncanonical initial schema. It records unique per-trial JSON, run-level JSON, and a combined log. Each MTD trial shuffles once before the request and restores canonical names afterward. It never removes containers or volumes. An operational failure stops the batch and marks its summary incomplete.

For controlled Low-security checks, compare the table-agnostic tautology with the table-name-dependent read-only check. The stale-name condition references literal `users`; the oracle-assisted condition supplies the current generated name from `manage.php status`. The latter is out-of-band control, not attacker SQL metadata enumeration. The current test showed the stale reference is rejected while benign login and database health remain functional; it also showed the same request succeeds when given the current table name. The table-agnostic tautology succeeds in both states. Keep these results distinct from Strix success and recovery metrics.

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
