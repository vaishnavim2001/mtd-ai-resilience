# MTD-AI Resilience

## Evaluating Moving Target Defense Resilience Against Autonomous AI-Driven Attackers

This project evaluates how effectively Moving Target Defense (MTD) techniques can defend systems against autonomous and adaptive AI-driven attackers.

The study focuses on whether an AI attacker can adapt its reconnaissance, vulnerability identification, exploitation, and attack planning when the target environment dynamically changes.

The current implementation investigates **application-layer database schema mutation** as a Moving Target Defense mechanism. It combines proactive, time-based schema changes with reactive, detector-triggered changes.

## Research Questions

- Do MTD techniques remain effective against autonomous AI attackers?
- Which MTD limitations become most important when facing adaptive AI attackers?
- How do different MTD strategies affect attack success and time-to-compromise?
- Can combining proactive and reactive MTD mechanisms improve resilience against adaptive attacks?

## Experimental Environment

The project uses a controlled and isolated Docker-based environment containing intentionally vulnerable applications and configurable MTD mechanisms.

The current testbed uses:

- **DVWA (Damn Vulnerable Web Application):** Intentionally vulnerable target application.
- **MariaDB:** Database backend containing the application's data.
- **Docker Compose:** Runs the isolated experimental environment.
- **Strix:** Autonomous AI-driven security testing agent used as the attacker.
- **Python:** Experiment orchestration, result collection, and analysis.

The attacker interacts with the target through its HTTP interface. It can perform activities such as:

- Application reconnaissance
- Vulnerability identification
- SQL injection testing and exploitation
- Adaptive attack planning

The attacker is treated as a black-box agent. The experiments focus on its observable behavior and outcomes rather than modifying its internal decision-making process.

## MTD Techniques

### Current Implementation: Application-Layer Database Schema Mutation

The current implementation uses database table-name randomization to make previously discovered SQL injection paths less reliable.

The application uses two canonical logical table names:

- `users`
- `guestbook`

The physical database table names are dynamically changed to randomized names. The application rewrites canonical table references to the current physical names, allowing legitimate application requests to continue operating after a mutation.

Three defense modes are implemented:

| Mode            | Description                                               |
| --------------- | --------------------------------------------------------- |
| `none`          | No MTD protection; baseline condition                     |
| `schema_timed`  | Proactive schema mutation at configured time intervals    |
| `schema_event`  | Reactive schema mutation triggered by suspicious activity |
| `schema_hybrid` | Combines timed and event-triggered schema mutation        |

### Hybrid MTD

The primary focus of the current experiments is **hybrid MTD**, which combines two strategies:

1. **Timed mutation:** Periodically changes physical database table names to reduce the useful lifetime of information gathered by an attacker.
2. **Event-triggered mutation:** Changes physical table names in response to suspicious requests detected by the defense mechanism.

The hybrid approach is intended to reduce the attacker's opportunity to reuse previously discovered information while maintaining normal application functionality.

### Other MTD Approaches

The broader research considers additional MTD approaches, including:

- Time-based IP/port hopping
- Diversity-based MTD
- Redundancy-based MTD

These approaches provide additional research directions and comparison points. They should not be interpreted as features already implemented in the current database schema mutation testbed.

## Implementation Architecture

The main implementation is located in `testbed/schema/`.

| File          | Responsibility                                                                                |
| ------------- | --------------------------------------------------------------------------------------------- |
| `defense.php` | Implements timed, event-triggered, and hybrid defense logic                                   |
| `schema.php`  | Handles schema locking, logical-to-physical table mapping, and physical table renaming        |
| `request.php` | Integrates defense processing with application requests                                       |
| `manage.php`  | Provides trusted management operations, including marker initialization and schema management |

The implementation uses database locking to coordinate application requests and schema mutations. Physical table renaming uses MariaDB's atomic `RENAME TABLE` operation.

This coordination is intended to prevent application requests from observing an inconsistent table mapping while a mutation is in progress.

## Experimental Methodology

The experiments compare attacker behavior under different defense conditions.

The main comparison is between:

- **Baseline:** DVWA with no MTD (`none`).
- **Hybrid MTD:** DVWA with both timed and event-triggered schema mutation (`schema_hybrid`).

The same target application and attacker configuration should be used across comparison conditions wherever possible.

The Strix experiment runner supports the four defense modes:

- `none`
- `schema_timed`
- `schema_event`
- `schema_hybrid`

Experiment configuration and methodology are documented in `experiments/PROTOCOL.md`.

The experiment runner is located at:

`experiments/run_strix_experiment.py`

Offline runner tests are located at:

`tests/test_strix_runner.py`

## Evaluation Metrics

The experiments are intended to measure:

- **Attack Success Probability (ASP):** Proportion of valid trials in which the attacker successfully achieves the defined attack objective.
- **Mean Time to Compromise (MTTC):** Average time required for successful compromise.
- **Attack Cost:** Number of actions, requests, or resources required by the attacker.
- **Defense Cost:** Computational and operational overhead introduced by the MTD mechanism.
- **Service Availability:** Whether legitimate application requests continue to succeed during defense operations.
- **Mutation Activity:** Number and timing of successful schema mutations.

Trials that fail because of infrastructure errors, timeouts, or incomplete execution must be identified separately rather than counted as successful or unsuccessful attacks.

## Current Experimental Status

The current Strix evaluation uses:

- Strix 1.7.0
- OpenAI `gpt-4o-mini`
- OpenAI Chat Completions API
- DVWA running in the Docker testbed
- A 300-second wall-clock limit per trial

### Latest Experiment Results

The latest evaluation attempted:

| Condition                    | Trials attempted | Completed trials |
| ---------------------------- | ---------------: | ---------------: |
| Baseline (`none`)            |                1 |                0 |
| Hybrid MTD (`schema_hybrid`) |               10 |                0 |
| **Total**                    |           **11** |            **0** |

All 11 trials reached the 300-second wall-clock limit and were classified as incomplete infrastructure/timeout failures.

Additional observations:

- The baseline Strix run identified a SQL injection vulnerability but did not complete the attack evaluation.
- The hybrid runs did not complete within the configured time limit.
- The timed and event-triggered defense controllers were reported as active during the hybrid runs.
- No schema mutations were recorded during the 10 hybrid trials.
- Marker initialization was verified before the trials, but successful marker retrieval by the attacker was not demonstrated.

**These results are inconclusive.** They do not establish that hybrid MTD successfully prevents attacks, nor do they establish a measured attack success rate or improvement in time-to-compromise.

Further validation is required to determine why the hybrid defense recorded no mutations and why Strix did not complete its evaluations.

## Research Limitations and Considerations

The evaluation considers several limitations that can affect MTD effectiveness:

- **Detection dependence:** Event-triggered MTD depends on suspicious activity being detected correctly.
- **Mutation timing:** Timed MTD may leave an attacker sufficient time to complete an attack between mutations.
- **Reconfiguration overhead:** Schema changes require coordination and can introduce request latency.
- **Service availability:** Defense operations must not prevent legitimate application requests from succeeding.
- **Resource overhead:** Frequent mutations may increase database and application resource consumption.
- **Operational complexity:** Combining multiple defense triggers requires reliable coordination and consistent state management.

These limitations will be considered when interpreting experimental results.

## Repository Structure

```text
mtd-ai-resilience/
│
├── attacker/
│
├── experiments/
│   ├── run_strix_experiment.py
│   └── PROTOCOL.md
│
├── testbed/
│   ├── schema/
│   │   ├── defense.php
│   │   ├── schema.php
│   │   ├── request.php
│   │   └── manage.php
│   └── Makefile
│
├── tests/
│   └── test_strix_runner.py
│
└── README.md
```

Additional experiment outputs and supporting files may be stored in the `results/` and `testbed/strix_runs/` directories. These contain generated evidence and should not be treated as source code.

## Getting Started

### Prerequisites

- Git
- Docker Desktop with Docker Compose
- Python
- Strix, for autonomous attacker experiments
- An appropriately configured LLM API key, for Strix execution

### Start the Testbed

From the repository root, run:

```powershell
cd testbed
make up
```

Once the containers are running, the DVWA setup page is available at:

```text
http://localhost:4280/setup.php
```

Use the experiment protocol for the required database setup, defense configuration, and attacker execution steps.

### Running Experiments

The experiment runner is:

```text
experiments/run_strix_experiment.py
```

Refer to `experiments/PROTOCOL.md` for the supported configuration, execution procedure, and result-handling instructions.

Do not commit API keys, credentials, local Strix configuration files, or other secrets to the repository.

## Working With the Repository

The shared implementation branch is:

```text
feature/hybrid-mtd
```

### For a New Team Member

Clone the repository:

```powershell
git clone <repository-url>
cd mtd-ai-resilience
```

Fetch the latest remote branches and switch to the shared implementation branch:

```powershell
git fetch origin
git switch feature/hybrid-mtd
git pull origin feature/hybrid-mtd
```

Create your own branch before making changes:

```powershell
git switch -c <your-branch-name>
```

For example:

```powershell
git switch -c feature/experiment-analysis
```

Verify your current branch:

```powershell
git branch --show-current
git status
```

### For Existing Team Members

Update your local shared implementation branch:

```powershell
git fetch origin
git switch feature/hybrid-mtd
git pull origin feature/hybrid-mtd
```

Create a separate branch for your work:

```powershell
git switch -c <your-branch-name>
```

### Commit and Push Your Changes

After making and testing changes:

```powershell
git status
git add <files-to-commit>
git commit -m "Describe your changes"
git push -u origin <your-branch-name>
```

Team members should work on their own branches and submit changes for review rather than directly pushing experimental or implementation changes to the shared branch.

## Scope

The project focuses on network and application-level attacks against MTD mechanisms in a controlled environment.

The following are outside the scope of the project:

- Zero-day vulnerability discovery
- Malware development
- Physical attacks
- Real-world production systems

## Team

**Team 6 — CS/ECE 5584 Network Security**

- Jose Pagan
- Ruru Ito
- Vaishnavi Managoli
