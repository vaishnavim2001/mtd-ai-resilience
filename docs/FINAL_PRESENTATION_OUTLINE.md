# Final Presentation Outline

## 1. Research question and scope

- **Question:** Does application-layer schema shuffling disrupt a persistent-context autonomous LLM SQL injection attacker, and what availability cost does it impose?
- Explain the gap between a fixed stale-name attack failing and an adaptive agent recovering through ordinary HTTP observations.
- Scope: this repository's custom HTTP agent and DVWA/MariaDB schema MTD. Strix is a separate workstream.

## 2. System architecture and MTD mechanism

Use one diagram to show the attacker/controller boundary and what the defense changes:

```mermaid
flowchart LR
  A[Custom agent\nHTTP-only context] -->|scoped requests; no MTD state| N[Nginx loopback proxy]
  N --> D[DVWA request hook and patched SQL templates]
  D -->|canonical logical name → active physical name| DB[(MariaDB)]
  C[Trusted experiment controller] -->|before MTD trial: shuffle; after trial: reset| M[manage.php]
  M -->|atomic multi-table rename| DB
```

- **What moves:** physical `users` and `guestbook` table identifiers.
- **When:** the current experiment controller shuffles before an MTD trial and restores afterward; this is not continuous or event-triggered rotation.
- **How:** `manage.php` renames both tables; request-time mapping and selected SQL-template rewriting preserve supported application behavior. Randomized mappings stay in the controller path.

## 3. Experimental design and controls

- Primary conditions: scripted canonical baseline vs stale-name after shuffle; future live LLM baseline vs schema MTD remains unrun.
- Non-AI fixed-payload control is live and interpretable as a mechanism check, not as a substitute for an adaptive LLM.
- Oracle rediscovery is a privileged diagnostic control, never a primary attacker condition.
- Detector-only and static-deception conditions are simulated/mock-only; dialect mutation is simulated. No verified live defense comparison, dialect switching, hybrid MTD, or Strix integration is in scope/evidence.
- State independent trial as the unit. Individual requests/probes are repeated observations, not independent trials.

## 4. Main attack-success comparison

Show only live scripted results in the primary result graphic/table, with Wilson 95% CIs and denominators:

| Live scripted condition | Verified successes / eligible trials | Rate | Wilson 95% CI |
|---|---:|---:|---:|
| Table-dependent canonical baseline | 3/3 | 100% | 43.9–100% |
| Stale-name request after schema shuffle | 0/3 | 0% | 0–56.1% |
| Oracle-assisted rediscovery (diagnostic) | 3/3 | 100% | 43.9–100% |
| Table-agnostic tautology, canonical / shuffled | 3/3 / 3/3 | 100% / 100% | 43.9–100% each |

- Label as preliminary, scripted, one target and payload set; no statistical significance claim.
- Separate callout: **zero live custom-LLM trials**. Mock pipeline output was 4/6 baseline and 0/6 MTD among classifiable records, with 2 incomplete records per condition. Label these only as mock/software-path results; do not plot them as empirical efficacy.

## 5. Availability and performance

- Live evidence: one functional smoke recorded the expected benign ID=2 lookup and restoration. It is not a repeated availability benchmark.
- No live benchmark sessions; therefore no empirical latency distribution, downtime, recovery time, throughput, or mutation overhead.
- Keep mock results visually separate: five mock session IDs; 22/22 mock probes per summarized phase; mock p95 0.016 s and median mock mutation duration 0.094 s. Mock p50/p99 and recovery/downtime values are absent. These numbers are not service-performance findings.
- Distinguish probe counts, benchmark sessions, and independent experimental replicates.

## 6. Interpretation, limitations, and professor feedback

- Security boundary: shuffling disrupted the tested table-name-dependent stale request, while the table-agnostic request remained successful. Schema MTD does not defeat all SQL injection.
- Security versus availability: the attack-side mechanism has a small live scripted signal; its cost to benign service under load is unmeasured.
- Stale actions/recovery: the fixed stale-name control failed 0/3; it does not measure an LLM noticing, recovering, or its recovery cost. No live agent traces exist.
- Uncertainty: n=3 per live scripted cell yields wide Wilson intervals; no confirmatory inference. Three older no-MTD records lack verified outcomes and are reported missing, not failures.
- Scope/fallback: if live provider approval or availability prevents the primary agent study, report scripted controls as limited mechanism evidence only; never relabel mock runs as empirical or substitute them for the LLM condition.
- Detector/prior-defense comparison: no executable live detector-only implementation is present. Compare to relevant prior defenses only after adding verified scholarly references; repository citations are software/setup references, not efficacy studies.
- Future tests: approved matched live LLM conditions with at least ten independent trials where feasible; real availability sessions under a declared workload; then separately specified periodic/event-triggered schedules and any diversity/redundancy or hybrid strategy.

## 7. Reproducibility and conclusion

- Cite `attacker/analysis_output_20261111/research_summary.md` and its CSVs; preserve raw artifacts and identify evidence class on every chart/table.
- Conclude narrowly: current data support a preliminary scripted mechanism result, not a demonstrated reduction in autonomous-agent success or validated availability preservation.
- End with the two missing decisive measurements: repeated live agent baseline/MTD trials and real benign availability/performance sessions.
