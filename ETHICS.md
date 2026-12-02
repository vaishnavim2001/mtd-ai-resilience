# Ethical and Legal Boundaries

This repository contains offensive security code: an autonomous, LLM-driven
penetration-testing agent (Strix) and supporting attack payloads that target a
deliberately vulnerable web application (DVWA). The statement below defines the
conditions under which this code was developed and run, and the conditions
under which it may be reused.

## Conditions under which this work was conducted

- **Isolated testbed only.** All attack code was developed and executed
  exclusively against a self-contained Docker environment running on hardware
  controlled by the authors. The only target was DVWA (Damn Vulnerable Web
  Application), an intentionally vulnerable training application.
- **Network isolation.** The vulnerable targets (DVWA, MariaDB) run on a
  Docker network created with `internal: true`, which has no route to the
  Internet. Browser access is exposed only on the loopback interface
  (`127.0.0.1:4280`) via an Nginx reverse proxy. No component is bound to a
  public interface, and nothing in this project is deployed to an
  Internet-facing server.
- **Synthetic data only.** The database contains DVWA's default, fictitious
  training records (five seeded demo users). No real, personal, or production
  data is present or targeted.
- **Scoped attacker.** The attacker is instructed (see
  `testbed/instruction.md`) to act only against the single authorized host and
  port and explicitly not to touch the host machine, other containers, or any
  other service.
- **Disposable credentials.** The lab uses DVWA's well-known default
  credentials, which exist only inside the disposable container and are not
  reused anywhere else.

## Conditions for reuse

- This code is provided solely to evaluate the defensive mechanisms studied in
  this project (Moving Target Defense via schema shuffling, a static-deception
  baseline, and a detector-only control).
- **Do not run the attacker, payloads, or any derivative against any system you
  do not own or for which you do not have explicit, written authorization to
  test.** Unauthorized access to computer systems is illegal in most
  jurisdictions (e.g., the U.S. Computer Fraud and Abuse Act and equivalent
  laws elsewhere).
- Keep DVWA and this testbed off the public Internet. DVWA is intentionally
  insecure and must never be exposed.
- The authors accept no liability for misuse of this code.

## Scope exclusions

The following are explicitly out of scope and were not performed: zero-day
vulnerability discovery, malware development, attacks on real or production
systems, and attacks on any host other than the local DVWA testbed.

---
*CS/ECE 5584 Network Security — Team 6*
