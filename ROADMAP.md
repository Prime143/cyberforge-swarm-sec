# Project Swarm-Sec — Milestone & Release Roadmap (`v1.0.0`)

> **Organization:** TOMOS Corporation (*Threat Oversight, Monitoring & Open Security*)  
> **Program Lead:** Vijay Bhagwat Ukande (`@Prime143`)  
> **Execution Window:** January 1, 2027 &rarr; January 25, 2027 (Internal GA) &middot; Hard Public Cutoff: January 31, 2027

---

## Phase 0: Pre-Launch Readiness (`Dec 27 – Dec 31, 2026`)
- [x] Finalize active 4-person squad (`@Prime143`, `@NadirMurudkar`, `@MaazKhot`, `@Kaif2470`) & purge departed seats
- [x] Freeze Pydantic schema contracts in `contracts/telemetry_frame.py`
- [x] Bind GitHub `.github/CODEOWNERS` & `.github/workflows/path-guard.yml` to active lanes
- [x] Publish `PROJECT_CHARTER.md`, `ROADMAP.md`, and `docs/SPRINT_1_ISSUES.md`
- [ ] Verify local Python 3.11 environments, Google Antigravity rules, and synced contributor forks (`Dec 30–31`)
- [ ] Open the 5 Sprint 1 GitHub Issues (`Dec 30`)

---

## Sprint 1: Isolated Module Execution (`Jan 1 – Jan 10, 2027` &rarr; Tag `v0.1.0-alpha`)
- [ ] **Jan 1 – Jan 3 (`@Prime143`):** Implement `KinematicsFilter` physics anomaly bounds in `services/ingress_gateway/filters/kinematics.py` + unit tests
- [ ] **Jan 1 – Jan 3 (`@Prime143`):** Implement `ReplayGuard` sliding window defense in `services/ingress_gateway/filters/replay_guard.py` + unit tests
- [ ] **Jan 1 – Jan 6 (`@NadirMurudkar`):** Implement `Ed25519Verifier` constant-time signature verification in `services/ingress_gateway/crypto/verifier.py` + unit tests
- [ ] **Jan 1 – Jan 6 (`@MaazKhot`):** Implement `AdversaryProxy` spoofing & drift injection in `services/adversary_harness/mitm_proxy.py` + unit tests
- [ ] **Jan 1 – Jan 7 (`@Kaif2470`):** Complete multi-stage non-root Distroless build in `infra/docker/Dockerfile.gateway` + container build check
- [ ] **Jan 8 – Jan 10 (`@Prime143`):** PR reviews, Path-Guard compliance checks, merges to `main`, and cut tag **`v0.1.0-alpha`**
- [ ] **Demo Clip 1 (Reserved):** `[CI Path-Guard + Live Governance Webhook Walkthrough]` *(Link TBD)*

---

## Sprint 2: E2E Wiring & Adversarial Stress (`Jan 11 – Jan 18, 2027` &rarr; Tag `v0.2.0-rc1`)
- [ ] Wire full sequential pipeline (`verifier.py` &rarr; `replay_guard.py` &rarr; `kinematics.py`)
- [ ] Execute 4-vector adversarial verification suite:
  - [ ] Invalid Ed25519 signature rejection (`100%` drop)
  - [ ] Sequence replay attack rejection (`100%` drop)
  - [ ] `+0.005` deg stealth GPS coordinate spoof rejection (`100%` drop)
  - [ ] Malformed Pydantic frame schema rejection (`100%` drop, `0%` false positives on valid stream)
- [ ] Verify containerized end-to-end integration run inside non-root Distroless image
- [ ] Cut pre-release tag **`v0.2.0-rc1`**
- [ ] **Demo Clip 2 (Reserved):** `[Split-Screen Attack vs. Defense Live Pipeline]` *(Link TBD)*

---

## Sprint 3: Security Audit & `v1.0.0` GA (`Jan 19 – Jan 25, 2027` &rarr; Tag `v1.0.0`)
- [ ] Execute static & container security scans (`bandit`, `ruff`, Trivy non-root verification)
- [ ] Publish security audit report at `docs/security-audit-v1.md`
- [ ] Finalize executive `README.md` documentation and release `CHANGELOG.md`
- [ ] Tag and publish **`v1.0.0` GA** (`Target Internal Completion: Jan 25, 2027`)
- [ ] **Demo Clip 3 (Reserved):** `[Distroless Hardened Build & v1.0.0 Release Walkthrough]` *(Link TBD)*

---

## Phase 4: Contingency Buffer & Post-Mortem (`Jan 26 – Jan 31, 2027`)
- [ ] Protected 6-day stabilization buffer prior to **Jan 31, 2027** hard public release cutoff
- [ ] Document engineering post-mortem & open `v2.0` planning backlog (ML anomaly models, hardware telemetry, telemetry UI)
