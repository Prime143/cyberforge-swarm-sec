# Project Swarm-Sec — Master Project Charter

> **Governing Organization:** TOMOS Corporation (*Threat Oversight, Monitoring & Open Security*)  
> **Proposed Legal Entity:** TOMOS Security Operations Private Limited *(Incorporation in Progress)*  
> **Program Lead:** Vijay Bhagwat Ukande (`@Prime143`) — Founder, CEO & Lead Systems Architect  
> **Charter Effective Date:** December 27, 2026  
> **Kickoff (Day 1):** January 1, 2027 | **Internal GA (`v1.0.0`):** January 25, 2027 | **Hard Public Cutoff:** January 31, 2027

---

## 1. Strategic Goal & Engineering Aim

### Strategic Goal
Build, verify, and ship **Project Swarm-Sec `v1.0.0`** — **Real-World MAVLink v2 Zero-Trust Telemetry Sidecar for Autonomous UAVs**: a lightweight, drop-in, **RTCA DO-326A / ED-202A** aligned runtime security gateway for commercial and dual-use **ArduPilot / PX4** drone fleets. Sitting in front of the flight controller inside a non-root **Google Distroless** container, it blocks unsigned commands (**Ed25519**), replay attacks, and mid-flight GPS spoofing (`+0.005` deg physics anomaly detection) in real time without modifying flight-stack firmware.

### Engineering Aim & Validation Stack
Deliver an open-source defense utility ready for immediate testing by **drone startups, robotics labs, and defense/aerospace evaluators**, validated with **Python 3.11**, `pymavlink`, `PyNaCl`, **Google Distroless**, **ArduPilot SITL**, **QGroundControl**, and a **Red-Team UDP MITM harness** alongside deterministic CI Path-Guards and TOMOS webhook telemetry.

---

## 2. Active Execution Squad & Protected File Lanes

| GitHub Handle | Member | Ownership & Protected Write Lane |
| :--- | :--- | :--- |
| `@Prime143` | **Vijay Bhagwat Ukande** *(Program Lead)* | Architecture, `/contracts/*`, `.github/*`, `services/ingress_gateway/filters/kinematics.py`, `services/ingress_gateway/filters/replay_guard.py` |
| `@NadirMurudkar` | **Nadir Murudkar** | `services/ingress_gateway/crypto/verifier.py` — Ed25519 Signature Verification |
| `@MaazKhot` | **Khot Maaz** | `services/adversary_harness/mitm_proxy.py` — Red-Team MITM & Telemetry Spoofing Harness |
| `@Kaif2470` | **Kaif Pathan** | `infra/docker/Dockerfile.gateway` — Multi-Stage Non-Root Google Distroless Container |

*(Zero changes allowed outside a contributor's single authorized file lane. `.github/workflows/path-guard.yml` enforces isolation automatically on every Pull Request.)*

---

## 3. Strict `v1.0.0` Scope Freeze

| Category | In-Scope (`v1.0.0` GA) | Out-of-Scope (Deferred to `v2.0`) |
| :--- | :--- | :--- |
| **Core Modules** | `verifier.py`, `replay_guard.py`, `kinematics.py`, `mitm_proxy.py`, `Dockerfile.gateway` | Live RF radio / MAVLink flight controller hardware integration |
| **Data Contracts** | Frozen Pydantic schemas in `contracts/telemetry_frame.py` | Dynamic runtime schema evolution or multi-protocol adapters |
| **Verification** | `pytest` unit/integration suite, `pymavlink` + **ArduPilot SITL / QGroundControl** 4-vector hijack-defense validation, CI Path-Guards | Machine-learning / statistical anomaly detection models |
| **Security &Ops** | Live webhook telemetry, `bandit`/`ruff`/Trivy container scan, `docs/security-audit-v1.md` | Kubernetes multi-node cluster orchestration, cloud drone hosting |
| **Documentation & Media** | `PROJECT_CHARTER.md`, `ROADMAP.md`, `SPRINT_1_ISSUES.md`, `CHANGELOG.md`, Demo Clips 1–3 | Real-time web WebGL flight telemetry visualizer UI |

---

## 4. RACI Governance & 72-Hour Non-Response Escalation Policy

### RACI Matrix
| Workstream | `@Prime143` | `@NadirMurudkar` | `@MaazKhot` | `@Kaif2470` |
| :--- | :---: | :---: | :---: | :---: |
| Frozen Contracts & CI Path-Guards | **A / R** | I | I | I |
| Kinematics & Replay Filters (`kinematics.py`, `replay_guard.py`) | **A / R** | C | C | I |
| Ed25519 Verifier (`verifier.py`) | **A** | **R** | I | I |
| Adversary MITM Harness (`mitm_proxy.py`) | **A** | C | **R** | I |
| Distroless Container (`Dockerfile.gateway`) | **A** | C | I | **R** |
| Security Audit & `v1.0.0` Release Sign-Off | **A / R** | C | C | C |

*(**R** = Responsible, **A** = Accountable, **C** = Consulted, **I** = Informed)*

### 72-Hour Non-Response Escalation Policy
1. **Hour 0–24:** Task issued via TOMOS Lead Hub + GitHub Issue (`sprint_module_task.md`) + automated phone notification.
2. **Hour 48 (Check-In SLA):** Contributor submits status checkpoint or opens blocker ticket if delayed.
3. **Hour 72 (Escalation Threshold):** If no verified status log, commit, or blocker notice arrives within **72 hours**, Lead Architect (`@Prime143`) logs an SLA breach warning, engages the Golden Master failsafe lane, and takes over or reassigns execution to protect the January 25 / January 31 release commitment.

---

## 5. Master 4-Phase / 3-Sprint Schedule

| Phase / Sprint | Window | Target Tag | Acceptance Criteria & Deliverables |
| :--- | :--- | :--- | :--- |
| **Phase 0: Pre-Launch Readiness** | Dec 27 – Dec 31, 2026 | — | Active 4-person roster confirmed, departed seats purged, `/contracts/` frozen, Python 3.11 + Google Antigravity + synced forks verified on all contributor machines. |
| **Sprint 1: Isolated Module Execution** | Jan 1 – Jan 10, 2027 | `v0.1.0-alpha` | Isolated implementation inside protected lanes + module `pytest` suites + Demo Clip 1:<br>• `@Prime143` (`kinematics.py`, `replay_guard.py`): **Jan 1 – Jan 3**<br>• `@NadirMurudkar` (`verifier.py`): **Jan 1 – Jan 6**<br>• `@MaazKhot` (`mitm_proxy.py`): **Jan 1 – Jan 6**<br>• `@Kaif2470` (`Dockerfile.gateway`): **Jan 1 – Jan 7**<br>• Lead PR reviews, merges & `v0.1.0-alpha` tag: **Jan 8 – Jan 10** |
| **Sprint 2: Live QGroundControl Hijack-Defense Validation** | Jan 11 – Jan 18, 2027 | `v0.2.0-rc1` | Sequential MAVLink v2 (`pymavlink`) sidecar wiring (`verifier.py` -> `replay_guard.py` -> `kinematics.py`) without altering flight firmware; live **ArduPilot SITL & QGroundControl** visual hijack-defense validation across 4 MAVLink attack vectors (unsigned Ed25519 command, sequence replay, `+0.005` deg GPS spoof, malformed schema -> **100% drop rate, 0% false positives**); containerized sidecar integration run; Demo Clip 2. |
| **Sprint 3: Security Audit & GA Release** | Jan 19 – Jan 25, 2027 | `v1.0.0` | Static/security scan (`bandit`, `ruff`, Trivy non-root Distroless scan), `docs/security-audit-v1.md`, executive `README.md` & `CHANGELOG.md` release notes, Demo Clip 3 (Distroless build + release walkthrough), and `v1.0.0` GA tag. |
| **Phase 4: Contingency & Stabilization Buffer** | Jan 26 – Jan 31, 2027 | — | Protected 6-day stabilization buffer prior to hard public release cutoff (**Jan 31, 2027**), regression hardening, post-mortem documentation, and `v2.0` backlog planning. |

---

## 6. Weekly Operating Rhythm

- **Monday — Sprint Dispatch:** Publish scoped tasks and deadlines in GitHub Issues + TOMOS Lead Hub; dispatch phone alerts.
- **Wednesday — Pulse Check:** Verify active progress telemetry logs, resolve technical blocker tickets, and check contributor SLA timers.
- **Friday — PR Cutoff:** Contributors submit Pull Requests (`Closes #<id>`) with passing `pytest` output; CI Path-Guards execute automatically.
- **Sunday — Public & Lead Review Log:** Lead reviews merged artifacts, updates `ROADMAP.md` checkboxes, and archives weekly progress.

---

## 7. 5-Gate Definition of Done (DoD)

Every Pull Request and deliverable must clear all five gates before merge:
1. **Path-Guard Compliance:** `.github/workflows/path-guard.yml` passes with zero out-of-lane file touches.
2. **Frozen Contract Integrity:** All models import directly from `contracts/telemetry_frame.py` (`TelemetryFrame`, `Coordinates`, `Vector3D`, `SecurityEvent`) with `mypy --strict` & `ruff` cleanliness.
3. **Fail-Closed Verification:** Unit & adversarial `pytest` checks confirm 100% rejection on malformed, forged, replayed, or kinematically impossible inputs.
4. **Traceability:** PR title/body cites `Closes #<issue_id>` and matches the assigned TOMOS Lead Hub deliverable.
5. **Security & Hygiene:** Zero hardcoded secrets, zero unapproved packages beyond `requirements.txt`, and Lead Architect (`@Prime143`) approval.

---

## 8. KPI Scorecard

| Key Performance Indicator | Target | Measurement Method |
| :--- | :---: | :--- |
| **Adversarial Attack Drop Rate** | **100%** | Automated Sprint 2 4-vector attack suite |
| **Clean Frame False Positives** | **0%** | Verified benign telemetry replay harness |
| **CI Path-Guard Compliance** | **100%** | GitHub Actions workflow + `/api/webhooks/github` stream |
| **Container Runtime Posture** | **Non-Root Distroless** | Dockerfile user check + Trivy zero-shell inspection |
| **Squad Execution SLA Adherence** | **>= 85%** | 72-hour check-in & Friday PR cutoff compliance |

---

## 9. Risk Register

| Risk ID | Risk Description | Likelihood | Impact | Mitigation / Fallback Control |
| :--- | :--- | :---: | :---: | :--- |
| **RSK-01** | Contributor attrition or >72h unresponsiveness | Medium | High | 72-hour escalation trigger; Lead (`@Prime143`) holds Golden Master standby & `kinematics.py`/`replay_guard.py` lanes directly. |
| **RSK-02** | Contributor attempts out-of-lane edits breaking contracts | Medium | Medium | Automated CI Path-Guard + `CODEOWNERS` hard block failing unauthorized PRs before merge. |
| **RSK-03** | Integration drift between `verifier.py` and filter chain | Low | High | Strict contract freeze in `contracts/telemetry_frame.py` + dedicated Sprint 2 sequential E2E wiring window. |
| **RSK-04** | Late blockers threatening Jan 25 internal completion | Medium | Medium | Built-in **6-day stabilization buffer (Jan 26 – Jan 31, 2027)** before hard public cutoff. |

---

&copy; 2026 **TOMOS Corporation** (**TOMOS Security Operations Private Limited**). All rights reserved.
