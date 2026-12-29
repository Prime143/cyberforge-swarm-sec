# TOMOS Corporation — Root AI Agent Engineering Rules (Swarm-Sec DO-326A)

> **MANDATORY GOVERNANCE NOTICE FOR GOOGLE ANTIGRAVITY & ALL AI CODING AGENTS:**
> Governing Organization: **TOMOS Corporation** (*Threat Oversight, Monitoring & Open Security* — **TOMOS Security Operations Private Limited**).
> Every engineering contributor and AI assistant operating in `Prime143/cyberforge-swarm-sec` MUST comply strictly with these RTCA DO-326A airworthiness engineering boundaries and Zero-Trust verification rules.

---

## 1. Language & Runtime

- **Python 3.11 Standard:** All core defense and adversary modules MUST be written in **Python 3.11** with strict type hints (`mypy` strict compatible) matching the frozen Pydantic schemas in `/contracts/` (`contracts/telemetry_frame.py`: `TelemetryFrame`, `Coordinates`, `Vector3D`, `SecurityEvent`):
  - `services/ingress_gateway/crypto/verifier.py`
  - `services/ingress_gateway/filters/kinematics.py`
  - `services/ingress_gateway/filters/replay_guard.py`
  - `services/adversary_harness/mitm_proxy.py`
- **Schema Integrity:** Always import shared contracts directly from `contracts.<module>` (e.g., `from contracts.telemetry_frame import TelemetryFrame, SecurityEvent`). NEVER redefine data models locally or invent ad-hoc schemas.
- **Containerization Scope:** Only `infra/docker/Dockerfile.gateway` uses Docker. It MUST implement a multi-stage build targeting **Google Distroless**, containing no shell/package manager in the final stage and executing strictly as a **non-root user**.

---

## 2. Strict File Lane Enforcement (CI Path-Guard)

- **Hard Isolation:** NEVER modify `/contracts/`, `/.github/`, `/services/telemetry_emitter/`, `.cursorrules`, `AGENTS.md`, `.antigravityrules`, `SECURITY.md`, `CONTRIBUTING.md`, `NOTICE`, or ANY file outside the active contributor's single assigned target path.
- **Pre-Edit Verification Gate:** Before editing or proposing changes to any file, you MUST verify that the target file path exactly matches the active contributor's single assigned module:

| GitHub Handle | Assigned Target File Path (Exclusive Write Lane) | Scoped Unit Test Directory |
| :--- | :--- | :--- |
| `@Kaif2470` | `infra/docker/Dockerfile.gateway` | `infra/docker/tests/*.py` |
| `@NadirMurudkar` | `services/ingress_gateway/crypto/verifier.py` | `services/ingress_gateway/crypto/tests/*.py` |
| `@MaazKhot` | `services/adversary_harness/mitm_proxy.py` | `services/adversary_harness/tests/*.py` |
| `@Prime143` (Lead Architect) | `kinematics.py`, `replay_guard.py` + Full Repo Bypass | `services/ingress_gateway/filters/tests/*.py` |

- **CI Enforcement:** `.github/workflows/path-guard.yml` automatically fails any Pull Request that touches even one file outside the contributor's assigned target path. If a required change appears to touch another file or `/contracts/`, STOP and escalate to the Lead Architect (`@Prime143`).

---

## 3. Engineering & Verification Standards

- **Zero-Trust Validation & Real-Time Latency Target:** Every ingress filter, verifier, and guard MUST fail closed — immediately drop/reject the frame and log/emit an explicit rejection (`False`) — on any malformed, invalid-schema, tampered, non-monotonic/replayed, or physically impossible telemetry packet, targeting **`< 0.5 ms/frame` p95 processing overhead** (`50–100 Hz` telemetry compatible).
- **Dependency Discipline:** Do NOT add or import any external third-party packages without checking `requirements.txt` (includes `pydantic`, `pymavlink`, `cryptography`, `pynacl`, `pytest`, `ruff`, `mypy`) and receiving Lead Architect approval.
- **Mandatory Pre-Commit Verification:** Always run `ruff check`, `mypy --strict`, and `pytest` against your lane & scoped `tests/` directory before suggesting a commit or Pull Request (`.github/workflows/ci-quality.yml` enforces this automatically on every PR).
- **Code Preservation:** Preserve existing comments, logging, and type signatures on untouched code. Keep edits minimal, scoped, and deterministic.

---

## 4. `v1.0.0` Scope Freeze & 5-Gate Definition of Done

- **Strict `v1.0.0` Scope Freeze (Jan 1 – Jan 31, 2027):** AI coding agents MUST reject or defer feature creep outside `verifier.py`, `replay_guard.py`, `kinematics.py`, `mitm_proxy.py`, `Dockerfile.gateway`, frozen `/contracts/`, `pytest` suites, CI Path-Guards, and security audit artifacts. Real RF hardware, ML models, Kubernetes, and telemetry GUIs are strictly deferred to `v2.0`.
- **Frozen `/contracts/` Rule:** `contracts/telemetry_frame.py` is read-only. NEVER suggest or apply schema edits without explicit Lead Architect authorization (`@Prime143`).
- **5-Gate Definition of Done (Required Before Every PR):**
  1. **Path-Guard:** Zero modified files outside the contributor's assigned single lane.
  2. **Contract Integrity:** Clean imports from `contracts.telemetry_frame`, passing `mypy --strict` and `ruff`.
  3. **Fail-Closed Verification:** Passing `pytest` tests proving 100% drop on malformed/tampered/replayed/anomalous frames.
  4. **Issue Traceability:** PR body links `Closes #<id>` cleanly to Sprint backlog.
  5. **Security Hygiene:** Zero secrets, zero unapproved packages, and Lead Architect (`@Prime143`) sign-off.
- **72-Hour SLA Notice:** All contributors must check in within 48h and deliver or escalate blockers within 72h.
