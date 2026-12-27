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

| GitHub Handle | Assigned Target File Path (Exclusive Write Lane) |
| :--- | :--- |
| `@Kaif2470` | `infra/docker/Dockerfile.gateway` |
| `@NadirMurudkar` | `services/ingress_gateway/crypto/verifier.py` |
| Seat 03 (`@Prime143` Lead Backfill) | `services/ingress_gateway/filters/kinematics.py` |
| `@MaazKhot` | `services/adversary_harness/mitm_proxy.py` |
| Seat 05 (`@Prime143` Lead Backfill) | `services/ingress_gateway/filters/replay_guard.py` |
| `@Prime143` (Lead Architect) | Full repository oversight (Lead bypass) |

- **CI Enforcement:** `.github/workflows/path-guard.yml` automatically fails any Pull Request that touches even one file outside the contributor's assigned target path. If a required change appears to touch another file or `/contracts/`, STOP and escalate to the Lead Architect (`@Prime143`).

---

## 3. Engineering & Verification Standards

- **Zero-Trust Validation (Fail Closed):** Every ingress filter, verifier, and guard MUST fail closed — immediately drop/reject the frame and log/emit an explicit rejection (`SecurityEvent` / `False`) — on any malformed, invalid-schema, tampered, non-monotonic/replayed, or physically impossible telemetry packet. Never silently pass unverified data.
- **Dependency Discipline:** Do NOT add or import any external third-party packages without first checking `requirements.txt` (and `pyproject.toml`) and receiving Lead Architect approval.
- **Mandatory Pre-Commit Verification:** Always run local syntax checks and unit tests (`pytest`) before suggesting a commit or Pull Request. Also verify compliance with `pyproject.toml` standards (`ruff` line length 100, `mypy --strict` for Python 3.11).
- **Code Preservation:** Preserve existing comments, logging, and type signatures on untouched code. Keep edits minimal, scoped, and deterministic.
