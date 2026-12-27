# Sprint 1 Ready-to-Publish GitHub Issues (`Jan 1 – Jan 10, 2027` -> `v0.1.0-alpha`)

> **Publishing Target:** Open all 5 issues on **December 30, 2026** in `Prime143/cyberforge-swarm-sec` using `.github/ISSUE_TEMPLATE/sprint_module_task.md`, then mirror each issue number into TOMOS Lead Hub (`/lead-hub`).

---

## Issue 1 — Kinematics Anomaly Filter (`@Prime143`)
**Title:** `[Sprint 1] KinematicsFilter: Implement velocity & vertical descent anomaly gating`  
**Labels:** `sprint-1`, `do-326a`, `filter`  
**Assignee:** `@Prime143`  
**Due Date:** `2027-01-03`  
**Protected File Lane:** `services/ingress_gateway/filters/kinematics.py`

### Specification
- Import `TelemetryFrame` from `contracts.telemetry_frame` (frozen contract).
- Maintain per-`drone_id` state cache (`self.state_cache`) storing prior timestamp (`timestamp_utc_ns`) and `Coordinates` / `Vector3D` state.
- Inside `KinematicFilter.evaluate_kinematics(self, frame: TelemetryFrame) -> bool`:
  - Compute $\Delta t$ from `timestamp_utc_ns` (reject non-monotonic or invalid timestamps cleanly).
  - Compute velocity magnitude / $\Delta V$ against `self.max_velocity` (`35.0` m/s default) and vertical descent rate against `self.max_descent` (`8.0` m/s default).
  - Reject sudden teleportation / coordinate jumps (`+0.005` deg MITM drift) and return `False` (fail closed) on any physical violation or malformed frame.
- Verification: `pytest` unit tests passing for valid flight paths, excessive horizontal/vertical speeds, coordinate spoof jumps, and non-monotonic timestamps.

---

## Issue 2 — Anti-Replay Guard (`@Prime143`)
**Title:** `[Sprint 1] ReplayGuard: Implement sliding-window sequence_id anti-replay defense`  
**Labels:** `sprint-1`, `do-326a`, `filter`  
**Assignee:** `@Prime143`  
**Due Date:** `2027-01-03`  
**Protected File Lane:** `services/ingress_gateway/filters/replay_guard.py`

### Specification
- Import `TelemetryFrame` from `contracts.telemetry_frame`.
- Maintain bounded per-`drone_id` sliding window cache (`collections.deque` + tracking set) governed by `self.window_size` (`100` frames default) in `self.seen_sequences`.
- Inside `ReplayGuard.check_replay(self, frame: TelemetryFrame) -> bool`:
  - Extract `frame.drone_id` and `frame.sequence_id`.
  - Return `False` immediately if `sequence_id` is already present (exact replay) OR falls behind the lowest accepted boundary of the sliding window (stale out-of-window replay).
  - Enforce strict memory cap using `window_size` eviction; return `True` only for fresh in-window sequences.
- Verification: `pytest` tests verifying fresh monotonic frames, out-of-order within window vs. expired below window, exact duplicate replay drop, and bounded memory across `> 500` frames.

---

## Issue 3 — Ed25519 Cryptographic Verifier (`@NadirMurudkar`)
**Title:** `[Sprint 1] Ed25519Verifier: Implement canonical frame serialization & signature verification`  
**Labels:** `sprint-1`, `do-326a`, `crypto`  
**Assignee:** `@NadirMurudkar`  
**Due Date:** `2027-01-06`  
**Protected File Lane:** `services/ingress_gateway/crypto/verifier.py`

### Specification
- Preserve existing telemetry hook `from infra.scripts.chaos_injector import start_chaos_engine`.
- Decode hex public key `self.public_key` using `cryptography` or `pynacl` (already declared in `requirements.txt`).
- Inside `Ed25519Verifier.verify_frame(self, frame: TelemetryFrame) -> bool`:
  - Deterministically serialize `TelemetryFrame` excluding `signature` into canonical UTF-8 JSON bytes (`sort_keys=True`, consistent separators) matching emitter signing conventions.
  - Decode `frame.signature` from hex and perform constant-time Ed25519 signature verification against canonical bytes.
  - Fail closed (`return False`) on any bad hex, invalid signature length, corrupted payload, or cryptographic exception — never raise uncaught exceptions on untrusted telemetry.
- Verification: `pytest` tests covering valid signed frames, altered coordinates/sequence tampering, malformed hex signatures, and wrong public key rejection (`Closes #<id>`).

---

## Issue 4 — Adversary MITM Proxy Harness (`@MaazKhot`)
**Title:** `[Sprint 1] AdversaryProxy: Implement telemetry interception & +0.005 deg stealth drift injection`  
**Labels:** `sprint-1`, `do-326a`, `red-team`  
**Assignee:** `@MaazKhot`  
**Due Date:** `2027-01-06`  
**Protected File Lane:** `services/adversary_harness/mitm_proxy.py`

### Specification
- Implement `AdversaryProxy.intercept_and_tamper(self, raw_frame_bytes: bytes) -> bytes` strictly for controlled local/lab verification:
  - Parse incoming JSON / UTF-8 encoded `TelemetryFrame` payload cleanly (handling malformed input safely without crashing).
  - Apply deterministic attack mutations: e.g., stealth latitude coordinate drift (`+0.005` degrees) while retaining or forging frame structure to attempt bypassing naive gateway validation.
  - Re-serialize and return tampered bytes cleanly for forwarding into ingress tests.
- Ensure clear lab-only warnings remain in place and no network calls target external/third-party hosts.
- Verification: `pytest` tests confirming `+0.005` deg latitude mutation on sample valid frames and resilience against malformed byte frames (`Closes #<id>`).

---

## Issue 5 — Hardened Distroless Ingress Container (`@Kaif2470`)
**Title:** `[Sprint 1] Dockerfile.gateway: Finalize multi-stage non-root Google Distroless build`  
**Labels:** `sprint-1`, `do-326a`, `infra`  
**Assignee:** `@Kaif2470`  
**Due Date:** `2027-01-07`  
**Protected File Lane:** `infra/docker/Dockerfile.gateway`

### Specification
- Keep multi-stage Docker architecture (`python:3.11-slim AS builder` -> `FROM gcr.io/distroless/python3`).
- In `builder` stage: install locked dependencies from `requirements.txt` into a clean target prefix (`/install` or virtualenv/site-packages) without shipping compiler/pip caches into runtime.
- In final `distroless/python3` stage:
  - Copy installed Python site-packages cleanly plus application packages (`contracts/`, `services/`, `infra/`) with minimal read-only permissions.
  - Enforce `USER nonroot` (UID 65532) — zero root execution, zero shell utilities.
  - Keep `ENTRYPOINT ["python", "-m", "services.ingress_gateway.crypto.verifier"]` functional and `PYTHONPATH` properly set.
- Verification: Local `docker build -f infra/docker/Dockerfile.gateway -t tomos-swarm-sec-gateway:alpha .` succeeds, `docker inspect` confirms `nonroot` user, and runtime container boots ingress entrypoint cleanly (`Closes #<id>`).
