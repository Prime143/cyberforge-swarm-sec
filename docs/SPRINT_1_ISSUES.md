# Sprint 1 Execution Plan & Ready-to-Publish GitHub Issues (10-Day Sprint: Jan 1 – Jan 10, 2027)

> **Target Tag:** `v0.1.0-alpha` &middot; **Sprint Window:** **10 Days (`Jan 1 – Jan 10, 2027`)**  
> **Internal Engineering Plan (GitHub Repo Governance):** Broken into 5 crisp micro-phases so every contributor works predictably across the 10-day Sprint 1 deadline without getting lost or breaching CI Path-Guards.

---

## 10-Day Sprint 1 Micro-Phase Schedule (All 4 Squad Members)

| Phase | Days / Dates | Who | Exact Outcome Required |
| :--- | :--- | :--- | :--- |
| **Phase 1A: Setup & Threat Model** | **Days 1–2** (`Jan 1 – Jan 2`) | All 4 (`Prime143`, `NadirMurudkar`, `MaazKhot`, `Kaif2470`) | Sync fork from `main`, activate `.venv`, install `requirements.txt` (incl. `pymavlink` + `pynacl`), read `contracts/telemetry_frame.py`, list failure/attack modes before coding. |
| **Phase 1B: Core Defense / Harness Build** | **Days 3–5** (`Jan 3 – Jan 5`) | All 4 in parallel | Build fail-closed module inside your exclusive file lane (`kinematics.py`, `replay_guard.py`, `verifier.py`, `mitm_proxy.py`, `Dockerfile.gateway`) targeting `< 0.5 ms/frame` / non-root `< 80 MB` image. |
| **Phase 1C: Tests, Benchmarks & Quality Checks** | **Days 6–7** (`Jan 6 – Jan 7`) | All 4 in `tests/` | Write `pytest` unit + attack + latency benchmark tests in your allowed `tests/` directory; verify `ruff check`, `mypy --strict`, and `pytest` pass locally with 0 errors. |
| **Phase 1D: Pull Request, CI & Review** | **Days 8–9** (`Jan 8 – Jan 9`) | Contributors -> Lead (`@Prime143`) | Open PR (`Closes #<id>`), pass both `TOMOS Path-Guard` + `TOMOS CI Quality Gate` green checks, complete code review fixes. |
| **Phase 1E: Release Tag & Demo Clip 1** | **Day 10** (`Jan 10`) | Lead (`@Prime143`) | Final merges to `main`, cut release tag **`v0.1.0-alpha`**, record Demo Clip 1 (CI Path-Guard + Live Governance Webhook). |

---

## Contributor Day-by-Day Deadlines (Within the 10-Day Window)

- **`@Prime143` (Kinematics + Anti-Replay):** Core + `tests/` done early (`Jan 1 – Jan 4`) so Golden Master reference & code review capacity are free for Days 5–9.
- **`@NadirMurudkar` (Ed25519 Verifier):** Setup (`Jan 1–2`) -> Code (`Jan 3–5`) -> Unit/Benchmark Tests (`Jan 6–7`) -> PR & Review (`Jan 8–9`) -> Merged (`Jan 10`).
- **`@MaazKhot` (Red-Team UDP MITM Harness):** Setup (`Jan 1–2`) -> Spoofing Code (`Jan 3–5`) -> Attack Vector Tests (`Jan 6–7`) -> PR & Review (`Jan 8–9`) -> Merged (`Jan 10`).
- **`@Kaif2470` (Distroless Sidecar Image):** Setup (`Jan 1–2`) -> Multi-Stage Dockerfile (`Jan 3–5`) -> Container Size/Non-Root Test Spec (`Jan 6–7`) -> PR & Review (`Jan 8–9`) -> Merged (`Jan 10`).

> **72-Hour SLA Check-In:** Every contributor must post progress in Lead Hub / Issue comments by **Hour 48** (`Jan 3`, `Jan 6`). Silent stalls past **72 hours** trigger Lead takeover to hold the `Jan 10` tag deadline.

---

## Issue 1 — Kinematics Anomaly Filter (`@Prime143`)
**Title:** `[Sprint 1] KinematicsFilter: Implement 3D physics & +0.005 deg GPS spoof gating`  
**Labels:** `sprint-1`, `do-326a`, `filter`  
**Assignee:** `@Prime143`  
**Final PR Deadline:** `2027-01-10` *(Target code complete: `2027-01-04`)*  
**Allowed Files:**
- `services/ingress_gateway/filters/kinematics.py`
- `services/ingress_gateway/filters/tests/test_kinematics.py`

### Specification & Acceptance Criteria
- Import `TelemetryFrame` cleanly from `contracts.telemetry_frame` (never modify `/contracts/`).
- Track per-`drone_id` prior timestamp (`timestamp_utc_ns`) and `Coordinates` / `Vector3D` state in `self.state_cache` with strict `NaN`/`Inf` & non-monotonic/zero `dt` fail-closed guards.
- Compute real geodesic/Euclidean displacement over $\Delta t$ (catching sudden `+0.005°` ~555 m GPS coordinate spoofs) plus vertical descent (`max_descent_mps = 8.0`) & horizontal velocity (`max_velocity_mps = 35.0`) limits.
- Return `False` on any physical anomaly; `True` on valid trajectories; target `< 0.5 ms/frame` p95 latency.
- Verification: `pytest`, `ruff check`, and `mypy --strict` green.

---

## Issue 2 — Anti-Replay Guard (`@Prime143`)
**Title:** `[Sprint 1] ReplayGuard: Implement O(1) sliding-window sequence_id anti-replay defense`  
**Labels:** `sprint-1`, `do-326a`, `filter`  
**Assignee:** `@Prime143`  
**Final PR Deadline:** `2027-01-10` *(Target code complete: `2027-01-04`)*  
**Allowed Files:**
- `services/ingress_gateway/filters/replay_guard.py`
- `services/ingress_gateway/filters/tests/test_replay_guard.py`

### Specification & Acceptance Criteria
- Maintain per-`drone_id` bounded sliding window (`collections.deque` + tracking `set`) capped at `self.window_size` (`100` default) in `self.seen_sequences`.
- Fail closed (`return False`) on exact duplicate `sequence_id`, negative/invalid sequences, or sequences lagging behind the rolling window floor.
- Evict evicted oldest items cleanly so memory usage stays $O(\text{window\_size})$ across infinite flight streams; target `< 0.2 ms/frame`.
- Verification: `pytest` proving clean frames pass, duplicates drop, delayed out-of-window replays drop, and 500+ frame memory cap holds (`ruff` & `mypy --strict` clean).

---

## Issue 3 — Ed25519 Cryptographic Verifier (`@NadirMurudkar`)
**Title:** `[Sprint 1] Ed25519Verifier: Implement canonical frame serialization & PyNaCl signature check`  
**Labels:** `sprint-1`, `do-326a`, `crypto`  
**Assignee:** `@NadirMurudkar`  
**10-Day Phased Schedule:** Days 1–2 Setup -> Days 3–5 Coding -> Days 6–7 Tests -> Days 8–9 PR/Review -> Day 10 Tag (`2027-01-10`)  
**Allowed Files:**
- `services/ingress_gateway/crypto/verifier.py`
- `services/ingress_gateway/crypto/tests/test_verifier.py`

### Specification & Acceptance Criteria
- Preserve `from infra.scripts.chaos_injector import start_chaos_engine`.
- Decode `self.public_key` (`Ed25519` hex public key via `nacl.signing.VerifyKey`).
- Inside `Ed25519Verifier.verify_frame(self, frame: TelemetryFrame) -> bool`:
  - Serialize `TelemetryFrame` **excluding `signature`** into deterministic canonical UTF-8 JSON bytes (`sort_keys=True, separators=(',', ':')`).
  - Verify `frame.signature` (hex-decoded) using constant-time `PyNaCl` `VerifyKey.verify(...)`.
  - Fail closed (`return False`) on invalid hex, wrong key, modified coordinates/sequence, or empty signature — zero uncaught exceptions!
  - Latency benchmark in tests proving `< 0.5 ms/frame` p95 verification speed.
- PR body MUST include `Closes #<issue_id>`. Verification: `pytest`, `ruff check`, `mypy --strict` green.

---

## Issue 4 — Red-Team UDP MITM Spoofing Harness (`@MaazKhot`)
**Title:** `[Sprint 1] AdversaryProxy: Implement telemetry interception, +0.005 deg GPS drift & replay vectors`  
**Labels:** `sprint-1`, `do-326a`, `red-team`  
**Assignee:** `@MaazKhot`  
**10-Day Phased Schedule:** Days 1–2 Setup -> Days 3–5 Coding -> Days 6–7 Tests -> Days 8–9 PR/Review -> Day 10 Tag (`2027-01-10`)  
**Allowed Files:**
- `services/adversary_harness/mitm_proxy.py`
- `services/adversary_harness/tests/test_mitm_proxy.py`

### Specification & Acceptance Criteria
- Implement `AdversaryProxy.intercept_and_tamper(self, raw_frame_bytes: bytes) -> bytes` strictly for local/lab Swarm-Sec testing (explicit lab-only warning; zero outbound internet connections):
  - Safely parse UTF-8 JSON telemetry frame bytes (`TelemetryFrame`), handling corrupted bytes fail-safe without crashing.
  - Inject deterministic `+0.005` degree stealth latitude drift (plus helper methods for unsigned command / bad-signature tampering & sequence replay simulation ready for Sprint 2 UDP SITL tests).
  - Re-encode clean UTF-8 payload bytes matching `TelemetryFrame` schema for forwarding to the ingress sidecar.
- Unit tests in `services/adversary_harness/tests/test_mitm_proxy.py` validating `+0.005°` coordinate drift, signature corruption detection, and malformed-byte safety (`ruff` & `mypy --strict` clean).
- PR body MUST include `Closes #<issue_id>`.

---

## Issue 5 — Hardened Non-Root Distroless Sidecar (`@Kaif2470`)
**Title:** `[Sprint 1] Dockerfile.gateway: Finalize multi-stage non-root Google Distroless sidecar build`  
**Labels:** `sprint-1`, `do-326a`, `infra`  
**Assignee:** `@Kaif2470`  
**10-Day Phased Schedule:** Days 1–2 Setup -> Days 3–5 Dockerfile -> Days 6–7 Spec Tests -> Days 8–9 PR/Review -> Day 10 Tag (`2027-01-10`)  
**Allowed Files:**
- `infra/docker/Dockerfile.gateway`
- `infra/docker/tests/test_container_spec.py`

### Specification & Acceptance Criteria
- Maintain multi-stage build: `FROM python:3.11-slim AS builder` -> `FROM gcr.io/distroless/python3`.
- Install runtime dependencies (`pydantic`, `pymavlink`, `cryptography`, `pynacl`) cleanly into `/install` prefix in `builder` and copy ONLY compiled/runtime artifacts + `contracts/`, `services/`, `infra/` into final distroless image (zero `gcc`, `pip`, or `apt` caches left behind).
- Enforce `USER nonroot` (no root execution), set `ENV PYTHONPATH=/install:/app` (and `PYTHONDONTWRITEBYTECODE=1`, `PYTHONUNBUFFERED=1`), and keep `ENTRYPOINT ["python", "-m", "services.ingress_gateway.crypto.verifier"]` working.
- Write `infra/docker/tests/test_container_spec.py` statically verifying Dockerfile multi-stage structure, `gcr.io/distroless/python3` base image, `USER nonroot`, and absence of shell/dev bloat (`pytest` + `ruff` + `mypy --strict` green).
- Build target `< 80 MB` runtime footprint cleanly; PR body MUST include `Closes #<issue_id>`.
