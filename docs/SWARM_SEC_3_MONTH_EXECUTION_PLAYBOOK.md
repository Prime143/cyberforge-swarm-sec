# Project Swarm-Sec — 3-Month Engineering Execution Playbook (`v0.1.0-alpha` -> `v1.0.0` GA)

> **Organization:** TOMOS Corporation (*Threat Oversight, Monitoring & Open Security*)  
> **Proposed Legal Entity:** TOMOS Security Operations Private Limited *(Incorporation in Progress)*  
> **Program Timeline:** **January 1, 2027 – March 31, 2027** *(90-Day Initial Target — Extendable Based on Real Simulator & Engineering Conditions)*  
> **Repository:** `https://github.com/Prime143/cyberforge-swarm-sec`  
> **Active 4-Person Squad:** Vijay Bhagwat Ukande (`@Prime143` · Lead), Nadir Murudkar (`@NadirMurudkar`), Khot Maaz (`@MaazKhot`), Kaif Pathan (`@Kaif2470`)

---

## 1. Mission in Plain Words (Why This Matters)
We are building a **Real-World MAVLink v2 Zero-Trust Telemetry Sidecar** for autonomous UAVs / drones.
Instead of forcing drone manufacturers to rewrite ArduPilot or PX4 firmware, our lightweight **Google Distroless (`nonroot`) container** sits in front of the flight controller and validates every incoming MAVLink packet in **under 0.5 milliseconds**:
1. **Cryptographic Verification (`verifier.py`):** Blocks any unsigned or modified command/packet using **Ed25519 (`PyNaCl`)**.
2. **Anti-Replay Defense (`replay_guard.py`):** Drops duplicate or delayed captured packets using an **$O(1)$ sliding sequence window**.
3. **3D Physics Spoofing Defense (`kinematics.py`):** Detects mid-flight GPS spoofing (like a `+0.005°` ~555 m coordinate jump) using physical displacement vs. elapsed nanoseconds (`timestamp_utc_ns`) and climb/descent bounds.
4. **Live Adversarial Proof (`mitm_proxy.py` + ArduPilot SITL + QGroundControl):** Real Red-Team UDP attack harness trying to hijack a live simulated drone while our sidecar blocks **100%** of attacks with **0%** false positives on clean flights.

---

## 2. Mandatory Day-0 Setup (Every Engineer — Do Before Writing Code)
1. **Sync Fork:** Pull latest `main` from `Prime143/cyberforge-swarm-sec`.
2. **Create Virtual Environment & Install Locked Packages:**
   ```bash
   python -m venv .venv
   # Windows: .\.venv\Scripts\activate  |  Linux/macOS: source .venv/bin/activate
   python -m pip install --upgrade pip
   pip install -r requirements.txt
   pip check
   ```
   *(Packages included: `pydantic`, `pymavlink`, `cryptography`, `pynacl`, `pytest`, `pytest-cov`, `ruff`, `mypy`.)*
3. **Inspect Frozen Contract First (`contracts/telemetry_frame.py`):**
   - Models: `Vector3D(x, y, z)`, `Coordinates(latitude, longitude, altitude_msl)`, `TelemetryFrame(drone_id, sequence_id, timestamp_utc_ns, position, velocity, signature)`, `SecurityEvent`.
   - **Rule:** NEVER edit `/contracts/` or `/.github/`. Import directly via `from contracts.telemetry_frame import TelemetryFrame`.
4. **Protected Write Lanes (`path-guard.yml` + `CODEOWNERS`):**
   - `@Prime143`: `services/ingress_gateway/filters/kinematics.py`, `services/ingress_gateway/filters/replay_guard.py`, `services/ingress_gateway/filters/tests/*.py` (+ Full Lead Bypass)
   - `@NadirMurudkar`: `services/ingress_gateway/crypto/verifier.py`, `services/ingress_gateway/crypto/tests/*.py`
   - `@MaazKhot`: `services/adversary_harness/mitm_proxy.py`, `services/adversary_harness/tests/*.py`
   - `@Kaif2470`: `infra/docker/Dockerfile.gateway`, `infra/docker/tests/*.py`
5. **Mandatory Verification Before Every PR:**
   - Run `ruff check <your_files>`, `mypy --strict --follow-imports=silent --disable-error-code=no-untyped-call <your_files>`, and `pytest -ra -q`.
   - Link issue in PR description: `Closes #<issue_id>`.
   - **48h Check-In / 72h Escalation Rule:** Update status log every 48h; silent stalls >72h trigger Lead takeover to protect release dates.

---

## 3. Master 3-Month Phased Schedule (`Jan 1 – Mar 31, 2027` · Flexible Buffer Built In)

| Phase | Timeline | Target Tag | Primary Milestone & Industry Deliverable |
| :--- | :--- | :---: | :--- |
| **Phase 0: Pre-Launch Sync** | Dec 30 – Dec 31, 2026 | — | `.gitignore`, `.venv`, `requirements.txt` (`pymavlink`), CI Quality Gate, open 5 Sprint 1 GitHub Issues. |
| **Phase 1 (Sprint 1): Isolated Core Modules** | Jan 1 – Jan 10, 2027 *(10 Days)* | `v0.1.0-alpha` | **1A (Days 1–2):** Setup & threat design; **1B (Days 3–5):** Core fail-closed modules; **1C (Days 6–7):** `pytest` + `<0.5ms` microbenchmarks; **1D (Days 8–9):** PRs + Path-Guard/CI review; **1E (Day 10):** Merge + `v0.1.0-alpha` + Demo Clip 1. |
| **Phase 2 (Sprint 2): Live MAVLink v2 Sidecar & SITL** | Jan 11 – Jan 31, 2027 *(3 Weeks)* | `v0.2.0-rc1` | Wire `pymavlink` UDP sidecar proxy + sequential filter chain (`verifier` -> `replay_guard` -> `kinematics`); boot **ArduPilot SITL + QGroundControl**; prove 0% false positives on clean simulated flight inside Docker sidecar. |
| **Phase 3 (Sprint 3): Red-Team Attack War-Gaming & Benchmarks** | Feb 1 – Feb 21, 2027 *(3 Weeks)* | `v0.3.0-rc2` | Run Maaz's live UDP MITM harness across **4 attack vectors** (unsigned commands, replay, `+0.005°` GPS spoof, malformed fuzzing) -> **100% hijack drop rate**; benchmark `p50/p95/p99` latency at `50–100 Hz`; 100k-frame memory-leak soak; **Demo Clip 2** (split-screen QGroundControl hijack block). |
| **Phase 4 (Sprint 4): Security Audits & Evaluator Packaging** | Feb 22 – Mar 7, 2027 *(2 Weeks)* | `v0.9.0-hardening` | Run `bandit` SAST, `pip-audit` CVEs, `Trivy` Distroless container scan (`0` Critical/High CVEs, `< 80 MB`, `USER nonroot`); publish `docs/security-audit-v1.md`; build 1-command `docker compose` reproducible evaluator lab. |
| **Phase 5 (Sprint 5): GA Release & Showcase** | Mar 8 – Mar 22, 2027 *(2 Weeks)* | **`v1.0.0` GA** | Polish executive `README.md` with verified latency/drop/size numbers + quickstart; write `CHANGELOG.md`; cut **`v1.0.0`** Release; record **Demo Clip 3**; publish sanitized whitepaper in TOMOS `/docs` Vault. |
| **Phase 6: Stabilization & Extension Buffer** | Mar 23 – Mar 31, 2027 *(9 Days+)* | — | Protected buffer for real SITL edge fixes, college/exam schedule adjustments (timeline extends gracefully if needed), post-mortem, and `v2.0` hardware/ML planning. |

---

## 4. Engineer-by-Engineer Execution Checklists (Full 3 Months)

### Vijay Bhagwat Ukande (`@Prime143` — Program Lead & Architecture)
- **Phase 1:** Build `$O(1)$` `ReplayGuard` (`deque` + `set`) & 3D WGS-84/ENU `KinematicFilter` (`+0.005°` spoof & `NaN`/`Inf`/time-delta guards) + unit/benchmark tests (`Jan 1–4`); review Days 6–9 PRs; tag `v0.1.0-alpha` + Demo Clip 1 (`Jan 10`).
- **Phase 2:** Lead sequential MAVLink v2 sidecar ingress router (`pymavlink` UDP bridge between QGroundControl & ArduPilot SITL); freeze `SecurityEvent` emission format.
- **Phase 3:** Direct Red-vs-Blue stress sessions; verify `p95 < 0.5 ms` added latency and 100k-frame stability; record Demo Clip 2.
- **Phases 4–6:** Sign off `docs/security-audit-v1.md`, cut `v1.0.0` GA, publish sanitized public whitepaper to TOMOS `/docs` Vault, run Sprint post-mortem.

### Nadir Murudkar (`@NadirMurudkar` — Cryptography & Ingress Verification Lane)
- **Phase 1 (Days 1–10):** Sync & test `.venv` (`Jan 1–2`) -> Implement `Ed25519Verifier` canonical JSON serialization (excluding `signature`, `sort_keys=True, separators=(',', ':')`) + constant-time `PyNaCl` verification (`Jan 3–5`) -> Write `test_verifier.py` covering valid frames, tampered coords, invalid hex, wrong public key, and `< 0.5 ms` p95 latency (`Jan 6–7`) -> Open PR `Closes #3` (`Jan 8–9`) -> Merged (`Jan 10`).
- **Phase 2:** Integrate `Ed25519Verifier` into live MAVLink v2 signed packet pipeline; collaborate with Vijay on signing key handling cleanly from env/runtime without hardcoding keys.
- **Phase 3:** Benchmark crypto overhead at `50–100 Hz`; verify zero exceptions under malformed fuzz inputs from Maaz's MITM proxy.
- **Phases 4–6:** Remediate any `bandit`/`mypy` findings in crypto module; co-author cryptographic verification section for `docs/security-audit-v1.md`.

### Khot Maaz (`@MaazKhot` — Red-Team Adversary & Stress Harness Lane)
- **Phase 1 (Days 1–10):** Sync & inspect schema (`Jan 1–2`) -> Implement `AdversaryProxy.intercept_and_tamper()` injecting `+0.005°` stealth latitude drift, unsigned command tampering, replay capture buffer, and malformed byte fuzzing with strict lab-only safeguards (`Jan 3–5`) -> Write `test_mitm_proxy.py` (`Jan 6–7`) -> Open PR `Closes #4` (`Jan 8–9`) -> Merged (`Jan 10`).
- **Phase 2:** Upgrade UDP proxy to target real `pymavlink` UDP packets between QGroundControl and ArduPilot SITL locally.
- **Phase 3:** Execute live 4-vector hijack scenarios against Swarm-Sec sidecar; capture packet drop logs proving `100%` attack interception for Demo Clip 2.
- **Phases 4–6:** Verify adversary harness strictly isolated from production runtime container; contribute Red-Team test evidence to `docs/security-audit-v1.md`.

### Kaif Pathan (`@Kaif2470` — Container Hardening & Evaluator Infrastructure Lane)
- **Phase 1 (Days 1–10):** Sync `.venv` & Docker (`Jan 1–2`) -> Finalize `Dockerfile.gateway` (`python:3.11-slim` builder -> `gcr.io/distroless/python3`, `/install` runtime prefix, `USER nonroot`, `PYTHONPATH`) (`Jan 3–5`) -> Write `infra/docker/tests/test_container_spec.py` validating non-root, Distroless base, zero dev/shell bloat (`Jan 6–7`) -> Open PR `Closes #5` (`Jan 8–9`) -> Merged (`Jan 10`).
- **Phase 2:** Add UDP port wiring (`14550`/`14551`) and healthcheck verification so containerized sidecar bridges SITL <-> QGroundControl cleanly.
- **Phase 3:** Measure live containerized latency overhead and verify read-only root filesystem (`--read-only`) + dropped Linux capabilities (`--cap-drop=ALL`).
- **Phases 4–6:** Run `Trivy` scan targeting `0` Critical/High CVEs and `< 80 MB` final image size; build 1-command `docker-compose` demo stack for evaluators; record Demo Clip 3.

---

## 5. Industry-Shock Checklist & Definition of Done
- **5-Gate PR Checklist:** (1) Path-Guard Green, (2) Frozen `/contracts/` Untouched + `mypy --strict` & `ruff` Green, (3) `pytest` Attack & Pass Tests Green, (4) `Closes #<id>` Linked, (5) Zero Hardcoded Secrets + Lead Sign-Off.
- **KPI Scorecard:** `100%` attack drop rate · `0%` clean telemetry false positives · `< 0.5 ms p95` added latency · `< 80 MB` non-root Distroless container (`0` Critical/High CVEs) · `100%` CI Path-Guard compliance.
- **Common Mistakes Never to Make:** Editing another person's file, editing `/contracts/`, running `pip install` for undeclared packages, pushing `.venv/` or `.env`, writing $O(n)$ loops instead of $O(1)$ caches, or skipping `Closes #<id>`.

---

## 6. Copy-Paste Google Antigravity / AI IDE Prompt Pack (Anti-Wander System)

Every engineer using **Google Antigravity** (or any AI coding agent) **MUST paste Section 6.1 + their Section 6.2 Role Add-On** at the start of every task session so the AI never wanders off-lane, edits frozen files, adds banned libraries, or breaks CI Path-Guard.

### 6.1 Universal Master Guardrail Prompt (Required for ALL 4 Engineers)

```text
You are working as a senior aerospace/security engineer on Project Swarm-Sec (TOMOS Corporation).
STRICT ENGINEERING & ANTI-WANDER RULES — OBEY WITHOUT EXCEPTION:

1. READ BEFORE CODING:
   Read `AGENTS.md` and `contracts/telemetry_frame.py` first. Never invent custom field names or modify `TelemetryFrame`, `Coordinates`, `Vector3D`, or `SecurityEvent`.

2. STRICT FILE LANE BOUNDARY (CI PATH-GUARD):
   You may ONLY create or edit files explicitly listed in my ROLE ADD-ON below.
   - NEVER modify `/contracts/`, `/.github/`, `requirements.txt`, or any other engineer's module.
   - If a requirement appears to need edits outside my lane, STOP immediately and tell me — do NOT touch files outside my lane.

3. ZERO-TRUST & PERFORMANCE RULES:
   - Python 3.11+ strict typing everywhere. Fail closed (return False / drop frame / raise zero unhandled crashes) on malformed, tampered, NaN/Inf, negative-dt, or replayed packets.
   - Do NOT install or import undeclared external libraries; use only what is already in `requirements.txt` and Python stdlib.
   - Keep hot-path per-frame validation < 0.5 ms using O(1) data structures (`deque`, `set`, dict) — zero O(n) scans inside packet verification.
   - Zero hardcoded secrets, private keys, tokens, or live non-local target IPs.

4. WORK STEP-BY-STEP & VERIFY LOCALLY:
   - Explain each file change briefly in plain terms before or right after writing it; never dump unrelated refactors.
   - After editing, run and report actual exit status of:
     a) `.\.venv\Scripts\python.exe -m ruff check <my_changed_files>`
     b) `.\.venv\Scripts\python.exe -m mypy --strict --follow-imports=silent --disable-error-code=no-untyped-call <my_changed_files>`
     c) `.\.venv\Scripts\python.exe -m pytest <my_test_folder> -ra -q`
   - Never claim tests pass unless all ran cleanly after your final edit.
```

### 6.2 Role Add-On Prompts (Pick ONLY Your Assigned Role)

- **Vijay Ukande (`@Prime143` — Filters & MAVLink Sidecar):**
  ```text
  MY ROLE & EXCLUSIVE WRITE LANE:
  Allowed files: `services/ingress_gateway/filters/replay_guard.py`, `services/ingress_gateway/filters/kinematics.py`, and `services/ingress_gateway/filters/tests/*.py`.
  CURRENT PHASE TASK: [Paste Phase/Sprint task, e.g., Sprint 1 ReplayGuard + KinematicFilter].
  Enforce O(1) per-drone sliding replay window (`deque` + `set`), 3D WGS-84/ENU velocity-time physics checks catching +0.005 deg GPS spoofs, and microbenchmarks < 0.5 ms/frame.
  ```

- **Nadir Murudkar (`@NadirMurudkar` — Cryptography & Verifier):**
  ```text
  MY ROLE & EXCLUSIVE WRITE LANE:
  Allowed files: `services/ingress_gateway/crypto/verifier.py` and `services/ingress_gateway/crypto/tests/*.py` ONLY.
  CURRENT PHASE TASK: [Paste Phase/Sprint task, e.g., Issue #3 Ed25519Verifier].
  Serialize `TelemetryFrame` via canonical UTF-8 JSON (`model_dump(exclude={"signature"})`, `sort_keys=True, separators=(",", ":")`), verify Ed25519 signatures via `nacl.signing.VerifyKey`, return `False` cleanly on any decode/tamper/bad-hex error, and keep p95 latency < 0.5 ms.
  ```

- **Khot Maaz (`@MaazKhot` — Red-Team Adversary MITM Proxy):**
  ```text
  MY ROLE & EXCLUSIVE WRITE LANE:
  Allowed files: `services/adversary_harness/mitm_proxy.py` and `services/adversary_harness/tests/*.py` ONLY.
  CURRENT PHASE TASK: [Paste Phase/Sprint task, e.g., Issue #4 4-Vector MITM Harness].
  Enforce strict lab-only safety checks (127.0.0.1 / localhost / RFC1918 targets only). Implement deterministic test attacks: +0.005 deg latitude spoof, unsigned/forged signature tampering, sequence replay capture, and malformed fuzz bytes without crashing the proxy process.
  ```

- **Kaif Pathan (`@Kaif2470` — Multi-Stage Non-Root Distroless Container):**
  ```text
  MY ROLE & EXCLUSIVE WRITE LANE:
  Allowed files: `infra/docker/Dockerfile.gateway` and `infra/docker/tests/*.py` ONLY.
  CURRENT PHASE TASK: [Paste Phase/Sprint task, e.g., Issue #5 Distroless Gateway Image].
  Build a reproducible 2-stage Dockerfile (`python:3.11-slim` builder -> `gcr.io/distroless/python3`), exclude adversary harness, tests, pip/apt caches, and dev tools from final image, enforce `USER nonroot`, clean `PYTHONPATH`, and write `infra/docker/tests/test_container_spec.py` assertions + `ruff`/`mypy`/`pytest` checks.
  ```
