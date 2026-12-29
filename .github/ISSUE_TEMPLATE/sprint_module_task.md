---
name: Sprint Module Task (DO-326A Protected Lane)
about: Standardized Sprint task template for TOMOS Corporation Project Swarm-Sec
title: "[Sprint X] <Module>: <Concise Deliverable Summary>"
labels: sprint-task, do-326a
assignees: ""
---

## 1. Governance & Protected File Lane
- **Sprint / Release Tag:** e.g. `Sprint 1` -> `v0.1.0-alpha`
- **Assignee GitHub Handle:** `@handle`
- **Exclusive Protected File Lane:** `<exact/path/to/module/file>` + `<module/tests/*.py>` *(CI Path-Guard fails any PR touching files outside your module & scoped `tests/` lane)*
- **10-Day Phased Sprint Target:** Days 1–2 Setup -> Days 3–5 Build -> Days 6–7 Tests (`pytest`, `ruff`, `mypy`) -> Days 8–9 PR/Review -> Day 10 Release Tag
- **Target Due Date (UTC):** `YYYY-MM-DD`

> **Mandatory PR Linking:** Your Pull Request description MUST contain `Closes #<issue_id>` and be verified exclusively inside your assigned file lane.

---

## 2. Frozen Contract Reference
- **Schema File:** `contracts/telemetry_frame.py` *(FROZEN — DO NOT MODIFY)*
- **Imported Models:** `TelemetryFrame`, `Coordinates`, `Vector3D`, `SecurityEvent`

---

## 3. Technical Requirements & Acceptance Criteria
- [ ] Zero-Trust Fail-Closed validation (reject & log explicit violations; never silently pass invalid telemetry)
- [ ] Strict Python 3.11 typing (`mypy --strict`) and formatting (`ruff`, line length `<= 100`) — or non-root `gcr.io/distroless/python3` for `Dockerfile.gateway`
- [ ] No external third-party imports beyond `requirements.txt` without Lead Architect approval
- [ ] Module-specific functional requirements:
  - [ ] Requirement 1
  - [ ] Requirement 2

---

## 4. Verification Command
```bash
pytest -ra -q
```

---

## 5. Escalation & SLA Policy
- Check-in or blocker escalation required within **48 hours**; unacknowledged items past **72 hours** trigger Lead Architect (`@Prime143`) Golden Master backfill escalation.
