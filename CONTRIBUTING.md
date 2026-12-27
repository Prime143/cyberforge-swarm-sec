# Contributing to Swarm-Sec (`TOMOS Corporation`)

Thank you for contributing to **TOMOS Corporation** (*Threat Oversight, Monitoring & Open Security*). All contributions are governed strictly by RTCA DO-326A module isolation rules and corporate IP governance.

---

## 1. Fork-and-Pull Request Workflow

1. Fork `https://github.com/Prime143/cyberforge-swarm-sec` to your authorized contributor account.
2. Create a scoped branch from `main` for your assigned target module only.
3. Verify local compliance with `pytest`, Python 3.11 strict typing (`mypy --strict`), and style rules (`ruff`).
4. Submit a Pull Request targeting `main`. Direct pushes to `main` are blocked.

---

## 2. CI Path-Guard Lane Enforcement

Each contributor is restricted exclusively to their assigned file path configured in `.github/CODEOWNERS` and `.github/workflows/path-guard.yml`:
- Touching `/contracts/`, `/.github/`, `/services/telemetry_emitter/`, or any peer contributor's file lane causes the CI Path-Guard check to fail automatically.
- Keep commit messages clear, descriptive, and scoped (e.g., `feat(crypto): enforce canonical frame serialization`). Never commit secrets, keys, or `.env` files.

---

## 3. Contributor License & Intellectual Property Notice

By submitting a Pull Request or any code, documentation, or design contribution to `Prime143/cyberforge-swarm-sec`, the contributor represents that the submission is their original work (or properly licensed third-party material disclosed in advance) and agrees that all accepted contributions are **irrevocably licensed and assigned for inclusion, modification, distribution, and commercial/enterprise maintenance under TOMOS Security Operations Private Limited (TOMOS Corporation) project governance**.
