# Security Policy — TOMOS Corporation (`cyberforge-swarm-sec`)

## Supported Versions

Only the latest `main` branch and tagged release builds maintained by **TOMOS Corporation** (**TOMOS Security Operations Private Limited**) receive security patches and CI verification updates.

| Version / Branch | Supported |
| :--- | :--- |
| `main` (HEAD) | Yes |
| Prior branches / local forks | No |

---

## Reporting a Vulnerability

Please report suspected vulnerabilities in strict confidence through our Vulnerability Disclosure channel rather than opening public GitHub Issues:

- **Security Contact:** `security@tomoscorp.in` (configured via corporate Governance Portal `/security` and `/.well-known/security.txt`)
- **Governance Policy URL:** `/security` on the official TOMOS Governance Portal

Include affected file path(s), reproduction steps, proof-of-concept details (non-destructive), and expected security impact. We target initial acknowledgment within **24–48 hours**.

---

## Controlled Adversary Lab Disclaimer

> **STRICT AUTHORIZATION NOTICE:**  
> `services/adversary_harness/mitm_proxy.py` and `infra/scripts/chaos_injector.py` are provided **exclusively for controlled local and laboratory verification** against the TOMOS Swarm-Sec telemetry ingress pipeline. Deploying or pointing any adversary harness or packet-tampering tool toward third-party systems, public networks, or production infrastructure without explicit written authorization is strictly prohibited.
