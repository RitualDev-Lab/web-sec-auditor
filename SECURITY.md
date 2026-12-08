# 🛡️ RitualDev Lab Security Policy & Vulnerability Disclosure

> **Applies to**: All 25 repositories under `@RitualDev-Lab`  
> **Official Intake**: `security@ritualdev.in`  
> **PGP Public Key**: [https://ritualdev.in/pgp-key.txt](https://ritualdev.in/pgp-key.txt)  
> **Security Policy (RFC 9116)**: [https://ritualdev.in/.well-known/security.txt](https://ritualdev.in/.well-known/security.txt)  
> **Trust Center**: [https://ritualdev.in/trust](https://ritualdev.in/trust)  
> **Effective Date**: November 2026  

---

## 1. Supported Versions & Target Response Windows

RitualDev Lab provides best-effort security patching and vulnerability mitigation for the following operational software branches:

| Project / Repository | Supported Versions | Security Support Status | Target Patch Turnaround |
| :--- | :--- | :---: | :---: |
| **AgentShield** (`@ritualdev-lab/agentshield`) | `v0.2.x`, `main` | ✅ Active (24/7/365) | **< 24 Hours** (Critical) |
| **DBShield** (`@ritualdev-lab/dbshield`) | `v0.2.x`, `main` | ✅ Active (24/7/365) | **< 24 Hours** (Critical) |
| **SkillPrism** (`@ritualdev-lab/skillprism`) | `v0.1.x`, `main` | ✅ Active | **< 48 Hours** |
| **WebSecAuditor** (`web-sec-auditor`) | `v0.1.x`, `main` | ✅ Active | **< 48 Hours** |
| **GitWhisper** (`@ritualdev-lab/gitwhisper`) | `v0.1.x`, `main` | ✅ Active | **< 48 Hours** |
| **Ritual Agent Defense IDE** | Latest published | ✅ Active | **< 48 Hours** |
| **ritualdev-web** (`ritualdev.in`) | Production `main` | ✅ Active | **< 12 Hours** |

---

## 2. Reporting a Security Vulnerability

If you discover a security vulnerability, zero-day evasion, or sensitive data leakage within any RitualDev Lab repository or utility, please report it through our coordinated disclosure channels:

1. **Email Intake**: Dispatch encrypted details to `security@ritualdev.in`.
2. **PGP Encryption**: For confidential findings, encrypt communications using our official PGP key at [https://ritualdev.in/pgp-key.txt](https://ritualdev.in/pgp-key.txt).
3. **GitHub Private Vulnerability Reporting**: You may also utilize GitHub's Private Vulnerability Reporting feature on any individual repository under `RitualDev-Lab`.

### Response & Triage SLA
- **Initial Response & Human Triage**: **< 1 hour** for P1 critical severity; **< 4 hours** for P2 high severity.
- **Triage Assessment & Status Updates**: Provided every **12 hours** until full resolution.
- **Coordinated Disclosure Policy**: We request a **90-day embargo** following notification to allow for patch deployment and upstream consumer notification before public disclosure.

---

## 3. Data Handling & Regulatory Scope

`web-sec-auditor` runs SAST, secret scanning, and git history inspection locally without sending source code to RitualDev servers. Finding severities and CWE/OWASP/PCI-DSS/SOC 2 tags support engineering triage only and do not constitute an organizational compliance audit or certification.

---

## 4. Threat Model & Boundaries

- **What Inputs Are Inspected**:
  - Local repositories and source files (`audit .`, `scan-code`, `audit_code`, `hunt_secrets`) across TS/JS/Python/Go ASTs and `git log -p` history.
  - Lockfiles / `package.json` dependencies (`audit_dependencies`).
  - Live HTTP/HTTPS URLs (`audit <url>`, `audit_url`) when explicitly targeted.
- **What Stays Local vs. Leaves the Machine**:
  - **Strictly Local**: AST taint analysis, secret entropy/signature scanning, unified diff generation, and SARIF/HTML report generation.
  - **Outbound Network Calls**: Running DAST probes (`audit <url>` / `audit_url`) sends HTTP/TLS requests to the target host you specify; running dependency vulnerability checks (`audit_dependencies` / SCA) queries the public OSV batch API (`https://api.osv.dev/v1/querybatch`) with package names and versions. Run only against systems you are authorized to test.
- **What Is Retained**: Reports written explicitly to disk via `--sarif`, `--html`, or `--report` options (secret values are masked in reports, e.g., `AKIA**************LE`). No background daemon or persistent telemetry store is created by default.
- **Out-of-Scope Threats**:
  - Runtime exploit verification beyond header/CORS/TLS/pattern checks or proprietary compiled binaries.
  - Repositories outside supported SAST AST languages without explicit rules.
  - Unauthorized scanning of third-party domains (`audit <url>` must only be executed against authorized assets).
  - Legal or CPA audit certification for SOC 2, PCI-DSS, HIPAA, or GDPR.

---

## 5. Bounty & Hall of Fame Acknowledgments

Valid, responsible security vulnerability disclosures are publicly recognized on our [Security Hall of Fame](https://ritualdev.in/advisories) and eligible for discretionary bounties based on CVSS 3.1 severity impact.
