# Changelog

All notable changes to **web-sec-auditor** (`@ritualdev-lab/web-sec-auditor` / `web-sec-auditor`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [1.1.6] - 2026-12-24

### Added
- **Batch Auto-Fix (`audit --fix [--dry-run] [--verify-tests]`)**: Automatically patches SAST findings in-place, extracts/redacts leaked hardcoded secrets (updating `.gitignore`), and pins vulnerable dependencies/overrides in `package.json` with optional test-suite verification and automatic rollback.
- **Expanded Remediation Recipes (`src/patch/templates.ts`)**: Added deterministic recipes for `SEC-CRYP-WEAK-HASH`, `SEC-CRYP-JWT-NONE`, `SEC-CRYP-INSECURE-RANDOM`, `SEC-CONF-DEBUG`, and extended `SEC-CONF-DISABLE-TLS` (`NODE_TLS_REJECT_UNAUTHORIZED='0'`, Python `verify=False`, Go `InsecureSkipVerify`).
- **HTTP Security Header Remediation (`web-sec-auditor fix-headers [dir] [--url <url>]`)**: Automatically merges missing CSP, HSTS, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, and `Permissions-Policy` into `vercel.json` or Cloudflare Pages / Netlify `_headers`.

## [1.1.5] - 2026-12-23

### Security & Fixed
- **Workspace Path Confinement (`CWE-22`, `src/utils/workspace-path.ts`, `src/mcp/server.ts`, `#34`)**: Enforced canonical `fs.realpath` containment against `WEB_SEC_AUDITOR_WORKSPACE` / `cwd` across `audit_code`, `hunt_secrets`, `audit_dependencies`, and `generate_patch`, blocking out-of-root absolute paths and symlink escapes. *(Reported by Tongzhao Liu.)*
- **DNS-Pinned SSRF Defense (`CWE-918`, `src/dast/url-validator.ts`, `src/dast/index.ts`, `src/dast/probes.ts`, `src/dast/tls.ts`, `#34`)**: Added async DNS lookup validation, IPv4/IPv6/IPv4-mapped IPv6 canonicalization (`[::ffff:127.0.0.1]`), single-label internal hostname blocking (`collector`), socket IP pinning, TLS SNI pinning, and per-hop manual redirect validation.

### Added
- Added `CHANGELOG.md` following Keep a Changelog format.

## [1.1.1] - 2026-11-24

### Added
- Security headers, TLS, CORS, and SSRF hygiene auditor CLI & MCP integration published on npm and PyPI.
