---
name: proxysnare
description: >-
  Operator playbook for ProxySnare, a zero-dependency reverse proxy and Node.js
  middleware that stops Burp Suite, Caido Repeater, curl replay, request-body
  tampering, and DevTools API abuse. Use when protecting HTTP APIs, Express
  apps, checkout or auth endpoints, configuring PS_ECDH_V2 handshakes,
  persistent IP/subnet ban files, or unified ProxySnare + VeilBreak shields.
compatibility: Requires Node.js 20+ (zero external runtime dependencies).
license: Apache-2.0
---

# ProxySnare Skill

Deploy ProxySnare in front of any HTTP backend or mount it inside Express to bind every protected API call to a single-use browser proof while keeping human browsing silent and zero-FP.

## Choosing Deployment Mode & Posture

| Scenario | Approach | Recommended Settings |
|---|---|---|
| Any backend (Go, Rust, Python, PHP, Java, .NET, Node) without code changes | Standalone `proxysnare protect` reverse proxy (auto-injects `/__proxysnare/guard.js`) | `--mode balanced --hardness hardened --no-debug-headers` |
| High-risk auth, billing, or checkout APIs | `proxysnare protect` or Express `createProxySnareMiddleware` | `--mode strict` (or `paranoid` on high-risk writes) + `--ban-file` |
| Combined anti-repeater + anti-stealth browser defense | `proxysnare/unified` (`createUnifiedShield` / `createUnifiedMiddleware`) or `proxysnare bundle --unified` | Pair with VeilBreak; use separate `--ban-file` paths if running separate daemons |
| Initial rollout / telemetry validation | `--mode monitor` (alias `observe`) | Logs detections without blocking real traffic |

## Verified Commands

Every command and flag below matches live `proxysnare --help` output:

```bash
# Preview plain-English intent safely without starting a server
proxysnare explain "block caido and burp repeater on http://localhost:3000 on port 8080" --json

# Run interactive local demo
proxysnare demo --port 8088 --mode strict

# Protect an upstream HTTP server (generate secret via env or --secret-file, never --secret argv)
PROXYSNARE_SECRET="$(openssl rand -hex 32)" \
proxysnare protect \
  --target http://127.0.0.1:3000 \
  --port 8080 \
  --mode balanced \
  --hardness hardened \
  --paths /api,/auth,/checkout \
  --trust-proxy 127.0.0.1,10.0.0.0/8 \
  --ban-file /var/lib/proxysnare/proxysnare-bans.json \
  --stealth \
  --no-debug-headers

# Emit standalone or unified client guard bundle + SRI digest
proxysnare bundle --mode strict --paths /api --sri --out ./proxysnare-guard.js
proxysnare bundle --unified --mode strict --paths /api --sri --out ./shield-bundle.js

# Print ready-to-paste HTML script tag with SRI
proxysnare snippet --mode balanced --paths /api --sri
```

When mounting directly in Express (`const { createProxySnareMiddleware } = require("proxysnare/middleware")`), direct middleware does **not** auto-inject HTML — add `<script src="/__proxysnare/guard.js"></script>` to HTML templates and pass an explicit IP/CIDR `trustProxy` allowlist behind reverse proxies.

## Non-Negotiable Security & UX Guardrails

- **Secrets off argv**: Supply `PROXYSNARE_SECRET` (>= 16 bytes; 32-byte random hex recommended) via environment variable or `--secret-file`, never via CLI arguments.
- **Explicit proxy trust**: Behind Nginx, Caddy, Cloudflare, or ALB, pass explicit CIDRs to `--trust-proxy` (e.g., `127.0.0.1,10.0.0.0/8`), never wildcard trust.
- **Silent human UX**: Never gate page loads with blocking cursor/tap modals; keep `balanced` mode for public mobile/social-webview apps and reserve `paranoid` for targeted high-risk writes.
- **Separate ban persistence**: Use dedicated `--ban-file` paths per daemon (never share one file between `proxysnare` and `veilbreak`) and keep `--no-debug-headers` enabled in production.
- **Defense in depth**: Always pair ProxySnare with server-side authentication, authorization, and standard request rate limiting (ProxySnare stops replay/tampering, not high-volume unique-request floods).

## MCP Server (Read-Only Rust Stdio)

Build the standalone `#![forbid(unsafe_code)]`, Apache-2.0 Rust stdio MCP server (`2025-11-25` stateful + `2026-07-28` `server/discover` & `_meta` stateless parity) from a source checkout via `cargo build --locked --release --manifest-path mcp/Cargo.toml` (produces `mcp/target/release/proxysnare-mcp`; excluded from the zero-dependency npm tarball).

- **Strictly read-only tools**: `proxysnare_audit_workspace`, `proxysnare_inspect_bans`, `proxysnare_plan_deploy`, `proxysnare_triage_telemetry`, and `proxysnare_triage_request`.
- **MCP vs CLI boundary**: Use `proxysnare-mcp` for workspace posture audits, persistent ban inspection (opt in to out-of-workspace files via `--allow-ban-file <ABS_PATH>`), deployment planning, and offline telemetry/request triage; keep long-running proxies (`protect`, `demo`) in CLI workflows and never pass `PROXYSNARE_SECRET` in MCP arguments.

```json
{
  "mcpServers": {
    "proxysnare": {
      "command": "/path/to/proxysnare/mcp/target/release/proxysnare-mcp",
      "args": ["--root", "/absolute/path/to/project"]
    }
  }
}
```

## Verification

```bash
# Confirm CLI and dry-run natural-language planner
proxysnare --help
proxysnare explain "protect http://localhost:3000 strict" --json

# Run full test suite from a source checkout
npm test
```
