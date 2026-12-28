---
name: proxysnare
description: >-
  Router and quickstart playbook for ProxySnare, a zero-dependency reverse proxy
  and Node.js middleware (PS_ECDH_V2) that stops Burp Suite, Caido Repeater,
  curl replay, request-body tampering, and DevTools API abuse. Use when picking
  ProxySnare modes or deployment posture, running explain/demo checks, or
  routing to proxysnare-protect or proxysnare-mcp-triage.
compatibility: Requires Node.js 20+ (zero external runtime dependencies).
license: Apache-2.0
---

# ProxySnare Skill Router & Mode Selector

Choose the right ProxySnare deployment model and security preset, preview commands safely, and load only the focused module needed for production deployment or read-only MCP triage.

## Choosing Deployment Posture

| Scenario | Approach | Recommended Settings |
| :--- | :--- | :--- |
| Any HTTP backend (Go, Rust, Python, Java, PHP, .NET, Node) without code edits | Standalone `proxysnare protect` reverse proxy (auto-injects `/__proxysnare/guard.js`) | `--mode balanced --hardness hardened --no-debug-headers` |
| High-risk auth, billing, or checkout APIs | `proxysnare protect` or Express `createProxySnareMiddleware` | `--mode strict` (or `paranoid` on high-risk writes) + `--ban-file` |
| Combined anti-repeater + anti-stealth browser shield | `proxysnare/unified` (`createUnifiedShield` / `createUnifiedMiddleware`) or `proxysnare bundle --unified` | Pair with VeilBreak; keep separate `--ban-file` per daemon |
| Staging / rollout telemetry check | `--mode monitor` *(alias `observe`)* | Scores failures without blocking live traffic |

Full mode thresholds, `5s`/`8s`/`15s` freshness windows, and hardness ban schedules live in [references/modes-and-hardness.md](references/modes-and-hardness.md).

## Modular Skill Routing

Install all ProxySnare modules together (`npx skills add "HusX99/proxysnare"`) or pick one module with `--skill "<name>"`:

| Task | Focused Skill Module |
| :--- | :--- |
| Production `proxysnare protect` proxy, Express middleware, SRI `bundle`/`snippet`, `proxysnare/unified` & `proxysnare/polymorphic` | `proxysnare-protect` |
| Read-only Rust `proxysnare-mcp` server, telemetry/request triage, Burp/Caido/CDP diagnosis & ban inspection | `proxysnare-mcp-triage` |

## Fast Dry-Run & Local Demo

```bash
# Preview plain-English intent safely without starting a server
proxysnare explain "block caido and burp repeater on http://localhost:3000 on port 8080" --json

# Run interactive local demo at http://127.0.0.1:8088
proxysnare demo --port "8088" --mode "strict"

# Verify CLI flags and source test suite
proxysnare --help
npm test
```
