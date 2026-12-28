---
name: proxysnare-mcp-triage
description: >-
  Operator playbook for ProxySnare's read-only Rust stdio MCP server
  (proxysnare-mcp), stateless Signal 1-3 HTTP request triage, blind telemetry
  diagnosis, and persistent ban inspection. Use when building or connecting
  proxysnare-mcp in an IDE, auditing workspace configs, inspecting ban files,
  or debugging header/Fetch-Metadata/X-PS-* provenance and live runtime replay
  denials.
compatibility: Requires Rust toolchain to build mcp/Cargo.toml from a source checkout (excluded from the zero-dependency npm tarball).
license: Apache-2.0
---

# ProxySnare Read-Only MCP Server & Triage

Build and connect ProxySnare's standalone `#![forbid(unsafe_code)]`, Apache-2.0 Rust stdio MCP server (`2025-11-25` stateful + `2026-07-28` `server/discover` and `_meta` stateless parity) for workspace posture audits, ban inspection, deployment planning, and offline telemetry/request triage.

## Build & Connect (`proxysnare-mcp`)

```bash
# Build from a ProxySnare source checkout (produces mcp/target/release/proxysnare-mcp)
cargo build --locked --release --manifest-path "mcp/Cargo.toml"
```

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

Pass `"--allow-ban-file", "/var/lib/proxysnare/proxysnare-bans.json"` only when inspecting a persistent ban file outside `--root`.

## Strictly Read-Only MCP Tools

| Tool | Purpose |
| :--- | :--- |
| `proxysnare_audit_workspace` | Audit workspace configs for missing `--trust-proxy`, unshared cluster secrets, or unsafe defaults |
| `proxysnare_inspect_bans` | Inspect active IP and `/24` / `/48` lockouts in a persistent `0600` ban file |
| `proxysnare_plan_deploy` | Generate verified reverse-proxy, middleware, or unified deployment plans |
| `proxysnare_triage_telemetry` | Diagnose blind polymorphic telemetry payloads and scoring breakdowns offline |
| `proxysnare_triage_request` | Stateless Signal 1–3 HTTP triage: path normalization, strict CORS preflight, smuggling/proxy-leak headers, Fetch Metadata, `X-PS-*` syntax & `X-PS-Ctx` provenance |

## MCP vs CLI Boundary

- **Canonical `--root` jail & masked IPs**: Every file argument must resolve strictly inside `--root` (symlinks and `..` traversal are rejected), and `proxysnare_inspect_bans` masks raw client IPs by default (`include_raw_ips: false`).
- **Stateless request triage boundary**: `proxysnare_triage_request` never accepts session keys, body bytes, nonces, or canaries; cryptographic HMAC proof, nonce replay, canary rotation, and freshness-window verification happen exclusively inside the live ProxySnare runtime.
- **Zero secrets in MCP arguments & CLI daemons**: Never pass `PROXYSNARE_SECRET` to MCP tools, and keep `proxysnare protect` / `demo` in CLI/systemd workflows.

See [references/mcp-and-triage.md](references/mcp-and-triage.md) for offline MCP triage scope vs live runtime `PS2|` failure causes.
