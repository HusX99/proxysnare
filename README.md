<div id="top" align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/HusX99/proxysnare/main/assets/proxysnare-hero-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/HusX99/proxysnare/main/assets/proxysnare-hero-light.svg" />
  <img src="https://raw.githubusercontent.com/HusX99/proxysnare/main/assets/proxysnare-hero-light.svg" alt="ProxySnare" width="260" />
</picture>

<h1>ProxySnare</h1>

<p><strong>Zero-dependency reverse proxy and middleware that stops Burp Suite, Caido Repeater, and API tampering.</strong></p>

<p>
  <a href="https://github.com/HusX99/proxysnare/releases"><img src="https://img.shields.io/github/v/release/HusX99/proxysnare?style=for-the-badge&color=0284c7&label=Release" alt="Release" /></a>
  <a href="https://github.com/HusX99/proxysnare/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/HusX99/proxysnare/ci.yml?branch=main&style=for-the-badge&label=CI" alt="CI" /></a>
  <a href="#quickstart"><img src="https://img.shields.io/badge/Dependencies-0-0f766e?style=for-the-badge" alt="0 Dependencies" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/HusX99/proxysnare?style=for-the-badge&color=334155&label=License" alt="Apache-2.0 License" /></a>
</p>

<p>
  <a href="#quickstart">Quickstart</a> &nbsp;&bull;&nbsp;
  <a href="#how-it-works">How it works</a> &nbsp;&bull;&nbsp;
  <a href="#capabilities">Capabilities</a> &nbsp;&bull;&nbsp;
  <a href="#modes">Modes</a> &nbsp;&bull;&nbsp;
  <a href="#documentation">Docs</a>
</p>

<hr />

</div>

An attacker captures one valid checkout request in Burp Suite or Caido, changes `quantity: 1` to `quantity: 100`, and replays it with your user's real cookies. CSRF checks and rate limits miss it. ProxySnare drops in front of your app, attaches a fresh single-use browser proof to every protected API call, and returns `403` when a request is paused, edited, or replayed.

## Quickstart

Needs Node.js 20+ and installs with zero external dependencies. The standalone reverse proxy auto-injects the browser guard into HTML pages. Install via npm/npx (OIDC provenance), multi-arch GHCR OCI container (`ghcr.io/husx99/proxysnare:latest`), Homebrew, Scoop, Arch AUR, or signed GitHub Releases (`SHA256SUMS.txt` + Cosign + SLSA + CycloneDX SBOM) — see [Packaging Guide](docs/PACKAGING.md):

```bash
# Install globally (or run directly via `npx proxysnare ...`)
npm install -g proxysnare
# Or pull the multi-arch OCI container (linux/amd64, linux/arm64)
docker run --rm ghcr.io/husx99/proxysnare:latest --help

# Try the interactive local demo
proxysnare demo --port 8088 --mode strict

# Protect any backend app (Node, Python, Go, Rust, PHP, Java, .NET)
PROXYSNARE_SECRET="$(openssl rand -hex 32)" \
proxysnare protect \
  --target http://127.0.0.1:3000 \
  --port 8080 \
  --mode balanced \
  --paths /api,/auth,/checkout \
  --ban-file ./bans.json
```

> [!TIP]
> Preview any setup in plain English without starting a server: `proxysnare explain "block caido and burp repeater on http://localhost:3000 on port 8080"`. For production, store bans in a writable service directory and add `--hardness hardened --no-debug-headers`.

Or mount in Express (for combined ProxySnare + VeilBreak protection, use `createUnifiedShield` or `createUnifiedMiddleware` from `proxysnare/unified`):

```js
const express = require("express");
const { createProxySnareMiddleware } = require("proxysnare/middleware");

const app = express();
app.use(createProxySnareMiddleware({
  mode: "balanced",
  protectedPaths: ["/api", "/checkout"],
  secret: process.env.PROXYSNARE_SECRET,
  // Behind Nginx/Caddy/ALB, pass an explicit IP/CIDR allowlist instead of hop counts:
  // trustProxy: ["127.0.0.1", "10.0.0.0/8"],
}));
app.use(express.json());
// Direct middleware does not auto-inject HTML: add
// <script src="/__proxysnare/guard.js"></script> to your HTML templates.
```

## How it works

```mermaid
flowchart LR
    U["Real Browser"] --> P["ProxySnare Shield"]
    R["Burp / Caido / curl"] --> P
    P -- "Fresh single-use proof" --> B["Your Backend API"]
    P -- "Paused, edited, or replayed" --> X["403 + Escalating IP Ban"]
```

## Capabilities

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>Stops repeaters and tampering</strong><br />
      Catches exact replays, edited request bodies, path tricks, and requests paused in Intercept (~0.12 ms median overhead over baseline).
    </td>
    <td width="50%" valign="top">
      <strong>Zero backend changes</strong><br />
      Run in front of any HTTP server via CLI with automatic HTML guard injection, or mount directly inside Express.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>DevTools and AI crawler guard</strong><br />
      Blocks known AI scrapers by default and detects console-injected API calls and tampered scripts in <code>strict</code> and <code>paranoid</code> modes.
    </td>
    <td width="50%" valign="top">
      <strong>Persistent IP and subnet bans</strong><br />
      Five ban strictness presets (<code>relaxed</code> to <code>fortress</code>) save repeat-offender lockouts to disk across restarts.
    </td>
  </tr>
</table>

## Modes

| Mode | Recommended for | Summary |
| :--- | :--- | :--- |
| **`monitor`** | First rollout | Logs detections without blocking |
| **`balanced`** | Public & mobile apps | Blocks repeaters, edits, `curl`, and AI crawlers; mobile and DevTools safe |
| **`strict`** *(default)* | Auth, checkout, SaaS | Tighter timing window and DevTools console detection |
| **`paranoid`** | High-risk writes (checkout, auth) | Tightest window and requires a real user click or keypress |
| **`off`** | Local tests | Turns all checks off |

<details>
  <summary><strong>Full architecture diagram &amp; benchmarks</strong></summary>
  <br />
  <p align="center">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/HusX99/proxysnare/main/assets/proxysnare-arch-dark.svg" />
      <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/HusX99/proxysnare/main/assets/proxysnare-arch-light.svg" />
      <img src="https://raw.githubusercontent.com/HusX99/proxysnare/main/assets/proxysnare-arch-light.svg" alt="ProxySnare Architecture" width="100%" />
    </picture>
  </p>

| Verification (`strict` mode) | Result |
| :--- | :--- |
| Automated Node 22 benchmark (`benchmarks/results.json`) | `0.20 ms` median latency (`~0.12 ms` overhead); `403` on replay, body edit, and 8.3s hold |
| Live check (Chrome 158, Firefox 153 ESR, `curl`, Caido) | `0 / 2` false positives on real browsers; `403` on `curl` and Repeater replays |

</details>

> [!NOTE]
> ProxySnare does not replace rate limiting or server-side authorization. Pair it with a standard rate limiter for high-volume unique request floods.

## Ecosystem

Part of the VibeSlayer suite alongside [VibeSlayer](https://github.com/HusX99/vibe-slayer) (web, AI, 3D, and binary encryption) and [VeilBreak](https://github.com/HusX99/veilbreak) (anti-stealth browser gate).

## AI Agent Skill

Install the ProxySnare skill for Claude Code, Cursor, Codex, Copilot, or Antigravity:

```bash
npx skills add HusX99/proxysnare
```

[View on skills.sh](https://skills.sh/husx99/proxysnare/proxysnare) &nbsp;&bull;&nbsp; [Skill Source](skills/proxysnare/SKILL.md) &nbsp;&bull;&nbsp; Full ecosystem skill: `npx skills add HusX99/vibe-slayer`

### MCP Server

Build the optional read-only Rust stdio MCP server from a git source checkout with Rust 1.88+ (`cargo build --locked --release --manifest-path mcp/Cargo.toml` -> `mcp/target/release/proxysnare-mcp`; `mcp/` is excluded from npm and package-manager releases) and register it in any MCP-compatible IDE or agent:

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

## Documentation

Protocol details, scoring rules, ban strictness schedules, and known limits live in `docs/`:

- [Beginner's Guide](docs/getting-started-beginners.md) | [Architecture & Threat Model](docs/architecture-and-threat-model.md) | [Packaging Guide](docs/PACKAGING.md) | [Benchmark Data](benchmarks/results.json)

## License

Apache License 2.0. See [LICENSE](LICENSE).

<p align="right"><a href="#top">Back to top</a></p>
