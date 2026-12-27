<div id="top" align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/HusX99/proxysnare/main/assets/proxysnare-hero-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/HusX99/proxysnare/main/assets/proxysnare-hero-light.svg" />
  <img src="https://raw.githubusercontent.com/HusX99/proxysnare/main/assets/proxysnare-hero-light.svg" alt="ProxySnare" width="260" />
</picture>

<h1>ProxySnare</h1>

<p><strong>Drop-in API shield for Node.js that stops attackers and AI agents from pausing, editing, or replaying browser requests.</strong></p>

<p>
  <a href="https://github.com/HusX99/proxysnare/releases"><img src="https://raw.githubusercontent.com/HusX99/proxysnare/main/assets/badges/version.svg" alt="Release" /></a>
  <a href="https://github.com/HusX99/proxysnare/actions/workflows/ci.yml"><img src="https://github.com/HusX99/proxysnare/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI" /></a>
  <a href="#quickstart"><img src="https://raw.githubusercontent.com/HusX99/proxysnare/main/assets/badges/deps.svg" alt="0 Dependencies" /></a>
  <a href="LICENSE"><img src="https://raw.githubusercontent.com/HusX99/proxysnare/main/assets/badges/license.svg" alt="Apache-2.0 License" /></a>
</p>

<p>
  <a href="#why-proxysnare">Why ProxySnare</a> &nbsp;&bull;&nbsp;
  <a href="#quickstart">Quickstart</a> &nbsp;&bull;&nbsp;
  <a href="#how-it-works">How it works</a> &nbsp;&bull;&nbsp;
  <a href="#modes">Modes</a> &nbsp;&bull;&nbsp;
  <a href="#benchmarks">Benchmarks</a> &nbsp;&bull;&nbsp;
  <a href="#documentation">Docs</a>
</p>

<hr />

</div>

<details open>
<summary>

## Why ProxySnare

</summary>

An attacker—or a **vibe reverse engineering** agent running [`reverse-engineer-anything`](https://github.com/morluto/rea)—captures one valid browser request in Burp Suite, Caido, or an attached debugger, changes `quantity: 1` to `quantity: 100`, and replays it with your user's real cookies. Standard CSRF tokens and rate limits let it straight through.

**Think of ProxySnare as a tamper-evident wax seal with a ticking clock on every API request your browser sends.** Every genuine request from your app gets stamped with a fresh, single-use seal bound to the exact URL and body. If anyone holds the request past its freshness window in an intercepting proxy (`15s` in `balanced`, `8s` in `strict`), edits a single byte, replays it from `curl` or Repeater, or attaches a remote debugger in `strict` mode, the seal breaks and the server returns `403`.

</details>

<details open>
<summary>

## Quickstart

</summary>

Requires **Node.js 20+** and installs with **zero external dependencies**.

```bash
# Try the interactive demo locally
npx proxysnare demo --port 8088 --mode "strict"
```

Open `http://127.0.0.1:8088` in a regular browser with DevTools closed (or run `--mode "balanced"` while inspecting requests in Chrome DevTools).

Drop ProxySnare in front of any existing backend app (automatically injects the browser guard into HTML pages):

```bash
npx proxysnare protect --target "http://127.0.0.1:3000" --port 8080 --mode "balanced" --paths "/api,/checkout"
```

> **Tip:** Preview any setup in plain English without starting a server: `npx proxysnare explain "block caido and burp repeater on http://localhost:3000 on port 8080"`.

Need Express middleware, combined ProxySnare + VeilBreak (`proxysnare/unified`), Docker, Homebrew, Scoop, AUR, or persistent production secrets? See [Beginner's Guide](docs/getting-started-beginners.md) and [Packaging Guide](docs/PACKAGING.md).

</details>

<details>
<summary>

## How it works

</summary>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/HusX99/proxysnare/main/assets/proxysnare-flow-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/HusX99/proxysnare/main/assets/proxysnare-flow-light.svg" />
    <img src="https://raw.githubusercontent.com/HusX99/proxysnare/main/assets/proxysnare-flow-light.svg" alt="How ProxySnare works: API requests flow through ProxySnare's ECDH P-256 session handshake, signed single-use proofs, and tamper/hold checks so fresh requests reach your backend API while replays, edits, proxy holds, and lockouts receive 403 or 429" width="100%" />
  </picture>
</p>

- **Stops repeaters and tampering:** Catches exact replays, edited request bodies, path tricks, and requests held past their freshness window in an intercepting proxy with `~0.12 ms` added median round-trip latency.
- **No static client key to scrape:** Derives a per-session WebCrypto key that JavaScript cannot export, tamper-checked by the browser with Subresource Integrity (SRI).
- **Zero backend changes:** Drop in front of any HTTP server as a reverse proxy with automatic HTML guard injection, or mount directly in Express.
- **Escalating IP and subnet bans:** Five ban-escalation levels (`relaxed` to `fortress`) save repeat-offender lockouts to disk across restarts.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/HusX99/proxysnare/main/assets/proxysnare-arch-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/HusX99/proxysnare/main/assets/proxysnare-arch-light.svg" />
    <img src="https://raw.githubusercontent.com/HusX99/proxysnare/main/assets/proxysnare-arch-light.svg" alt="ProxySnare Architecture: browser clients and intercepting proxies cross the trust boundary into ProxySnare Shield, which runs ECDH P-256 handshakes back to clients with zero wire keys, verifies single-use PS2 HMAC proofs and rotating canaries across 5s/8s/15s windows before forwarding to your API, denies active CDP and failed unified VB_HS_V3/V4 proofs before key issue, and blocks repeaters with 403 denies or 429 IP and /24 /48 lockouts" width="100%" />
  </picture>
</p>

</details>

<details>
<summary>

## Modes

</summary>

| Mode | Recommended for | Summary |
| :--- | :--- | :--- |
| **`monitor`** | First rollout | Logs detections without blocking |
| **`balanced`** | Public & mobile apps | Blocks repeaters, edits, `curl`, and AI crawlers; mobile and DevTools safe |
| **`strict`** *(default)* | Auth, checkout, SaaS | Tighter `8s` freshness window, active debugger/console blocking, and IP session binding |
| **`paranoid`** | High-risk writes (checkout, auth) | Tightest `5s` window and requires a real user click or keypress |
| **`off`** | Local tests | Turns all checks off |

</details>

<details>
<summary>

## Benchmarks

</summary>

### Live `reverse-engineer-anything` (REA) capture & replay test (`v2.5.1`, `strict` mode, `rea-agents` v6.9.0, 2026-12-27)

Tested against a local web app serving a protected JSON API and `POST /api/transfer` (`strict` blocks at score `>= 4`):

| Attack Vector | Unprotected API | With ProxySnare (`strict`) | Secrets Leaked |
| :--- | :--- | :--- | :-: |
| Automated headless capture (REA Launch) | `200 OK` — full API captured | **`403` at boot challenge** — API never reached | **`0`** |
| Stealth desktop Chrome + remote debugger (REA Connect) | `200 OK` — full API captured | **`403` at handshake** — active debugger blocked before key exchange | **`0`** |
| Direct HTTP / tampered `POST` (`curl` / Repeater-style) | `200 OK` on both requests | **`403`** — missing browser proof & non-browser client blocked | **`0`** |

### Multi-defense HTTP benchmark ([`benchmarks/results.json`](benchmarks/results.json), `v2.1.0`, Node 22)

| Configuration | Live Attacks Blocked | False Positives | Median Latency | One-Time Handshake |
| :--- | :-: | :-: | :-: | :-: |
| Unprotected Node.js API | `0 / 6` | `0 / 2` | `0.075 ms` (`11,392 req/s`) | — |
| **ProxySnare (`balanced`, `15s` window)** | **`4 / 6`** *(allows `8.3s` mobile hold)* | **`0 / 2`** | **`0.198 ms`** (`4,924 req/s`) | `3.924 ms` |
| **ProxySnare (`strict`, `8s` window)** | **`5 / 6`** *(blocks CSRF, replay, body edit, `8.3s` hold, proxy strip)* | **`0 / 2`** | **`0.199 ms`** (`4,950 req/s`) | `32.81 ms` |

*Honest boundary: the 6th test (75 unique fresh requests) returns `200` because ProxySnare is not a flood rate limiter. Active remote-debugger blocking at handshake applies in `strict` and `paranoid` modes (`balanced` keeps DevTools open for developer workflows—pairing with VeilBreak via `proxysnare/unified` in `balanced` blocks multi-signal stealth browsers while keeping clean-browser DevTools allowed; use `strict` or `paranoid` to block clean-Chrome debugger attach).*

Full 8-defense comparison, signal codes, and protocol details live in [`docs/architecture-and-threat-model.md`](docs/architecture-and-threat-model.md).

> **Note:** ProxySnare stops replay, tampering, and `curl`, but does not replace a flood rate limiter or server-side authorization and cannot stop an attacker who controls the client OS and root CA to rewrite both HTML and `guard.js`—always enforce auth, business rules, and rate limits on your server.

</details>

<details>
<summary>

## Ecosystem

</summary>

Use ProxySnare standalone, or pair it with [VibeSlayer](https://github.com/HusX99/vibe-slayer) (encrypts shipped apps, models, and files at rest) and [VeilBreak](https://github.com/HusX99/veilbreak) (blocks headless and stealth browsers silently).

</details>

<details>
<summary>

## AI Agent Skill

</summary>

Install the ProxySnare skill for Claude Code, Cursor, Codex, Copilot, or Antigravity:

```bash
npx skills add HusX99/proxysnare
```

[View on skills.sh](https://skills.sh/husx99/proxysnare/proxysnare) &nbsp;&bull;&nbsp; [Skill Source](skills/proxysnare/SKILL.md) &nbsp;&bull;&nbsp; Optional read-only MCP server: [Packaging Guide](docs/PACKAGING.md#rust-mcp-server-proxysnare-mcp)

</details>

<details>
<summary>

## Documentation

</summary>

- [Beginner's Guide](docs/getting-started-beginners.md) — Interactive demo, CLI reference, Express middleware, and production rollout checklist
- [Architecture & Threat Model](docs/architecture-and-threat-model.md) — Handshake & signing protocol, scoring signals, unified VeilBreak shield, full benchmarks, and limits
- [Packaging & Distribution](docs/PACKAGING.md) — Docker, Homebrew, Scoop, AUR, release signature verification, and optional MCP server
- [Security Policy](https://github.com/HusX99/proxysnare/blob/main/SECURITY.md) — Architecture boundaries, known limits, and vulnerability reporting
- [Benchmark Data](benchmarks/results.json) — Raw 8-defense local HTTP benchmark results

</details>

<details>
<summary>

## License

</summary>

Apache License 2.0. See [LICENSE](LICENSE).

</details>

<p align="right"><a href="#top">Back to top</a></p>
