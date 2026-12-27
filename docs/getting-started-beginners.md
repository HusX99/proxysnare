# Beginner's Guide

[Back to README](../README.md) | [Architecture & Threat Model](./architecture-and-threat-model.md) | [Packaging Guide](./PACKAGING.md)

You do not need to rewrite your backend to stop `curl`, Caido Repeater, Burp Suite Repeater, or request tampering.

## 1. Verify replay blocking in the demo

Start the interactive demo from the [README Quickstart](../README.md#quickstart) (`npx proxysnare demo --port "8088" --mode "strict"`), then test:

1. Open `http://127.0.0.1:8088` in Chrome, Firefox, or Safari **with DevTools closed** (`strict` mode blocks active Chrome DevTools Protocol sessions; use `--mode "balanced"` if you want to inspect requests in Chrome DevTools).
2. Click **Send Signed POST /api/transfer**. The browser guard signs the request automatically and gets `200 OK` (with score `0`).
3. Capture that exact request in Caido or Burp Suite, send it to Repeater, and replay it. ProxySnare blocks it with `403`.
4. Run `curl -X POST "http://127.0.0.1:8088/api/transfer" -d '{"amount":10}'`. ProxySnare blocks it with `403`.

## 2. Protect your app using plain English

Use `ask` (or `explain` to preview first) to launch from plain English:

```bash
# Protect your app in strict mode
npx proxysnare ask "block caido/burp repeater on http://localhost:3000 on port 8080"

# Watch and score traffic without blocking (recommended first rollout)
npx proxysnare ask "watch for burp repeater without blocking on http://localhost:3000 on port 8080"

# Protect behind Nginx, Caddy, or a cloud load balancer
npx proxysnare ask "block caido repeater on http://localhost:3000 on port 8080 behind nginx"
```

When run as a standalone reverse proxy (`protect`), ProxySnare injects `<script src="/__proxysnare/guard.js"></script>` into HTML pages (including compressed HTML) so existing `fetch()` and async `XMLHttpRequest` calls are signed automatically—including concurrent `Promise.all` calls, same-origin redirects, and `FormData` uploads.

For non-Node backends (Python/FastAPI/Django, Go, Rust, PHP, Java, .NET), leave your backend untouched and run the reverse proxy in front of it:

```bash
PROXYSNARE_SECRET="$(openssl rand -hex 32)" \
npx proxysnare protect \
  --target "http://127.0.0.1:8000" \
  --port "8080" \
  --mode "balanced" \
  --paths "/api,/checkout" \
  --ban-file "./bans.json"
```

On Windows PowerShell, generate a secret with `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`.

## 3. Express middleware

Install ProxySnare in your Node.js project (`npm install proxysnare`) and mount the middleware directly before `express.json()`:

```js
const express = require("express");
const { createProxySnareMiddleware } = require("proxysnare/middleware");

const app = express();
app.use(createProxySnareMiddleware({
  mode: "balanced",
  hardness: "hardened", // escalating repeat-offender bans (relaxed -> fortress)
  protectedPaths: ["/api", "/checkout"],
  secret: process.env.PROXYSNARE_SECRET, // set in production; omit locally for a temporary dev secret
  trustProxy: ["127.0.0.1", "10.0.0.0/8"],
  exposeDebugHeaders: false,
}));
app.use(express.json());
```

Direct middleware does not rewrite HTML automatically, so include the guard script tag in your HTML templates:

```html
<script src="/__proxysnare/guard.js"></script>
```

To run ProxySnare and VeilBreak together as one combined script and handshake, see [Combined ProxySnare + VeilBreak (`proxysnare/unified`)](./architecture-and-threat-model.md#4-combined-proxysnare--veilbreak-proxysnareunified).

## 4. CLI subcommands and key flags

| Command | Purpose & key flags |
| :--- | :--- |
| `npx proxysnare protect --target <url>` | Reverse proxy with automatic HTML guard injection (`--port`, `--host`, `--mode`, `--paths`, `--freshness-ms`, `--threshold`, `--pow-bits`, `--trust-proxy`, `--secret-file` / `PROXYSNARE_SECRET`, `--stealth`, `--hardness`, `--ban-file`, `--max-requests-per-session <n>`, `--disable-boot-endpoint`, `--disallow-iframe-boot`, `--enforce-script-dest`, `--no-inject`, `--no-debug-headers`) |
| `npx proxysnare demo` | Interactive local transfer demo (`--port 8088`, `--host`, `--mode`) |
| `npx proxysnare bundle` | Emit a standalone or unified browser guard bundle (`--mode`, `--paths`, `--base-path /__proxysnare`, `--unified`, `--sri`, `--json`, `--out <file>`) |
| `npx proxysnare snippet` | Print ready-to-paste HTML `<script>` and Express snippets (`--mode`, `--paths`, `--base-path`, `--unified`, `--sri`, `--no-sri`, `--json`) |
| `npx proxysnare explain "<text>"` | Translate plain English into an exact CLI command without starting a server (`--json`) |
| `npx proxysnare ask "<text>"` | Translate and run from plain English (alias: `do`; `--dry-run`, `--json`) |

## 5. Safe production rollout checklist

1. **Use HTTPS in production:** Browser WebCrypto (`crypto.subtle`) only runs on `https://` (or `http://localhost` / `http://127.0.0.1` for local testing).
2. **Start in `monitor` mode:** Inspect `onDetect` logs to confirm normal browser traffic passes with `score = 0` before switching to `balanced` or `strict`.
3. **Keep non-browser routes out of `--paths`:** Only list browser-called API routes (such as `/api/checkout,/api/account`). Leave server-to-server webhooks, native mobile APIs, and long-lived server-sent event streams (SSE) outside `protectedPaths`.
4. **Set a persistent secret, scale safely, and hide debug headers:** Supply `PROXYSNARE_SECRET` (or `--secret-file`), store bans via `--ban-file` in a writable service directory, pass `--hardness hardened --no-debug-headers` (`exposeDebugHeaders: false`), and review [Deployment requirements](./architecture-and-threat-model.md#deployment-requirements) for multi-worker shared stores.
5. **Pair with a rate limiter:** ProxySnare blocks replays, edits, and `curl`, not floods of unique fresh requests. Keep a normal API rate limiter enabled.
6. **Configure `--trust-proxy` behind a reverse proxy:** Pass your proxy IP or IP range in CIDR notation (for example `--trust-proxy 127.0.0.1,10.0.0.0/8`) so client IPs resolve properly and upstream proxy headers are not penalized.

To run the unit test suite or reproduce the 8-defense benchmark from a source checkout, see [Architecture & Threat Model](./architecture-and-threat-model.md#reproducing-tests-and-benchmarks).
