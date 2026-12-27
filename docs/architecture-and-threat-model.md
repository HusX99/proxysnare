# Architecture, Scoring & Threat Model

[Back to README](../README.md) | [Beginner's Guide](./getting-started-beginners.md) | [Packaging Guide](./PACKAGING.md)

This guide explains how ProxySnare verifies browser requests, how modes and ban strictness work, and where client-side protection ends.

## 1. How the handshake and request signing work

1. **Tamper-resistant browser script (`/__proxysnare/guard.js`):**
   - Served with a content hash (`?v=<hash12>`) and SHA-384 Subresource Integrity (`integrity="sha384-..."`, omitted on public CDN-cacheable HTML unless `sriOnPublicCache: true` is configured with a persistent `PROXYSNARE_SECRET`) so proxy Match & Replace rules cannot silently edit the script.
   - Pins a server public key (`SERVER_ECDSA_PUB`) derived from `PROXYSNARE_SECRET`.
2. **Short-lived boot challenge (`GET /__proxysnare/boot`):**
   - Issues a single-use boot token bound to the visitor's IP and User-Agent, plus a small Proof-of-Work challenge (`10` bits in `balanced`, `12` in `strict`, `14` in `paranoid`, `0` in `monitor`).
   - Checks that browser crypto and core APIs were not tampered with before load (using an isolated `about:blank` iframe inside a closed Shadow DOM, while staying safe with Angular `zone.js` and monitoring tools like Sentry and Datadog).
3. **Key agreement (`POST /__proxysnare/handshake`):**
   - Browser and server agree on a per-session `HMAC-SHA256` key using a fresh per-session ECDH P-256 key exchange (`PS_ECDH_V2`) signed by the server (`PS_HS_AUTH_V1`).
   - No raw session key ever crosses the network, and the browser stores the derived key as a non-extractable WebCrypto key that JavaScript cannot export.
   - In `strict` and `paranoid` modes, an active Chrome DevTools Protocol (CDP) session is rejected at the handshake (`HTTP 403`, `error: "CDP_ACTIVE_DENIED"`) before a session key is ever issued.
   - In unified mode (`createUnifiedShield` / `createUnifiedMiddleware`), VeilBreak's browser check (`VB_HS_V3`, or keyed `VB_HS_V4` in stealth mode) is bound directly into this same handshake with no extra round trip.
4. **Fresh proof on every API request (`PS2|`):**
   - Each protected `fetch()` or async `XMLHttpRequest` is signed with an `HMAC-SHA256` covering HTTP method, path + query, body hash, incrementing sequence number, timestamp, single-use nonce, rotating canary token (`X-PS-Canary`, rotated via response header `X-PS-Next-Canary`), and signed runtime context (`X-PS-Ctx`).
   - Pausing in an intercepting proxy past the freshness window, editing a single byte, or replaying a captured request immediately invalidates the proof and returns `HTTP 403` (`error: "REPEATER_OR_PROXY_BLOCKED"`).

## 2. Mode presets and HTTP status codes

| Preset | Score to block | Freshness window | PoW bits | IP bind | DevTools / Console | User gesture required | Best for |
| :--- | :-: | :-: | :-: | :-: | :--- | :-: | :--- |
| `off` | Disabled | n/a | 0 | Off | Allowed | Off | Local dev and automated API tests |
| `monitor` (`observe`) | Logs only (`6`) | 15s | 0 | Off | Allowed | Off | First rollout and log tuning |
| `balanced` | `>= 6` | 15s | 10 | Off (mobile safe) | Allowed (zero FP); blocks repeaters, `curl`, AI crawlers | Off | Public consumer and mobile apps |
| `strict` *(default)* | `>= 4` | 8s | 12 | On (auto-retries roam) | Blocks active Chrome DevTools Protocol (CDP) sessions and DevTools Console `fetch()` | Off | Auth, checkout, and SaaS APIs |
| `paranoid` | `>= 4` | 5s | 14 | On | Blocks active CDP and Console `fetch()`; requires signed `X-PS-Ctx` | On (`GET`/`HEAD` & `gestureExemptPaths` exempt) | High-risk financial or anti-cheat writes |

Operational HTTP status codes returned by ProxySnare:

- `403`: Blocked request (`REPEATER_OR_PROXY_BLOCKED`, `CDP_ACTIVE_DENIED`), invalid boot token, script mismatch, or failed browser proof.
- `408`: Request body timed out before completion (`REQUEST_BODY_TIMEOUT`, default `15s`).
- `413`: Request body larger than `maxBodyBytes`.
- `429`: Per-IP `/boot` or `/handshake` rate limit or `--hardness` / `trialRateLimit` lockout (`TRIAL_RATE_LIMITED`) exceeded.
- `503`: Session or boot-token store reached capacity (fails closed rather than kicking active sessions).

## 3. Ban strictness presets (`--hardness`) and server-side risk scoring

Choose how aggressively repeat offenders are banned with CLI `--hardness <level>`, the middleware `hardness` option, `resolveHardnessProfile(level, overrides)`, or `SHIELD_HARDNESS=<level>` (used by the optional `proxysnare/polymorphic` server-judged blind-telemetry module):

| Hardness | Base PoW | Repeat IP ban schedule | IP hard / UA strikes | `/24` & `/48` subnet ban | Max pause / drift | Hammering extension | Response delay (tarpit) |
| :--- | :-: | :--- | :-: | :-: | :-: | :-: | :-: |
| `relaxed` | 12 b | 30s -> 2m -> 10m | 3 / 4 | Off | 4000 ms / 1500 ms | Off | 0 ms |
| `standard` | 14 b | 2m -> 15m -> 1h -> 6h | 2 / 2 | Off | 2000 ms / 650 ms | Off | 0 ms |
| `strict` | 15 b | 10m -> 1h -> 6h -> 24h | 1 / 2 | 4 offenders | 1400 ms / 500 ms | +60s | 0 ms |
| `hardened` *(recommended)* | 16 b | 15m -> 2h -> 24h -> 7d | 1 / 2 | 3 offenders | 1100 ms / 500 ms | +120s | 0 ms |
| `fortress` | 18 b | 1h -> 24h -> 7d -> 30d | 1 / 1 | 2 offenders | 550 ms / 140 ms | +300s | 650 ms |

- **Corroborated blind telemetry (`proxysnare/polymorphic`):** `evaluateBlindTelemetry()` classifies server-side telemetry into three tiers (`tier: 0 | 1 | 2`), distinguishing soft single-signal advisories (`OK_ADVISORY`, bounded via `recordAdvisory` with `maxAdvisoriesPerUa: 2`, `maxAdvisoriesPerIp: 6`, `0` on `fortress`) from corroborated hard failures, while verified search index crawlers (`SEARCH_INDEX_CRAWLER_RE`) remain separated from AI training scrapers.
- **CLI override flags:** `--hardness`, `--ban-file <path>`, `--ban-schedule 15m,2h,24h,7d`, `--ip-hard-threshold <n>`, `--subnet-threshold <n>`, `--tarpit-ms <ms>`.

Disk-persisted bans (`0600` atomic JSON file):

```js
const { createTrialRateLimiter, resolveHardnessProfile } = require("proxysnare/rate-limit");

const profile = resolveHardnessProfile("hardened", { subnetHardThreshold: 2 });
const limiter = createTrialRateLimiter({
  ...profile,
  persistPath: "/var/lib/proxysnare/bans.json",
});
```

## 4. Combined ProxySnare + VeilBreak (`proxysnare/unified`)

Install VeilBreak (`npm install veilbreak`) alongside ProxySnare, then use `createUnifiedShield` (reverse proxy, auto-injects one combined script) or `createUnifiedMiddleware` (Express middleware—include `unified.headTags()` in your HTML templates and do **not** also load standalone `/__veilbreak/gate.js`):

```js
const { createUnifiedShield } = require("proxysnare/unified");

const shield = createUnifiedShield({
  target: "http://127.0.0.1:3000",
  mode: "balanced",
  protectedPaths: ["/api", "/checkout"],
  secret: process.env.PROXYSNARE_SECRET,
  exposeDebugHeaders: false,
});

shield.listen(8080).catch((err) => {
  console.error(err);
  process.exit(1);
});
```

Modular subpath imports (with bundled `.d.ts` types): `proxysnare/presets`, `proxysnare/detector`, `proxysnare/middleware`, `proxysnare/browser-guard`, `proxysnare/unified`, `proxysnare/rate-limit`, `proxysnare/polymorphic`, and `proxysnare/nl`.

## 5. Detection signal reference (`src/detector.js`)

| Signal code | Weight | What triggered it |
| :--- | :-: | :--- |
| `REPEATER_NONCE_REPLAYED` | +10 | Single-use `X-PS-Nonce` was already used |
| `REPEATER_BODY_OR_PATH_TAMPERED` | +10 | `HMAC-SHA256` did not match method, path, body, seq, timestamp, nonce, canary, or context |
| `CL_TE_SMUGGLING` | +10 | Request sent both `Content-Length` and `Transfer-Encoding` |
| `CONSOLE_EVAL_DETECTED` | +10 (`paranoid`) / +8 (`strict`) / +2 (`balanced`) | Request came from DevTools Console or CDP `Runtime.evaluate` |
| `DUPLICATE_HOST_HEADER` / `DUPLICATE_CONTENT_LENGTH` | +8 | Duplicate `Host` or `Content-Length` header |
| `REPEATER_SEQ_REPLAY` | +8 | `X-PS-Seq` did not strictly increase |
| `REPEATER_STALE_CANARY` | +8 | `X-PS-Canary` did not match the expected rotated canary |
| `REPEATER_PROOF_MISSING` | +8 (`strict`/`paranoid`) / +6 (`balanced`) | Protected route requested without `X-PS-*` headers |
| `REPEATER_UNKNOWN_OR_EXPIRED_SESSION` | +8 | Unknown or expired `X-PS-Session` (triggers automatic re-handshake) |
| `AI_CRAWLER_OR_SCRAPER_DENIED` | +6 | Known AI crawler/scraper UA or header (Firecrawl, Apify, Browserless, GPTBot, ClaudeBot) |
| `CDP_ACTIVE_DETECTED` | +6 (`paranoid`) / +4 (`strict`) / +1 (`!allowDevTools && !blockCdpActive`) | Active debugger / CDP session detected (handshake returns `CDP_ACTIVE_DENIED` in `strict`/`paranoid`) |
| `METHOD_OVERRIDE_DENIED` | +6 | Conflicting or multiple HTTP method-override headers (`X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`) |
| `SYNTHETIC_INTERACTION` | +6 | Untrusted or synthetic click reported in unified VeilBreak mode |
| `MUTATION_WITHOUT_USER_GESTURE` | +6 | Write request in `paranoid` mode lacked a recent trusted click or keypress |
| `CONTEXT_HEADER_MISSING` | +6 | Signed `X-PS-Ctx` missing when required in `paranoid` mode |
| `INTERCEPT_HOLD_OR_STALE_REPLAY` | +6 | Request held longer than `freshnessMs` or clock skewed past window |
| `REPEATER_UA_SESSION_MISMATCH` / `IP` / `ORIGIN` | +6 | Session User-Agent, bound IP, or Origin changed since handshake |
| `CROSS_SITE_REQUEST_BLOCKED` | +6 | `Sec-Fetch-Site: cross-site` sent to a protected route |
| `PROXY_PATH_OVERRIDE_HEADER` | +6 | `X-Original-URL` or `X-Rewrite-URL` pointed at a protected route |
| `NON_BROWSER_REPLAY_CLIENT` | +6 | CLI or proxy User-Agent (`curl`, Postman, Burp, Caido, sqlmap, ffuf, HeadlessChrome) |
| `PROXY_HEADER_LEAK` | +5 per header | Proxy artifact header (`Proxy-Connection`, `X-Burp-*`, `X-Caido-*`, `X-Mitmproxy`) |
| `UA_PLATFORM_CONTRADICTION` | +5 | User-Agent OS disagrees with `Sec-CH-UA-Platform` |
| `REPEATER_BURST_REPLAY` | +5 | Identical unsigned payload sent 4+ times from one IP in 5 seconds |
| `FETCH_METADATA_MISSING` | +4 | Modern Chrome/Firefox UA missing `Sec-Fetch-Site` and `Sec-Fetch-Mode` |
| `REPEATER_CONNECTION_CLOSE` | +3 | Browser UA sent `Connection: close` (skipped behind `--trust-proxy`) |
| `PROXY_CHUNKED_TINY_BODY` | +2 | Chunked encoding on a tiny `< 512 B` request (skipped behind `--trust-proxy`) |

Path matching normalizes URL tricks before checking `protectedPaths`, including percent-encoding (`/%61pi`), dot segments (`/api/%2e%2e/secret`), null bytes, trailing dots or spaces, and path-override headers.

## 6. Benchmarks

### Live `reverse-engineer-anything` (REA) capture & replay benchmark (`v2.5.1`, `strict` mode, `rea-agents` v6.9.0, 2026-12-27)

Tested against a local SPA (`/` + `/app.js` fetching `/api/secret-catalog?tier=enterprise` returning `ACME-MARGIN-SECRET-991`, plus tampered `POST /api/transfer`):

| Attack Vector | Unprotected API | ProxySnare (`strict`) | Secrets Leaked |
| :--- | :--- | :--- | :-: |
| REA Launch Mode (default headless Chromium via `capture_browser_scenario`) | `HTTP 200` — full DOM, JS & API captured | **Blocked at `GET /__proxysnare/boot` (`HTTP 403`)** — API never reached | **`0`** |
| REA Connect Mode (desktop Chrome UA + `--disable-blink-features=AutomationControlled` over CDP) | `HTTP 200` — full DOM, JS & API captured | **Blocked at `POST /__proxysnare/handshake` (`HTTP 403 CDP_ACTIVE_DENIED`)** — no ECDH session key issued | **`0`** |
| Direct HTTP / tampered `POST` (`curl` / Repeater-style) | `HTTP 200` on both requests | **Blocked (`HTTP 403 REPEATER_OR_PROXY_BLOCKED`, score `14`)** | **`0`** |

*Note: `CDP_ACTIVE_DENIED` applies in `strict` and `paranoid` modes. In `balanced` mode, DevTools/CDP remain allowed to prevent developer false positives—pairing with VeilBreak via `proxysnare/unified` in `balanced` blocks multi-signal stealth browsers while keeping clean-browser DevTools/CDP allowed (use `strict`/`paranoid` or `blockCdpActive: true` to block clean-Chrome CDP attach).*

### Archived 8-defense HTTP benchmark ([`benchmarks/results.json`](../benchmarks/results.json), `v2.1.0` baseline, Node `v22.23.2`)

Measured over local TCP keep-alive connections (`node benchmarks/run_unbiased_benchmark.js`, 300 sequential POSTs x 3 rounds), with `0 / 2` false positives on genuine clicks across all defenses:

| Defense | CSRF | Exact replay | Body edit | 8.3s hold | Proxy strip | Unique flood (75 reqs) | Blocked |
| :--- | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| Unprotected Node.js API | 200 | 200 | 200 | 200 | 200 | 200 | 0/6 |
| Double-Submit CSRF Guard | 403 | 200 | 200 | 200 | 200 | 200 | 1/6 |
| Rate Limiter (60/min/IP) | 200 | 200 | 200 | 200 | 200 | 429 | 1/6 |
| Fetch Metadata + Origin | 403 | 200 | 200 | 200 | 403 | 200 | 2/6 |
| Stateless HMAC (30s TTL) | 403 | 200 | 403 | 200 | 403 | 200 | 3/6 |
| HMAC (8s TTL) + Nonce Cache | 403 | 403 | 403 | 403 | 403 | 200 | 5/6 |
| ProxySnare (`balanced`, 15s) | 403 | 403 | 403 | 200* | 403 | 200 | 4/6 |
| ProxySnare (`strict`, 8s) | 403 | 403 | 403 | 403 | 403 | 200 | 5/6 |

*`balanced` intentionally allows an 8.3s delay inside its 15s mobile window. Pair with a rate limiter (`429`) to throttle high-volume unique floods.*

### Latency and throughput (`benchmarks/results.json`, `v2.1.0`)

| Defense | Median / p95 | Throughput | Client JS | Trade-off |
| :--- | :-: | :-: | :-: | :--- |
| Unprotected Node.js API | 0.075 / 0.134 ms | 11,392 req/s | No | Baseline |
| Double-Submit CSRF Guard | 0.076 / 0.111 ms | 11,817 req/s | No | CSRF only |
| Rate Limiter (60/min/IP) | 0.076 / 0.103 ms | 12,005 req/s | No | Floods only |
| Fetch Metadata + Origin | 0.080 / 0.122 ms | 11,654 req/s | No | Misses captured headers |
| Stateless HMAC (30s TTL) | 0.111 / 0.172 ms | 8,997 req/s | Yes | Allows replay inside TTL |
| HMAC (8s TTL) + Nonce | 0.116 / 0.142 ms | 8,463 req/s | Yes | Static client key (trivially scraped from JS); no CDP/SRI guard |
| ProxySnare (`balanced`) | 0.198 / 0.274 ms | 4,924 req/s | Yes | Non-extractable WebCrypto ECDH key + 3.924 ms handshake |
| ProxySnare (`strict`) | 0.199 / 0.263 ms | 4,950 req/s | Yes | Non-extractable WebCrypto ECDH key + 32.81 ms handshake |

### Manual browser vs. proxy verification (`strict` mode)

| Scenario | Status | Result |
| :--- | :-: | :--- |
| Unmodified Chrome 158 & Firefox 153 (`fetch`, `Promise.all`, `302`, `XHR` + `abort`) | 200 | Score `0/4`; canary rotates cleanly |
| `curl` (raw or spoofed Chrome UA) on `/api/*`, `/boot`, `/handshake` | 403 | Blocked (`NON_BROWSER_REPLAY_CLIENT` / `REPEATER_PROOF_MISSING`) |
| Captured browser request replayed in Caido / Burp Repeater | 403 | Blocked (`REPEATER_NONCE_REPLAYED`, `REPEATER_SEQ_REPLAY`, `REPEATER_STALE_CANARY`) |
| Captured request with edited JSON body + bumped seq/nonce | 403 | Blocked (`REPEATER_BODY_OR_PATH_TAMPERED`, `REPEATER_STALE_CANARY`) |
| Path tricks (`/%61pi`, `/api/%2e%2e/secret`, `/api%00`, `X-Original-URL`) | 403 | Blocked by multi-candidate path matching |

### Reproducing tests and benchmarks

From a git source checkout (clone the sibling `veilbreak` repo at `../veilbreak` to run unified tests as well):

```bash
git clone "https://github.com/HusX99/veilbreak.git" ../veilbreak
npm test
node benchmarks/run_unbiased_benchmark.js
```

## 7. Honest boundaries and deployment notes

### Security limits

- **Not a flood rate limiter:** ProxySnare blocks replays, edits, and `curl`, and rate-limits `/boot` and `/handshake`, not high-volume unique fresh API calls. Pair it with a standard API rate limiter.
- **Attacker-controlled client devices:** No HTTP or JavaScript shield can stop someone who controls the client OS, installs their own root CA, and rewrites both the HTML page and `guard.js` at once, or drives a real browser with genuine human input. Always enforce server-side authentication, authorization, and business rules.

### Deployment requirements

- **HTTPS required:** WebCrypto requires `https://` in production (`http://localhost` and `http://127.0.0.1` work for local dev).
- **Multi-worker scaling & atomic shared stores:** Share one `PROXYSNARE_SECRET` across all workers so every worker derives identical script hashes and public keys. Either use sticky sessions on your load balancer or pass an async `store` adapter (such as Redis) implementing `get`, `set`, at least one atomic primitive (`compareAndSet` or `setIfNotExists`, optionally alongside `setIfNewer`), **and** a stalled-operation recovery path (`reset()` or `supportsAbortSignal: true`). Multi-worker stores missing `compareAndSet`/`setIfNotExists` throw synchronously at middleware initialization unless `singleWorkerStore: true` is explicitly configured for single-process deployments (and every `options.store` throws at initialization if neither `reset()` nor `supportsAbortSignal: true` is provided).
- **Express body parsers:** Mount `createProxySnareMiddleware()` either before `express.json()` / `express.urlencoded()` / `express.raw()` / `multer` (ProxySnare restores the request stream cleanly) or after `express.json({ verify: ps.captureRawBody })`.
- **Serialized requests:** `guard.js` queues protected requests per tab so rotating canary tokens never collide. Keep long-lived streaming endpoints (SSE) outside `protectedPaths`.
- **Direct middleware note:** Unlike the standalone reverse proxy (`protect` / `createUnifiedShield`), direct Express middleware does not rewrite HTML responses. Add `<script src="/__proxysnare/guard.js"></script>` (or `unified.headTags()`) to your HTML templates.
