# Beginner's Guide

[Back to README](../README.md) | [Architecture & Threat Model](./architecture-and-threat-model.md) | [Packaging Guide](./PACKAGING.md)

You do not need to rewrite your backend to stop `curl`, Caido Repeater, Burp Suite Repeater, or request tampering.

## 1. Try the built-in demo

```bash
node bin/proxysnare.js demo --port 8088 --mode strict
```

1. Open `http://127.0.0.1:8088` in Chrome, Firefox, or Safari.
2. Click **Send Signed POST /api/transfer**. The browser guard signs the request automatically and gets `200 OK` (`X-ProxySnare-Score: 0`).
3. Capture that exact request in Caido or Burp Suite, send it to Repeater, and replay it. ProxySnare blocks it with `403`.
4. Run `curl -X POST http://127.0.0.1:8088/api/transfer -d '{"amount":10}'`. ProxySnare blocks it with `403`.

## 2. Protect your app using plain English

Use `explain` to preview the exact command without starting a server, then switch to `ask` when you want to run it:

```bash
# Preview only (no side effects)
node bin/proxysnare.js explain "block caido/burp repeater on http://localhost:3000 on port 8080"

# Protect your app in strict mode
node bin/proxysnare.js ask "block caido/burp repeater on http://localhost:3000 on port 8080"

# Watch and score traffic without blocking (safe first rollout)
node bin/proxysnare.js ask "watch for burp repeater without blocking on http://localhost:3000 on port 8080"

# Protect behind Nginx, Caddy, or a cloud load balancer
node bin/proxysnare.js ask "block caido repeater on http://localhost:3000 on port 8080 behind nginx"
```

When run as a standalone reverse proxy (`protect`), ProxySnare injects `<script src="/__proxysnare/guard.js"></script>` into HTML pages (including compressed HTML) so existing `fetch()` and async `XMLHttpRequest` calls are signed automatically, including concurrent `Promise.all` calls, same-origin redirects, and `FormData` uploads.

> **Using a Python backend?** Leave your FastAPI, Flask, or Django app unchanged and run the standalone reverse proxy in front of it: `proxysnare protect --target http://127.0.0.1:8000 --port 8080 --mode balanced --paths /api`.

## 3. Safe production rollout checklist

1. **Use HTTPS in production:** Browser WebCrypto (`crypto.subtle`) only runs on `https://` (or `localhost` / `127.0.0.1` for local testing).
2. **Start in `monitor` mode:** Check `onDetect` logs to confirm normal browser traffic passes with `score = 0` before switching to `balanced` or `strict`.
3. **Keep server-to-server webhooks out of `--paths`:** Only list browser-called API routes (such as `/api/checkout,/api/account`). Leave Stripe webhooks, mobile native APIs, and long-lived streaming endpoints (SSE) outside `protectedPaths`.
4. **Set a persistent secret and hide debug headers:** Supply `PROXYSNARE_SECRET` (or `--secret-file`) and pass `--no-debug-headers` (`exposeDebugHeaders: false`) in production.
5. **Pair with a rate limiter:** ProxySnare blocks replays, edits, and `curl`, not floods of unique requests. Keep a normal API rate limiter enabled.
6. **Configure `--trust-proxy` behind Nginx/Caddy/Cloudflare:** Pass your proxy IP or IP range (CIDR), for example `--trust-proxy 127.0.0.1,10.0.0.0/8`, so client IPs resolve properly and upstream proxy headers are not penalized.

## 4. Running tests and benchmarks

```bash
# Clone the sibling VeilBreak repo for unified ProxySnare + VeilBreak tests
git clone https://github.com/HusX99/veilbreak.git ../veilbreak

# Run the zero-dependency Node.js test suite
npm test

# Reproduce the 8-defense local HTTP benchmark (updates benchmarks/results.json)
node benchmarks/run_unbiased_benchmark.js
```
