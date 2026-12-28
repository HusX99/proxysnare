---
name: proxysnare-protect
description: >-
  Deployment playbook for ProxySnare reverse proxy (proxysnare protect),
  Express/Node HTTP middleware (proxysnare/middleware), SRI bundle/snippet
  emission, unified ProxySnare + VeilBreak shields (proxysnare/unified), and
  blind server telemetry (proxysnare/polymorphic). Use when protecting HTTP APIs
  against Burp/Caido Repeater, curl replay, and body tampering in production.
compatibility: Requires Node.js 20+ (zero external runtime dependencies; install optional veilbreak peer for proxysnare/unified).
license: Apache-2.0
---

# ProxySnare Production Deployment & Unified Shield

Bind every protected browser API call to a non-extractable WebCrypto ECDH P-256 session (`PS_ECDH_V2`), single-use `PS2|` HMAC proof, and rotating honey-canary while keeping human browsing silent and zero-FP.

## Verified Commands

Every command and flag below matches live `proxysnare --help` output:

```bash
# Protect an upstream HTTP server (load a stable persisted secret via env or --secret-file, never argv)
PROXYSNARE_SECRET="${PROXYSNARE_SECRET:?Export a stable >= 32-byte secret first}" \
proxysnare protect \
  --target "http://127.0.0.1:3000" \
  --port "8080" \
  --mode "balanced" \
  --hardness "hardened" \
  --paths "/api,/auth,/checkout" \
  --trust-proxy "127.0.0.1,10.0.0.0/8" \
  --ban-file "/var/lib/proxysnare/proxysnare-bans.json" \
  --stealth \
  --no-debug-headers

# Emit standalone or unified (ProxySnare + VeilBreak) guard bundle + SRI (supply PROXYSNARE_SECRET or --secret-file to pin the server ECDSA public key)
proxysnare bundle --mode "strict" --paths "/api" --sri --out "./proxysnare-guard.js"
proxysnare bundle --unified --mode "strict" --paths "/api" --sri --out "./shield-bundle.js"

# Print pasteable HTML script tag with Subresource Integrity
proxysnare snippet --mode "balanced" --paths "/api" --sri
```

## Express Middleware & Unified Note

Direct middleware does **not** auto-inject HTML:
- For `createProxySnareMiddleware` (`"proxysnare/middleware"`), add `<script src="/__proxysnare/guard.js"></script>` to HTML templates and mount before body parsers (or wire `express.json({ verify: ps.captureRawBody })`).
- For `createUnifiedMiddleware` (`"proxysnare/unified"`), render `uni.headTags()` into `<head>` so SRI plus `data-require-vb="true" data-unified-bundle="true"` are included.

## Non-Negotiable Production Guardrails

- **Stable secrets off argv**: Provision a stable persisted `PROXYSNARE_SECRET` (`>= 16` bytes; 32-byte random hex recommended) via environment variable or `--secret-file` (never CLI argv) so sessions survive restarts and multi-worker instances stay synchronized.
- **Explicit proxy trust**: Pass explicit IP/CIDR allowlists to `--trust-proxy` behind Nginx, Caddy, Cloudflare, or ALB — never wildcard trust.
- **Silent human UX**: Never gate page loads with blocking cursor/tap modals; use `balanced` mode on public mobile/social-webview apps and reserve `paranoid` for targeted high-risk writes.
- **Separate ban files & no debug headers**: Keep `--ban-file` distinct per daemon (never share one file with `veilbreak`) and always set `--no-debug-headers` in production.
- **Honest security boundary**: Requires HTTPS in production (WebCrypto) and protects browser `fetch()` / async XHR routes — keep webhooks, SSE streams, and non-browser API clients outside `--paths`. Stops replay, tampering, and proxy holds rather than high-volume unique-request floods; always pair with server-side auth and HTTP `429` rate limiting.

See [references/deployment-and-unified.md](references/deployment-and-unified.md) for Express `captureRawBody`, `proxysnare/unified`, `proxysnare/polymorphic`, and Redis multi-worker store wiring.
