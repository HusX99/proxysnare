# ProxySnare Express, Unified & Polymorphic Reference

## Express Middleware With `captureRawBody`

```javascript
const express = require("express");
const { createProxySnareMiddleware } = require("proxysnare/middleware");

const ps = createProxySnareMiddleware({
  mode: "balanced",
  hardness: "hardened",
  protectedPaths: ["/api"],
  trustProxy: ["127.0.0.1", "10.0.0.0/8"],
  secret: process.env.PROXYSNARE_SECRET,
  stealthMode: true,
  exposeDebugHeaders: false,
});

const app = express();
app.use(express.json({ verify: ps.captureRawBody }));
app.use(ps);
```

## Unified ProxySnare + VeilBreak Shield (`proxysnare/unified`)

- Install `veilbreak` alongside `proxysnare` and use `createUnifiedShield` (reverse proxy) or `createUnifiedMiddleware` (Express/Node HTTP, injecting `uni.headTags()` into `<head>`) to combine VeilBreak's 20 cross-engine browser checks (21-bit `DEFINED_FLAG_MASK = 0x1fffff`, `VB_HS_V4`) with ProxySnare's `PS_ECDH_V2` per-request HMAC proofs in one handshake.
- If running `proxysnare protect` and `veilbreak protect` as two separate CLI daemons instead of `proxysnare/unified`, always pass distinct `--ban-file` paths.

## Blind Server-Side Telemetry (`proxysnare/polymorphic`) & Scaling

- Keep every pass/fail rule, GPU check, and ban ledger strictly server-side (`evaluateBlindTelemetry`), override `requireHumanKinematics: false` for silent public boot, and verify clean strike/tier state before granting cross-route zero-PoW continuity.
- Across multiple Node.js workers or containers, use sticky sessions or pass a shared `store` adapter (such as Redis) so single-use nonces, rotating canaries, and bans remain consistent across instances.
