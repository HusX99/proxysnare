"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const http = require("node:http");

const {
  createProxySnareEngine,
  createProxySnareServer,
} = require("../src/index.js");

const {
  CHROME_UA,
  makeBrowserHeaders,
} = require("./helpers.js");

test("1. Legitimate browser sequence passes with score=0 and rotates honey-canary every request", () => {
  const engine = createProxySnareEngine({ mode: "strict", protectedPaths: ["/api"] });
  const sess = engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });

  let canary = sess.canary;
  for (let seq = 1; seq <= 3; seq++) {
    const body = JSON.stringify({ step: seq, amount: 100 });
    const ts = Date.now();
    const nonce = crypto.randomBytes(12).toString("hex");
    const proof = engine.signRequest({
      sessionKeyHex: sess.sessionKeyHex,
      method: "POST",
      pathWithQuery: "/api/checkout",
      body,
      seq,
      ts,
      nonce,
      canary,
    });
    const r = engine.inspectRequest({
      method: "POST",
      url: "/api/checkout",
      body,
      headers: makeBrowserHeaders({
        "x-ps-session": sess.sessionId,
        "x-ps-seq": String(seq),
        "x-ps-ts": String(ts),
        "x-ps-nonce": nonce,
        "x-ps-canary": canary,
        "x-ps-proof": proof,
      }),
    });
    assert.equal(r.ok, true);
    assert.equal(r.blocked, false);
    assert.equal(r.score, 0);
    assert.ok(r.nextCanary && r.nextCanary !== canary);
    canary = r.nextCanary;
  }
});

test("2. Caido / Burp Repeater exact replay, body edit, intercept hold, IP theft, stale canary & balanced strip are blocked", () => {
  const engine = createProxySnareEngine({ mode: "strict", freshnessMs: 5000, protectedPaths: ["/api"] });
  const sess = engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
  const body = JSON.stringify({ amount: 10 });
  const ts = Date.now();
  const nonce = crypto.randomBytes(12).toString("hex");
  const proof = engine.signRequest({
    sessionKeyHex: sess.sessionKeyHex,
    method: "POST",
    pathWithQuery: "/api/pay",
    body,
    seq: 1,
    ts,
    nonce,
    canary: sess.canary,
  });
  const headers = makeBrowserHeaders({
    "x-ps-session": sess.sessionId,
    "x-ps-seq": "1",
    "x-ps-ts": String(ts),
    "x-ps-nonce": nonce,
    "x-ps-canary": sess.canary,
    "x-ps-proof": proof,
  });

  const r1 = engine.inspectRequest({ method: "POST", url: "/api/pay", body, headers });
  assert.equal(r1.ok, true);

  // Attack A: Exact Replay -> REPEATER_NONCE_REPLAYED + SEQ + STALE_CANARY
  const rReplay = engine.inspectRequest({ method: "POST", url: "/api/pay", body, headers });
  assert.equal(rReplay.blocked, true);
  assert.ok(rReplay.reasons.some((x) => x.code === "REPEATER_NONCE_REPLAYED"));
  assert.ok(rReplay.reasons.some((x) => x.code === "REPEATER_STALE_CANARY"));

  // Attack B: Edit 1 byte in Repeater (amount: 10 -> 999999) with fresh nonce/seq
  const rTamper = engine.inspectRequest({
    method: "POST",
    url: "/api/pay",
    body: JSON.stringify({ amount: 999999 }),
    headers: {
      ...headers,
      "x-ps-seq": "2",
      "x-ps-nonce": crypto.randomBytes(12).toString("hex"),
      "x-ps-canary": r1.nextCanary,
    },
  });
  assert.equal(rTamper.blocked, true);
  assert.ok(rTamper.reasons.some((x) => x.code === "REPEATER_BODY_OR_PATH_TAMPERED"));

  // Attack C: Request paused in Intercept past freshnessMs
  const oldTs = Date.now() - 12_000;
  const holdNonce = crypto.randomBytes(12).toString("hex");
  const holdProof = engine.signRequest({
    sessionKeyHex: sess.sessionKeyHex,
    method: "POST",
    pathWithQuery: "/api/pay",
    body,
    seq: 2,
    ts: oldTs,
    nonce: holdNonce,
    canary: r1.nextCanary,
  });
  const rHold = engine.inspectRequest({
    method: "POST",
    url: "/api/pay",
    body,
    headers: makeBrowserHeaders({
      "x-ps-session": sess.sessionId,
      "x-ps-seq": "2",
      "x-ps-ts": String(oldTs),
      "x-ps-nonce": holdNonce,
      "x-ps-canary": r1.nextCanary,
      "x-ps-proof": holdProof,
    }),
  });
  assert.equal(rHold.blocked, true);
  assert.ok(rHold.reasons.some((x) => x.code === "INTERCEPT_HOLD_OR_STALE_REPLAY"));

  // Attack D: Session stolen to another IP
  const ipNonce = crypto.randomBytes(12).toString("hex");
  const ipTs = Date.now();
  const ipProof = engine.signRequest({
    sessionKeyHex: sess.sessionKeyHex,
    method: "POST",
    pathWithQuery: "/api/pay",
    body,
    seq: 2,
    ts: ipTs,
    nonce: ipNonce,
    canary: r1.nextCanary,
  });
  const rIpTheft = engine.inspectRequest({
    method: "POST",
    url: "/api/pay",
    body,
    ip: "198.51.100.88",
    headers: makeBrowserHeaders({
      "x-ps-session": sess.sessionId,
      "x-ps-seq": "2",
      "x-ps-ts": String(ipTs),
      "x-ps-nonce": ipNonce,
      "x-ps-canary": r1.nextCanary,
      "x-ps-proof": ipProof,
    }),
  });
  assert.equal(rIpTheft.blocked, true);
  assert.ok(rIpTheft.reasons.some((x) => x.code === "REPEATER_IP_SESSION_MISMATCH"));

  // Attack E: Balanced mode stripping X-PS-* headers MUST still block
  const bal = createProxySnareEngine({ mode: "balanced", protectedPaths: ["/api"] });
  const rBalStrip = bal.inspectRequest({
    method: "POST",
    url: "/api/pay",
    body,
    headers: makeBrowserHeaders(),
  });
  assert.equal(rBalStrip.blocked, true);
  assert.ok(rBalStrip.reasons.some((x) => x.code === "REPEATER_PROOF_MISSING"));
});

test("3. Proxy leakage headers, path traversal/desync bypasses, rightmost XFF, strict CORS preflight, and CL+TE smuggling", () => {
  const engine = createProxySnareEngine({ mode: "strict", protectedPaths: ["/api/"], trustProxy: "127.0.0.1" });

  const rProxy = engine.inspectRequest({
    method: "GET",
    url: "/public",
    headers: {
      "user-agent": CHROME_UA,
      "proxy-connection": "keep-alive",
      connection: "close",
    },
  });
  assert.equal(rProxy.blocked, true);
  assert.ok(rProxy.reasons.some((x) => x.code === "PROXY_HEADER_LEAK"));
  assert.ok(rProxy.reasons.some((x) => x.code === "FETCH_METADATA_MISSING"));
  assert.ok(rProxy.reasons.some((x) => x.code === "REPEATER_CONNECTION_CLOSE"));

  // Unprotected plain LAN HTTP GET / without Sec-Fetch-* must NOT false-positive
  const rPlainPublic = engine.inspectRequest({
    method: "GET",
    url: "/",
    headers: { "user-agent": CHROME_UA },
  });
  assert.equal(rPlainPublic.blocked, false);

  // Path normalization defeats case, percent-encoding, double-slash, traversal, %2e%2e, %00, backslash authority, trailing slash
  for (const bypassUrl of [
    "/api",
    "/API/transfer",
    "/%61pi/transfer",
    "//api/transfer",
    "/public/../api/transfer",
    "/api;v=1/transfer",
    "http://victim.example/api/transfer",
    "http://127.0.0.1\\api\\secret",
    "/api/%2e%2e/secret",
    "/api/secret/../../public",
    "/api%00/secret",
  ]) {
    const r = engine.inspectRequest({ method: "POST", url: bypassUrl, headers: makeBrowserHeaders(), body: "{}" });
    assert.equal(r.blocked, true, `Path bypass should be blocked: ${bypassUrl}`);
    assert.ok(r.reasons.some((x) => x.code === "REPEATER_PROOF_MISSING"));
  }

  // X-Original-URL targeting protected route on unprotected path must be blocked!
  const rOverride = engine.inspectRequest({
    method: "POST",
    url: "/public",
    headers: makeBrowserHeaders({ "x-original-url": "/api/secret" }),
    body: "{}",
  });
  assert.equal(rOverride.blocked, true);
  assert.ok(rOverride.reasons.some((x) => x.code === "PROXY_PATH_OVERRIDE_HEADER"));

  // Legitimate cross-origin CORS preflight OPTIONS passes cleanly; same-origin or bogus OPTIONS is BLOCKED!
  const rOpts = engine.inspectRequest({
    method: "OPTIONS",
    url: "/api/transfer",
    headers: {
      "user-agent": CHROME_UA,
      host: "api.victim.example",
      origin: "https://app.example",
      "access-control-request-method": "POST",
      "sec-fetch-mode": "cors",
    },
  });
  assert.equal(rOpts.blocked, false);

  const rSameOrigOpts = engine.inspectRequest({
    method: "OPTIONS",
    url: "/api/transfer",
    headers: {
      "user-agent": CHROME_UA,
      host: "api.victim.example",
      origin: "https://api.victim.example",
      "access-control-request-method": "POST",
      "sec-fetch-mode": "cors",
    },
  });
  assert.equal(rSameOrigOpts.blocked, true);

  const rBadOpts = engine.inspectRequest({
    method: "OPTIONS",
    url: "/api/transfer",
    headers: { "access-control-request-method": "POST" },
  });
  assert.equal(rBadOpts.blocked, true);

  // Rightmost untrusted X-Forwarded-For extraction (defeats leftmost spoofing)
  const ip = engine.extractClientIp({
    socket: { remoteAddress: "::ffff:127.0.0.1" },
    headers: { "x-forwarded-for": "1.2.3.4, 198.51.100.7, 127.0.0.1" },
  });
  assert.equal(ip, "198.51.100.7");

  const rSmug = engine.inspectRequest({
    method: "POST",
    url: "/public",
    headers: { "content-length": "5", "transfer-encoding": "chunked" },
  });
  assert.equal(rSmug.blocked, true);
  assert.ok(rSmug.reasons.some((x) => x.code === "CL_TE_SMUGGLING"));
});

test("4. Monitor mode logs & scores Repeater traffic without blocking", () => {
  const seen = [];
  const engine = createProxySnareEngine({
    mode: "monitor",
    protectedPaths: ["/api"],
    onDetect: (ev) => seen.push(ev),
  });
  const r = engine.inspectRequest({
    method: "POST",
    url: "/api/login",
    body: '{"u":"admin"}',
    headers: { "user-agent": "curl/8.5.0" },
  });
  assert.equal(r.ok, true);
  assert.equal(r.blocked, false);
  assert.ok(r.score >= 8);
  assert.equal(seen.length, 1);
});

test("8. Security regressions: ['*'] wildcard, '|' injection, #/%ff/%2e%2e/%00 bypasses, IPv6 CIDR, Connection strip, capacity 503", async () => {
  const starEngine = createProxySnareEngine({ mode: "strict", protectedPaths: ["*"] });
  assert.equal(starEngine.isPathProtected("/anything/here"), true);
  assert.equal(starEngine.isPathProtected("/"), true);

  const apiEngine = createProxySnareEngine({ mode: "strict", protectedPaths: ["/api"] });
  for (const bypass of [
    "/%61pi/%ff/secret",
    "/%ff%2f../api/secret",
    "/%61%70%69%3b%ff",
    "/api%3F",
    "/api%3Ffoo=1",
    "/api#public",
    "/api#/../../public",
    "/api%23/../../public",
    "/x#/../api/secret",
    "http://example.com/public#/../../api/secret",
    "/api/%2e%2e/secret",
    "/api%00/secret",
    "/api./secret",
    "/api%20/secret",
    "http://127.0.0.1\\api\\secret",
  ]) {
    assert.equal(apiEngine.isPathProtected(bypass), true, `Must protect bypass path: ${bypass}`);
  }

  const badCidrEngine = createProxySnareEngine({ mode: "strict", trustProxy: ["10.0.0.1/", "::1/128"] });
  assert.equal(badCidrEngine.trustedProxies.has("203.0.113.99"), false);
  assert.equal(badCidrEngine.trustedProxies.has("::1"), true);
  assert.equal(
    badCidrEngine.extractClientIp({ socket: { remoteAddress: "::1" }, headers: { "x-forwarded-for": "203.0.113.42" } }),
    "203.0.113.42"
  );

  const sess = apiEngine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
  const rInj = apiEngine.inspectRequest({
    method: "POST",
    url: "/api/pay",
    body: "{}",
    headers: makeBrowserHeaders({
      "x-ps-session": sess.sessionId,
      "x-ps-seq": "1",
      "x-ps-ts": String(Date.now()),
      "x-ps-nonce": "abc|def12345",
      "x-ps-canary": sess.canary,
      "x-ps-proof": "a".repeat(64),
    }),
  });
  assert.equal(rInj.blocked, true);
  assert.ok(rInj.reasons.some((x) => x.code === "REPEATER_BODY_OR_PATH_TAMPERED"));

  const v6Engine = createProxySnareEngine({
    mode: "strict",
    trustProxy: ["2001:db8:abcd::/48"],
    protectedPaths: ["/api"],
  });
  const realClient = v6Engine.extractClientIp({
    socket: { remoteAddress: "2001:db8:abcd:0012::5" },
    headers: { "x-forwarded-for": "198.51.100.55, 2001:db8:abcd::9" },
  });
  assert.equal(realClient, "198.51.100.55");

  const capEngine = createProxySnareEngine({ mode: "strict", maxSessions: 2 });
  assert.ok(capEngine.issueSession({ ip: "127.0.0.1" }));
  assert.ok(capEngine.issueSession({ ip: "127.0.0.2" }));
  assert.equal(capEngine.issueSession({ ip: "127.0.0.3" }), null);

  let seenAuth = null;
  let seenXff = null;
  let seenUrl = null;
  const backend = http.createServer((req, res) => {
    seenAuth = req.headers.authorization || null;
    seenXff = req.headers["x-forwarded-for"] || null;
    seenUrl = req.url;
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end('{"ok":true}');
  });
  await new Promise((r) => backend.listen(0, "127.0.0.1", r));
  const shield = createProxySnareServer({
    target: `http://127.0.0.1:${backend.address().port}`,
    mode: "strict",
    protectedPaths: ["/api"],
  });
  const baseUrl = await shield.listen(0, "127.0.0.1");
  try {
    const spaceRes = await fetch(`${baseUrl}/public/my%20doc.pdf?q=hello%20world`, { headers: { "User-Agent": CHROME_UA } });
    assert.equal(spaceRes.status, 200);
    assert.equal(seenUrl, "/public/my%20doc.pdf?q=hello%20world");

    const rawAbs = await new Promise((resolve, reject) => {
      const req = http.request(
        { host: "127.0.0.1", port: shield.server.address().port, method: "GET", path: "http://example.com?x=/api/secret", headers: { "User-Agent": CHROME_UA } },
        (r) => { r.resume(); r.on("end", () => resolve(r.statusCode)); }
      );
      req.on("error", reject);
      req.end();
    });
    assert.equal(rawAbs, 200);
    assert.equal(seenUrl, "/?x=/api/secret");

    const resStatus = await new Promise((resolve, reject) => {
      const req = http.request(
        {
          host: "127.0.0.1",
          port: shield.server.address().port,
          method: "GET",
          path: "/public",
          headers: {
            "User-Agent": CHROME_UA,
            Authorization: "Bearer keep-me",
            Connection: "keep-alive, authorization, x-forwarded-for",
          },
        },
        (r) => { r.resume(); r.on("end", () => resolve(r.statusCode)); }
      );
      req.on("error", reject);
      req.end();
    });
    assert.equal(resStatus, 200);
    assert.equal(seenAuth, "Bearer keep-me");
    assert.ok(seenXff && seenXff.includes("127.0.0.1"));
  } finally {
    await shield.close();
    await new Promise((r) => backend.close(r));
  }
});
