"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const http = require("node:http");
const zlib = require("node:zlib");

const {
  resolvePreset,
  createProxySnareEngine,
  createProxySnareMiddleware,
  createProxySnareServer,
  createUnifiedMiddleware,
  createUnifiedShield,
  buildBrowserGuardScript,
  computeGuardIntegrity,
  compileNaturalLanguage,
  solvePowChallenge,
} = require("../src/index.js");

const {
  vm,
  CHROME_UA,
  makeBrowserHeaders,
  performBrowserEcdhHandshake,
} = require("./helpers.js");

test("5. PS_ECDH_V2 Reverse-Proxy Shield blocks curl & Caido Repeater, emits X-PS-Rehandshake even with debug headers off, and handles gzip/HEAD/Express", async () => {
  const backend = http.createServer((req, res) => {
    if (req.url === "/api/secret" && req.method === "POST") {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, received: body }));
      });
      return;
    }
    const html = "<!doctype html><html><head><title>App</title></head><body>Hello</body></html>";
    if (req.url === "/gzip") {
      const gz = zlib.gzipSync(Buffer.from(html, "utf8"));
      res.writeHead(200, { "Content-Type": "text/html", "Content-Encoding": "gzip", "Content-Length": gz.length });
      res.end(gz);
      return;
    }
    if (req.method === "HEAD") {
      res.writeHead(200, { "Content-Type": "text/html", "Content-Length": Buffer.byteLength(html) });
      res.end();
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end(html);
  });
  await new Promise((r) => backend.listen(0, "127.0.0.1", r));
  const bPort = backend.address().port;

  const shield = createProxySnareServer({
    target: `http://127.0.0.1:${bPort}`,
    mode: "strict",
    protectedPaths: ["/api"],
    exposeDebugHeaders: false,
  });
  const baseUrl = await shield.listen(0, "127.0.0.1");
  try {
    const htmlResp = await new Promise((resolve, reject) => {
      const r = http.request(
        {
          host: "127.0.0.1",
          port: shield.server.address().port,
          method: "GET",
          path: "/",
          headers: makeBrowserHeaders({
            accept: "text/html,application/xhtml+xml,*/*;q=0.8",
            "sec-fetch-mode": "navigate",
            "sec-fetch-dest": "document",
            "sec-fetch-site": "none",
          }),
        },
        (resp) => {
          let body = "";
          resp.on("data", (c) => (body += c));
          resp.on("end", () => resolve({ status: resp.statusCode, text: async () => body }));
        }
      );
      r.on("error", reject);
      r.end();
    });
    assert.equal(htmlResp.status, 200);
    const htmlBody = await htmlResp.text();
    assert.ok(htmlBody.includes(`src="/__proxysnare/guard.js?v=${shield.guardVersion}"`));
    assert.ok(htmlBody.includes(`integrity="${shield.guardSri}"`), "injected guard.js tag must include sha384 SRI");
    assert.ok(htmlBody.includes('data-ps-boot="'), "HTML tag must deliver per-request boot token via data-ps-boot");

    const gzResp = await fetch(`${baseUrl}/gzip`, { headers: makeBrowserHeaders() });
    assert.equal(gzResp.status, 200);
    const gzBody = await gzResp.text();
    assert.ok(gzBody.includes(`src="/__proxysnare/guard.js?v=${shield.guardVersion}"`));
    assert.ok(gzBody.includes(`integrity="${shield.guardSri}"`));

    const headResp = await fetch(`${baseUrl}/`, { method: "HEAD", headers: makeBrowserHeaders() });
    assert.equal(headResp.status, 200);
    assert.equal((await headResp.text()).length, 0);

    // Raw curl / CLI UA blocked on /boot AND /handshake!
    const curlBoot = await fetch(`${baseUrl}/__proxysnare/boot`, {
      headers: { "User-Agent": "curl/8.5.0" },
    });
    assert.equal(curlBoot.status, 403);

    const curlHs = await fetch(`${baseUrl}/__proxysnare/handshake`, {
      method: "POST",
      headers: { "User-Agent": "curl/8.5.0", "Content-Type": "application/json" },
      body: "{}",
    });
    assert.equal(curlHs.status, 403);

    // Spoofed Chrome UA without Sec-Fetch-* blocked on /boot AND /handshake!
    const spoofBoot = await fetch(`${baseUrl}/__proxysnare/boot`, {
      headers: { "User-Agent": CHROME_UA },
    });
    assert.equal(spoofBoot.status, 403);

    // Cross-site handshake rejected
    const csrfHs = await fetch(`${baseUrl}/__proxysnare/handshake`, {
      method: "POST",
      headers: makeBrowserHeaders({ "sec-fetch-site": "cross-site", "content-type": "application/json" }),
      body: "{}",
    });
    assert.equal(csrfHs.status, 403);

    // Direct handshake without bootToken / ECDH key rejected
    const noBootHs = await fetch(`${baseUrl}/__proxysnare/handshake`, {
      method: "POST",
      headers: makeBrowserHeaders({ "Content-Type": "application/json" }),
      body: "{}",
    });
    assert.equal(noBootHs.status, 403);

    // Full WebCrypto PS_ECDH_V2 handshake succeeds with ZERO plaintext sessionKeyHex on wire!
    const { hs, boot, powNonce, clientPubB64, sessionKeyHex } = await performBrowserEcdhHandshake(baseUrl);

    // Replaying the exact same bootToken in Caido Repeater MUST fail 403!
    const replayHs = await fetch(`${baseUrl}/__proxysnare/handshake`, {
      method: "POST",
      headers: makeBrowserHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        protocol: "PS_ECDH_V2",
        clientPubB64,
        bootToken: boot.bootToken,
        powNonce,
      }),
    });
    assert.equal(replayHs.status, 403);

    // Legitimate signed POST using ECDH-derived key succeeds!
    const body = '{"x":42}';
    const ts = Date.now();
    const nonce = crypto.randomBytes(12).toString("hex");
    const proof = shield.engine.signRequest({
      sessionKeyHex,
      method: "POST",
      pathWithQuery: "/api/secret",
      body,
      seq: 1,
      ts,
      nonce,
      canary: hs.canary,
    });
    const okResp = await fetch(`${baseUrl}/api/secret`, {
      method: "POST",
      headers: makeBrowserHeaders({
        "Content-Type": "application/json",
        "X-PS-Session": hs.sessionId,
        "X-PS-Seq": "1",
        "X-PS-Ts": String(ts),
        "X-PS-Nonce": nonce,
        "X-PS-Canary": hs.canary,
        "X-PS-Proof": proof,
      }),
      body,
    });
    assert.equal(okResp.status, 200);
    assert.ok(okResp.headers.get("x-ps-next-canary"));
    assert.equal((await okResp.json()).received, body);

    // Replaying exact same signed request -> 403
    const repResp = await fetch(`${baseUrl}/api/secret`, {
      method: "POST",
      headers: makeBrowserHeaders({
        "Content-Type": "application/json",
        "X-PS-Session": hs.sessionId,
        "X-PS-Seq": "1",
        "X-PS-Ts": String(ts),
        "X-PS-Nonce": nonce,
        "X-PS-Canary": hs.canary,
        "X-PS-Proof": proof,
      }),
      body,
    });
    assert.equal(repResp.status, 403);
    assert.equal(repResp.headers.get("x-ps-rehandshake"), null);

    // Unknown/expired session MUST emit X-PS-Rehandshake: 1 even when exposeDebugHeaders is FALSE!
    const expResp = await fetch(`${baseUrl}/api/secret`, {
      method: "POST",
      headers: makeBrowserHeaders({
        "Content-Type": "application/json",
        "X-PS-Session": "deadbeefdeadbeefdeadbeefdeadbeef",
        "X-PS-Seq": "1",
        "X-PS-Ts": String(ts),
        "X-PS-Nonce": nonce,
        "X-PS-Canary": hs.canary,
        "X-PS-Proof": proof,
      }),
      body,
    });
    assert.equal(expResp.status, 403);
    assert.equal(expResp.headers.get("x-ps-rehandshake"), "1");
    assert.equal((await expResp.json()).reasons, undefined, "debug reasons remain hidden");
  } finally {
    await shield.close();
    await new Promise((r) => backend.close(r));
  }

  // Express-style pre-parsed body on /handshake works without hanging!
  const mw = createProxySnareMiddleware({ mode: "strict", protectedPaths: ["/api"] });
  const expressSim = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", async () => {
      req.rawBody = Buffer.concat(chunks);
      req._body = true;
      await mw(req, res, () => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end('{"ok":true}');
      });
    });
  });
  await new Promise((r) => expressSim.listen(0, "127.0.0.1", r));
  try {
    const port = expressSim.address().port;
    const { hs } = await performBrowserEcdhHandshake(`http://127.0.0.1:${port}`);
    assert.ok(hs.sessionId);
  } finally {
    await new Promise((r) => expressSim.close(r));
  }
});

test("9. Loop B hardening: /guard.js boot rate-limit, trustProxy Connection:close, ['*'] HTML-only probe, trailing slash, monitor rehandshake, OPTIONS, Express body & NL", async () => {
  // 1) /guard.js per-IP rate limiting gates legacy inline boot-token stamping (sri: false) while default sri: true serves static SRI-pinned bundle!
  const rlMw = createProxySnareMiddleware({ mode: "strict", maxHandshakesPerMin: 2, sri: false });
  function fetchGuardJs(mwInst, headers) {
    return new Promise((resolve) => {
      let status = 200;
      mwInst(
        { method: "GET", url: "/__proxysnare/guard.js", socket: { remoteAddress: "127.0.0.1" }, headers },
        {
          headersSent: false,
          writableEnded: false,
          setHeader() {},
          writeHead(code) { status = code; this.headersSent = true; },
          end(body) { this.writableEnded = true; resolve({ status, body: String(body) }); },
        }
      );
    });
  }
  const scriptHdrs = makeBrowserHeaders({ "sec-fetch-dest": "script", "sec-fetch-mode": "no-cors" });
  const g1 = await fetchGuardJs(rlMw, scriptHdrs);
  const g2 = await fetchGuardJs(rlMw, scriptHdrs);
  const g3 = await fetchGuardJs(rlMw, scriptHdrs);
  assert.equal(g1.status, 200);
  assert.equal(g2.status, 200);
  assert.equal(g3.status, 200);
  assert.ok(g1.body.includes('"bootToken":"'), "first /guard.js stamps initialBoot");
  assert.ok(g2.body.includes('"bootToken":"'), "second /guard.js stamps initialBoot");
  assert.ok(!g3.body.includes('"bootToken":"'), "third /guard.js skips boot-token mint once rate-limited");

  // 2) Nginx trustProxy + Connection: close, trailing-slash preservation, ['*'] HTML-only probe, monitor X-PS-Rehandshake, OPTIONS
  let lastSeenUrl = null;
  let lastSeenMethod = null;
  const detectEvents = [];
  const backend = http.createServer((req, res) => {
    lastSeenUrl = req.url;
    lastSeenMethod = req.method;
    if (req.url === "/" || req.url === "/docs/") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end("<html><head></head><body><h1>Home</h1></body></html>");
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ secret: "top-secret", path: req.url, method: req.method }));
  });
  await new Promise((r) => backend.listen(0, "127.0.0.1", r));

  try {
  // Server A: protectedPaths: ["*"] with trustProxy: ["127.0.0.1"]
  const starShield = createProxySnareServer({
    target: `http://127.0.0.1:${backend.address().port}`,
    mode: "strict",
    protectedPaths: ["*"],
    trustProxy: ["127.0.0.1"],
    onDetect: (ev) => detectEvents.push(ev),
  });
  const starUrl = await starShield.listen(0, "127.0.0.1");
  try {
    // HTML root navigation succeeds & injects guard script (raw http.request so undici fetch doesn't overwrite sec-fetch-mode: navigate -> cors)
    const rawGet = (reqPath, headers) =>
      new Promise((resolve, reject) => {
        const req = http.request(
          { host: "127.0.0.1", port: starShield.server.address().port, method: "GET", path: reqPath, headers },
          (r) => {
            let data = "";
            r.on("data", (c) => (data += c));
            r.on("end", () => resolve({ status: r.statusCode, body: data, headers: r.headers }));
          }
        );
        req.on("error", reject);
        req.end();
      });
    const navHdrs = makeBrowserHeaders({
      accept: "text/html,application/xhtml+xml",
      "sec-fetch-mode": "navigate",
      "sec-fetch-dest": "document",
      "sec-fetch-site": "none",
      "x-forwarded-for": "203.0.113.10",
    });
    const htmlRes = await rawGet("/", navHdrs);
    assert.equal(htmlRes.status, 200);
    assert.ok(htmlRes.body.includes("/__proxysnare/guard.js"), "injects guard script on HTML root");

    // Trailing slash preserved on forwarded path
    const docsRes = await rawGet("/docs/", navHdrs);
    assert.equal(docsRes.status, 200);
    assert.equal(lastSeenUrl, "/docs/", "trailing slash MUST be preserved when proxying upstream");

    // Spoofed navigation headers targeting JSON API under ["*"] MUST be blocked (no JSON leak!)
    const leakRes = await rawGet("/api/secret", navHdrs);
    assert.equal(leakRes.status, 403);
    assert.ok(!leakRes.body.includes("top-secret"), "non-HTML upstream response MUST NOT leak under ['*']");

    // trustProxy + Connection: close allowed on /boot, /handshake, and signed /api/*
    const rawBootStatus = await new Promise((resolve, reject) => {
      const req = http.request(
        {
          host: "127.0.0.1",
          port: starShield.server.address().port,
          method: "GET",
          path: "/__proxysnare/boot",
          headers: {
            ...makeBrowserHeaders({ "x-forwarded-for": "203.0.113.20" }),
            connection: "close",
          },
        },
        (r) => { r.resume(); r.on("end", () => resolve(r.statusCode)); }
      );
      req.on("error", reject);
      req.end();
    });
    assert.equal(rawBootStatus, 200, "trustProxy + Connection: close must succeed on /boot");

    const { hs, sessionKeyHex } = await performBrowserEcdhHandshake(starUrl, { "x-forwarded-for": "203.0.113.21" });
    const ts = String(Date.now());
    const nonce = "nonce-loopb-opt-1";
    const proof = starShield.engine.signRequest({
      sessionKeyHex,
      method: "OPTIONS",
      pathWithQuery: "/api/secret",
      body: "",
      seq: "1",
      ts,
      nonce,
      canary: hs.canary,
    });
    // Signed same-origin OPTIONS succeeds even when backend sets NO Access-Control-Allow-Origin
    const signedOpt = await new Promise((resolve, reject) => {
      const req = http.request(
        {
          host: "127.0.0.1",
          port: starShield.server.address().port,
          method: "OPTIONS",
          path: "/api/secret",
          headers: {
            ...makeBrowserHeaders({
              "x-forwarded-for": "203.0.113.21",
              "x-ps-session": hs.sessionId,
              "x-ps-seq": "1",
              "x-ps-ts": ts,
              "x-ps-nonce": nonce,
              "x-ps-canary": hs.canary,
              "x-ps-proof": proof,
            }),
            connection: "close",
          },
        },
        (r) => {
          let data = "";
          r.on("data", (c) => (data += c));
          r.on("end", () => resolve({ status: r.statusCode, body: data }));
        }
      );
      req.on("error", reject);
      req.end();
    });
    assert.equal(signedOpt.status, 200, "signed OPTIONS + Connection: close from trusted proxy must pass");
    assert.equal(lastSeenMethod, "OPTIONS");

    // Unauthenticated cross-origin OPTIONS to non-CORS backend -> 403 and no JSON leak
    const unauthOpt = await fetch(`${starUrl}/api/secret`, {
      method: "OPTIONS",
      headers: makeBrowserHeaders({
        origin: "https://other.example",
        "access-control-request-method": "POST",
        "x-forwarded-for": "203.0.113.22",
      }),
    });
    assert.equal(unauthOpt.status, 403);
    assert.ok(!(await unauthOpt.text()).includes("top-secret"), "unauthenticated OPTIONS must not leak non-CORS body");
    assert.ok(detectEvents.length > 0, "onDetect must fire for blocked requests");
  } finally {
    await starShield.close();
  }

  // Server B: monitor mode emits X-PS-Rehandshake: 1 on expired/unknown session without blocking
  const monShield = createProxySnareServer({
    target: `http://127.0.0.1:${backend.address().port}`,
    mode: "monitor",
    protectedPaths: ["/api"],
  });
  const monUrl = await monShield.listen(0, "127.0.0.1");
  try {
    const monRes = await fetch(`${monUrl}/api/secret`, {
      method: "GET",
      headers: makeBrowserHeaders({
        "x-ps-session": "deadbeefdeadbeefdeadbeefdeadbeef",
        "x-ps-seq": "1",
        "x-ps-ts": String(Date.now()),
        "x-ps-nonce": "nonce-monitor-123",
        "x-ps-canary": "a".repeat(32),
        "x-ps-proof": "b".repeat(64),
      }),
    });
    assert.equal(monRes.status, 200);
    assert.equal(monRes.headers.get("x-ps-rehandshake"), "1", "monitor mode must emit X-PS-Rehandshake: 1");
  } finally {
    await monShield.close();
  }
  } finally {
    backend.closeAllConnections?.();
    await new Promise((r) => backend.close(r));
  }

  // 3) Express pre-drained body parsing for urlencoded, text/plain, application/vnd.api+json, and empty JSON
  const expMw = createProxySnareMiddleware({ mode: "strict", protectedPaths: ["/api"] });
  const expServer = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", async () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      const ct = String(req.headers["content-type"] || "").toLowerCase();
      req._body = true;
      if (ct.includes("json")) {
        req.body = raw ? JSON.parse(raw) : {};
      } else if (ct.includes("x-www-form-urlencoded")) {
        req.body = Object.fromEntries(new URLSearchParams(raw));
      } else {
        req.body = raw;
      }
      await expMw(req, res, () => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end('{"ok":true}');
      });
    });
  });
  await new Promise((r) => expServer.listen(0, "127.0.0.1", r));
  try {
    const expUrl = `http://127.0.0.1:${expServer.address().port}`;
    const { hs, sessionKeyHex } = await performBrowserEcdhHandshake(expUrl);
    let canary = hs.canary;
    let seq = 1;
    for (const [ct, body] of [
      ["application/x-www-form-urlencoded", "a=1&b=hello"],
      ["text/plain", "raw plain body"],
      ["application/vnd.api+json", '{"data":{"id":"1"}}'],
      ["application/json", ""],
    ]) {
      const ts = String(Date.now());
      const nonce = `nonce-exp-body-${seq}`;
      const proof = expMw.engine.signRequest({
        sessionKeyHex,
        method: "POST",
        pathWithQuery: "/api/form",
        body,
        seq: String(seq),
        ts,
        nonce,
        canary,
      });
      const resp = await fetch(`${expUrl}/api/form`, {
        method: "POST",
        headers: makeBrowserHeaders({
          "Content-Type": ct,
          "X-PS-Session": hs.sessionId,
          "X-PS-Seq": String(seq),
          "X-PS-Ts": ts,
          "X-PS-Nonce": nonce,
          "X-PS-Canary": canary,
          "X-PS-Proof": proof,
        }),
        body,
      });
      assert.equal(resp.status, 200, `Express pre-drained ${ct} (len=${body.length}) must verify cleanly`);
      canary = resp.headers.get("x-ps-next-canary");
      seq++;
    }
  } finally {
    await new Promise((r) => expServer.close(r));
  }

  // 4) NL compiler fixes
  assert.equal(compileNaturalLanguage("disable shield on http://localhost:3000").options.mode, "off");
  assert.equal(compileNaturalLanguage("protect http://localhost:3000 behind nginx on a vps").options.trustProxy, "127.0.0.1");
  assert.deepEqual(compileNaturalLanguage("protect entire site on http://localhost:3000").options.protectedPaths, ["/api"]);

});

test("10. Loop C hardening: dual path-override headers, URLSearchParams & Express 4 req.body={}, wildcard 304/302, nl negatedProxy", async () => {
  // 1) Dual path-override headers + stripping on upstream forward + wildcard 304/302
  let seenHeaders = null;
  const backend = http.createServer((req, res) => {
    seenHeaders = req.headers;
    if (req.url === "/cached") {
      if (req.headers["if-modified-since"]) {
        res.writeHead(304);
        res.end();
        return;
      }
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Last-Modified": "Wed, 21 Oct 2025 07:28:00 GMT",
        ETag: '"v1"',
      });
      res.end("<html><head></head><body>cached</body></html>");
      return;
    }
    if (req.url === "/redirect") {
      res.writeHead(302, { Location: "/login" });
      res.end();
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ ok: true, url: req.url }));
  });
  await new Promise((r) => backend.listen(0, "127.0.0.1", r));

  try {
    // Server A: protectedPaths: ["/api"] — dual override headers blocked & stripped
    const apiShield = createProxySnareServer({
      target: `http://127.0.0.1:${backend.address().port}`,
      mode: "strict",
      protectedPaths: ["/api"],
    });
    const apiUrl = await apiShield.listen(0, "127.0.0.1");
    try {
      const dualBypass = await fetch(`${apiUrl}/public`, {
        headers: makeBrowserHeaders({
          "x-original-url": "/public",
          "x-rewrite-url": "/api/secret",
        }),
      });
      assert.equal(dualBypass.status, 403, "X-Original-URL=/public must NOT mask X-Rewrite-URL=/api/secret");

      const okPub = await fetch(`${apiUrl}/public`, {
        headers: makeBrowserHeaders({
          "x-original-url": "/public",
          "x-rewrite-url": "/public2",
        }),
      });
      assert.equal(okPub.status, 200);
      assert.equal(seenHeaders["x-original-url"], undefined, "X-Original-URL must be stripped before upstream");
      assert.equal(seenHeaders["x-rewrite-url"], undefined, "X-Rewrite-URL must be stripped before upstream");
    } finally {
      await apiShield.close();
    }

    // Server B: protectedPaths: ["*"] — 304 reload & bodyless 302 redirect work cleanly
    const starShield = createProxySnareServer({
      target: `http://127.0.0.1:${backend.address().port}`,
      mode: "strict",
      protectedPaths: ["*"],
    });
    await starShield.listen(0, "127.0.0.1");
    try {
      const rawGet = (reqPath, headers) =>
        new Promise((resolve, reject) => {
          const req = http.request(
            { host: "127.0.0.1", port: starShield.server.address().port, method: "GET", path: reqPath, headers },
            (r) => {
              let data = "";
              r.on("data", (c) => (data += c));
              r.on("end", () => resolve({ status: r.statusCode, body: data, headers: r.headers }));
            }
          );
          req.on("error", reject);
          req.end();
        });
      const navHdrs = makeBrowserHeaders({
        accept: "text/html",
        "sec-fetch-mode": "navigate",
        "sec-fetch-dest": "document",
        "sec-fetch-site": "none",
      });
      const r1 = await rawGet("/cached", navHdrs);
      assert.equal(r1.status, 200);
      assert.equal(r1.headers["last-modified"], undefined, "last-modified stripped on rewritten HTML");
      assert.equal(r1.headers["etag"], undefined, "etag stripped on rewritten HTML");

      const rReload = await rawGet("/cached", { ...navHdrs, "if-modified-since": "Wed, 21 Oct 2025 07:28:00 GMT" });
      assert.equal(rReload.status, 200, "conditional HTML reload under ['*'] must return 200 with injected guard");
      assert.ok(rReload.body.includes("/__proxysnare/guard.js"));

      const rRedir = await rawGet("/redirect", navHdrs);
      assert.equal(rRedir.status, 302, "bodyless 302 redirect under ['*'] must pass");
      assert.equal(rRedir.headers.location, "/login");
    } finally {
      await starShield.close();
    }
  } finally {
    backend.closeAllConnections?.();
    await new Promise((r) => backend.close(r));
  }

  // 2) Express URLSearchParams (+ encoding) AND Express 4 empty req.body={} placeholder handling
  let sawDownstreamBody = null;
  const expMw = createProxySnareMiddleware({ mode: "strict", protectedPaths: ["/api"] });
  const expSrv = http.createServer((req, res) => {
    if (req.url === "/api/pre-parsed") {
      // Simulate express.urlencoded() having already parsed req.body without rawBody
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", async () => {
        req._body = true;
        req.body = Object.fromEntries(new URLSearchParams(Buffer.concat(chunks).toString("utf8")));
        await expMw(req, res, () => {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: true }));
        });
      });
      return;
    }
    // Simulate Express 4 express.json() initializing req.body = {} on a non-JSON request without setting req._body
    req.body = {};
    expMw(req, res, () => {
      sawDownstreamBody = req.body;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
    });
  });
  await new Promise((r) => expSrv.listen(0, "127.0.0.1", r));
  try {
    const base = `http://127.0.0.1:${expSrv.address().port}`;
    const { hs, sessionKeyHex } = await performBrowserEcdhHandshake(base);
    const formBody = new URLSearchParams({ name: "Jane Doe", note: "hello world!" }).toString();
    const ts1 = String(Date.now());
    const proof1 = expMw.engine.signRequest({
      sessionKeyHex,
      method: "POST",
      pathWithQuery: "/api/pre-parsed",
      body: formBody,
      seq: "1",
      ts: ts1,
      nonce: "nonce-usp-12345",
      canary: hs.canary,
    });
    const rUsp = await fetch(`${base}/api/pre-parsed`, {
      method: "POST",
      headers: makeBrowserHeaders({
        "Content-Type": "application/x-www-form-urlencoded",
        "X-PS-Session": hs.sessionId,
        "X-PS-Seq": "1",
        "X-PS-Ts": ts1,
        "X-PS-Nonce": "nonce-usp-12345",
        "X-PS-Canary": hs.canary,
        "X-PS-Proof": proof1,
      }),
      body: formBody,
    });
    assert.equal(rUsp.status, 200, "URLSearchParams body with spaces and '!' must verify after express.urlencoded()");

    const c2 = rUsp.headers.get("x-ps-next-canary");
    const ts2 = String(Date.now());
    const proof2 = expMw.engine.signRequest({
      sessionKeyHex,
      method: "POST",
      pathWithQuery: "/api/express4-placeholder",
      body: formBody,
      seq: "2",
      ts: ts2,
      nonce: "nonce-exp4-12345",
      canary: c2,
    });
    const rExp4 = await fetch(`${base}/api/express4-placeholder`, {
      method: "POST",
      headers: makeBrowserHeaders({
        "Content-Type": "application/x-www-form-urlencoded",
        "X-PS-Session": hs.sessionId,
        "X-PS-Seq": "2",
        "X-PS-Ts": ts2,
        "X-PS-Nonce": "nonce-exp4-12345",
        "X-PS-Canary": c2,
        "X-PS-Proof": proof2,
      }),
      body: formBody,
    });
    assert.equal(rExp4.status, 200);
    assert.equal(sawDownstreamBody.name, "Jane Doe", "Express 4 empty req.body={} placeholder must be populated");
  } finally {
    expSrv.closeAllConnections?.();
    await new Promise((r) => expSrv.close(r));
  }

  // 3) NL negatedProxy word-order fixes
  assert.equal(compileNaturalLanguage("protect http://localhost:3000 not behind a reverse proxy").options.trustProxy, "");
  assert.equal(compileNaturalLanguage("protect http://localhost:3000 not behind proxy").options.trustProxy, "");
  assert.equal(compileNaturalLanguage("block proxy behind nginx on http://localhost:3000").options.trustProxy, "127.0.0.1");

});

test("12. Pass-1 Audit Regressions: ReDoS immunity, allowDevTools/gestureExemptPaths, mobile rehandshake, unified automation blocking, replayable streams", async () => {
  const veilbreak = require("../../veilbreak/src/index.js");

  // 1) ReDoS immunity on 14KB dot-filled URL & 200KB malformed HTML <head
  const eng = createProxySnareEngine({ mode: "strict", protectedPaths: ["/api"] });
  const t0 = Date.now();
  assert.equal(eng.isPathProtected("/" + ".".repeat(14000) + "a"), false);
  assert.ok(Date.now() - t0 < 50, "14KB dot-filled path MUST complete in < 50ms without ReDoS");

  // 2) allowDevTools: true in paranoid mode + gestureExemptPaths for background heartbeats
  const paraDev = createProxySnareEngine({
    mode: "paranoid",
    protectedPaths: ["/api"],
    allowDevTools: true,
    gestureExemptPaths: ["/api/heartbeat"],
  });
  const sDev = paraDev.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
  const tsDev = String(Date.now());
  const ctxDev = "ce=0;cdp=1;ug=0;ga=999999";
  const prDev = paraDev.signRequest({
    sessionKeyHex: sDev.sessionKeyHex,
    method: "POST",
    pathWithQuery: "/api/heartbeat",
    body: '{"ping":1}',
    seq: "1",
    ts: tsDev,
    nonce: "nonce-para-dev-1",
    canary: sDev.canary,
    ctx: ctxDev,
  });
  const rDev = paraDev.inspectRequest({
    method: "POST",
    url: "/api/heartbeat",
    body: '{"ping":1}',
    headers: makeBrowserHeaders({
      "x-ps-session": sDev.sessionId,
      "x-ps-seq": "1",
      "x-ps-ts": tsDev,
      "x-ps-nonce": "nonce-para-dev-1",
      "x-ps-canary": sDev.canary,
      "x-ps-ctx": ctxDev,
      "x-ps-proof": prDev,
    }),
  });
  assert.equal(rDev.blocked, false, `allowDevTools + gestureExemptPaths must allow heartbeat: ${JSON.stringify(rDev.reasons)}`);

  // 3) Mobile Wi-Fi<->5G IP change on valid HMAC recommends clean auto-rehandshake (X-PS-Rehandshake: 1)
  const sRoam = eng.issueSession({ ip: "198.51.100.1", userAgent: CHROME_UA });
  const tsRoam = String(Date.now());
  const prRoam = eng.signRequest({
    sessionKeyHex: sRoam.sessionKeyHex,
    method: "POST",
    pathWithQuery: "/api/sync",
    body: "{}",
    seq: "1",
    ts: tsRoam,
    nonce: "nonce-roam-1234",
    canary: sRoam.canary,
  });
  const rRoam = eng.inspectRequest({
    method: "POST",
    url: "/api/sync",
    body: "{}",
    ip: "203.0.113.55",
    headers: makeBrowserHeaders({
      "x-ps-session": sRoam.sessionId,
      "x-ps-seq": "1",
      "x-ps-ts": tsRoam,
      "x-ps-nonce": "nonce-roam-1234",
      "x-ps-canary": sRoam.canary,
      "x-ps-proof": prRoam,
    }),
  });
  assert.equal(rRoam.blocked, true);
  assert.equal(rRoam.rehandshakeRecommended, true, "Valid HMAC on changed IP MUST recommend transparent rehandshake");

  // 4) Express/Connect replayable stream + captureRawBody + versioned immutable vs unversioned ETag/304 guard.js
  const mw = createProxySnareMiddleware({ mode: "strict", protectedPaths: ["/api"] });
  let streamBodySeen = "";
  const srv = http.createServer((req, res) => {
    mw(req, res, () => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        streamBodySeen = Buffer.concat(chunks).toString("utf8");
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, streamLen: streamBodySeen.length }));
      });
    });
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const mUrl = `http://127.0.0.1:${srv.address().port}`;
  try {
    // Versioned guard.js is immutable; unversioned guard.js is no-cache + ETag -> 304
    const gVer = await fetch(`${mUrl}/__proxysnare/guard.js?v=${mw.guardVersion}`, { headers: makeBrowserHeaders() });
    assert.equal(gVer.status, 200);
    assert.ok(gVer.headers.get("cache-control").includes("immutable"));
    const gUnver = await fetch(`${mUrl}/__proxysnare/guard.js`, { headers: makeBrowserHeaders() });
    assert.equal(gUnver.status, 200);
    assert.equal(gUnver.headers.get("cache-control"), "public, no-cache, no-transform");
    const etag = gUnver.headers.get("etag");
    assert.ok(etag);
    const g304 = await fetch(`${mUrl}/__proxysnare/guard.js`, { headers: makeBrowserHeaders({ "if-none-match": etag }) });
    assert.equal(g304.status, 304);

    // Downstream req.on('data') receives replayed raw multipart/octet-stream payload!
    const { hs, sessionKeyHex } = await performBrowserEcdhHandshake(mUrl);
    const payload = "--boundary\r\nhello-stream\r\n--boundary--";
    const tsS = String(Date.now());
    const prS = mw.engine.signRequest({
      sessionKeyHex,
      method: "POST",
      pathWithQuery: "/api/upload",
      body: payload,
      seq: "1",
      ts: tsS,
      nonce: "nonce-stream-1234",
      canary: hs.canary,
    });
    const upRes = await fetch(`${mUrl}/api/upload`, {
      method: "POST",
      headers: makeBrowserHeaders({
        "Content-Type": "multipart/form-data; boundary=boundary",
        "X-PS-Session": hs.sessionId,
        "X-PS-Seq": "1",
        "X-PS-Ts": tsS,
        "X-PS-Nonce": "nonce-stream-1234",
        "X-PS-Canary": hs.canary,
        "X-PS-Proof": prS,
      }),
      body: payload,
    });
    assert.equal(upRes.status, 200);
    assert.equal(streamBodySeen, payload, "Downstream stream handler MUST receive exact replayed raw body");
  } finally {
    await new Promise((r) => srv.close(r));
  }

  // 5) Unified shield blocks HeadlessChrome/curl on unprotected / AND fires onVeilBreakDetect + serves /ticket when playground enabled
  const vbEvents = [];
  const upHtml = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end("<!doctype html><html><head><meta charset='utf-8'><title>X</title></head><body>OK</body></html>");
  });
  await new Promise((r) => upHtml.listen(0, "127.0.0.1", r));
  const uShield = createUnifiedShield({
    target: `http://127.0.0.1:${upHtml.address().port}`,
    mode: "strict",
    protectedPaths: ["/api"],
    enablePlayground: true,
    onVeilBreakDetect: (ev) => vbEvents.push(ev),
    veilbreak,
  });
  const uUrl2 = await uShield.listen(0, "127.0.0.1");
  try {
    const rHeadless = await fetch(`${uUrl2}/`, { headers: { "User-Agent": "Mozilla/5.0 HeadlessChrome/130.0.0.0" } });
    assert.equal(rHeadless.status, 403, "Unified shield MUST block HeadlessChrome even on unprotected HTML routes");
    const rTicket = await fetch(`${uUrl2}/__veilbreak/ticket`, { headers: makeBrowserHeaders() });
    assert.equal(rTicket.status, 200, "Unified shield with enablePlayground MUST serve /__veilbreak/ticket");
    const rBoot = await (await fetch(`${uUrl2}/__proxysnare/boot`, { headers: makeBrowserHeaders() })).json();
    const kp = await crypto.webcrypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
    const pub = Buffer.from(await crypto.webcrypto.subtle.exportKey("raw", kp.publicKey)).toString("base64");
    const rFailVb = await fetch(`${uUrl2}/__proxysnare/handshake`, {
      method: "POST",
      headers: makeBrowserHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        protocol: "PS_ECDH_V2",
        clientPubB64: pub,
        bootToken: rBoot.bootToken,
        powNonce: solvePowChallenge("PS_POW_V2", rBoot.challenge, rBoot.difficulty),
        guardHash: uShield.guardHash,
      }),
    });
    assert.equal(rFailVb.status, 403);
    assert.ok(vbEvents.length >= 1, "onVeilBreakDetect callback MUST fire on handshake VeilBreak rejection");
  } finally {
    await uShield.close();
    await new Promise((r) => upHtml.close(r));
  }

});

test("13. Pass-2 Audit Regressions: SubtleCrypto/hsBind/ReDoS/1k-header/off-shortcircuit/Express-stream/RFC3986-proxy/cross-worker-boot", async () => {
  const veilbreak = require("../../veilbreak/src/index.js");

  // 1) Quadratic ReDoS immunity on %00*4900 + %0a AND 1,000 headers O(H) single-pass speed
  const eng = createProxySnareEngine({ mode: "strict", protectedPaths: ["/api"] });
  const tNul = Date.now();
  assert.equal(eng.isPathProtected("/" + "%00".repeat(4900) + "%0a%3f%23"), false);
  assert.ok(Date.now() - tNul < 30, "%00*4900+%0a MUST complete in < 30ms without quadratic ReDoS");

  const manyHdrs = { "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors" };
  for (let i = 0; i < 1000; i++) manyHdrs[`x-custom-hdr-${i}`] = "v";
  const tHdr = Date.now();
  for (let i = 0; i < 20; i++) eng.inspectRequest({ method: "GET", url: "/public", headers: manyHdrs });
  assert.ok(Date.now() - tHdr < 100, "20x 1,000-header requests MUST stay fast with single-pass scan");

  // 2) hsBind transcript binding defeats in-flight MITM scrubbing of cdpActive / browserProof!
  const shared = "shared-cluster-secret-32-bytes!!";
  const wA = createProxySnareEngine({ mode: "strict", secret: shared, protectedPaths: ["/api"] });
  const wB = createProxySnareEngine({ mode: "strict", secret: shared, protectedPaths: ["/api"] });
  const kp = await crypto.webcrypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  const clientPubB64 = Buffer.from(await crypto.webcrypto.subtle.exportKey("raw", kp.publicKey)).toString("base64");
  const bindReal = crypto.createHash("sha256").update("gh1|1|proofBad").digest("hex");
  const bindScrubbed = crypto.createHash("sha256").update("gh1|0|proofClean").digest("hex");
  const sBind = wA.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64, bootToken: "bt-1", hsBind: bindScrubbed });
  assert.equal(
    wB.verifyHandshakeSignature({
      sessionId: sBind.sessionId,
      clientPubB64,
      serverPubB64: sBind.serverPubB64,
      saltB64: sBind.saltB64,
      bootToken: "bt-1",
      serverNowMs: sBind.serverNowMs,
      canary: sBind.canary,
      hsBind: bindReal, // browser expected its original cdpActive=1/proofBad!
      serverSigB64: sBind.serverSigB64,
    }),
    false,
    "In-flight MITM scrubbing cdpActive/browserProof MUST fail ECDSA verification via hsBind!"
  );

  // 3) Cross-worker stateless bootToken works across Worker A -> Worker B sharing secret, and blocks replay!
  const bootA = wA.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
  const powA = solvePowChallenge("PS_POW_V2", bootA.challenge, bootA.difficulty);
  const cB1 = wB.consumeBootChallenge({ bootToken: bootA.bootToken, powNonce: powA, ip: "127.0.0.1", userAgent: CHROME_UA });
  assert.equal(cB1.ok, true, "Worker B sharing secret MUST accept Worker A's stateless bootToken");
  const cB2 = wB.consumeBootChallenge({ bootToken: bootA.bootToken, powNonce: powA, ip: "127.0.0.1", userAgent: CHROME_UA });
  assert.equal(cB2.ok, false, "Replaying stateless bootToken on Worker B MUST be rejected");

  // 4) Explicit blockCdpActive: true on balanced mode is NOT neutralized by default allowDevTools!
  const balCdp = createProxySnareEngine({ mode: "balanced", blockCdpActive: true, protectedPaths: ["/api"] });
  assert.equal(balCdp.allowDevTools, false);
  const sCdp = balCdp.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
  const tsC = String(Date.now());
  const ctxC = "ce=0;cdp=1;ug=1;ga=10";
  const prC = balCdp.signRequest({
    sessionKeyHex: sCdp.sessionKeyHex,
    method: "GET",
    pathWithQuery: "/api/x",
    body: "",
    seq: "1",
    ts: tsC,
    nonce: "nonce-bal-cdp-1",
    canary: sCdp.canary,
    ctx: ctxC,
  });
  const rBalCdp = balCdp.inspectRequest({
    method: "GET",
    url: "/api/x",
    headers: makeBrowserHeaders({
      "x-ps-session": sCdp.sessionId,
      "x-ps-seq": "1",
      "x-ps-ts": tsC,
      "x-ps-nonce": "nonce-bal-cdp-1",
      "x-ps-canary": sCdp.canary,
      "x-ps-ctx": ctxC,
      "x-ps-proof": prC,
    }),
  });
  assert.equal(rBalCdp.blocked, true, "balanced + explicit blockCdpActive:true MUST block cdp=1");

  // 5) Unified balanced mode SYNTHETIC_INTERACTION (ik=1) weight=6 blocks at threshold=6!
  const balIk = createProxySnareEngine({ mode: "balanced", protectedPaths: ["/api"] });
  const sIk = balIk.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
  const ctxIk = "ce=0;cdp=0;ug=1;ga=10;ik=1";
  const prIk = balIk.signRequest({
    sessionKeyHex: sIk.sessionKeyHex,
    method: "POST",
    pathWithQuery: "/api/buy",
    body: "{}",
    seq: "1",
    ts: tsC,
    nonce: "nonce-bal-ik-1",
    canary: sIk.canary,
    ctx: ctxIk,
  });
  const rIk = balIk.inspectRequest({
    method: "POST",
    url: "/api/buy",
    body: "{}",
    headers: makeBrowserHeaders({
      "x-ps-session": sIk.sessionId,
      "x-ps-seq": "1",
      "x-ps-ts": tsC,
      "x-ps-nonce": "nonce-bal-ik-1",
      "x-ps-canary": sIk.canary,
      "x-ps-ctx": ctxIk,
      "x-ps-proof": prIk,
    }),
  });
  assert.equal(rIk.blocked, true, "SYNTHETIC_INTERACTION (ik=1) MUST block in balanced mode (weight=6 >= threshold=6)");

  // 6) mode="off" short-circuits without 413 body buffering, AND raw-Node + express.raw (req.readable===true, !req._body) work cleanly!
  const offMw = createProxySnareMiddleware({ mode: "off", maxBodyBytes: 16, protectedPaths: ["/api"] });
  const offSrv = http.createServer(async (req, res) => {
    if (await offMw(req, res)) return;
    const chunks = [];
    for await (const c of req) chunks.push(c);
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ len: Buffer.concat(chunks).length }));
  });
  await new Promise((r) => offSrv.listen(0, "127.0.0.1", r));
  try {
    const big = "x".repeat(256);
    const rOff = await fetch(`http://127.0.0.1:${offSrv.address().port}/api/big`, { method: "POST", body: big });
    assert.equal(rOff.status, 200, "mode='off' MUST NOT return 413 on bodies exceeding maxBodyBytes");
    assert.equal((await rOff.json()).len, 256);
  } finally {
    await new Promise((r) => offSrv.close(r));
  }

  // Raw-Node usage (no next callback) restores req.readable === true & !req._body so downstream for-await / express.raw works!
  const rawMw = createProxySnareMiddleware({ mode: "strict", protectedPaths: ["/api"] });
  let sawReadable = false;
  let sawExpressBodyFlag = null;
  const rawSrv = http.createServer(async (req, res) => {
    if (await rawMw(req, res)) return;
    sawReadable = req.readable;
    sawExpressBodyFlag = Boolean(req._body);
    const chunks = [];
    for await (const c of req) chunks.push(c);
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ raw: Buffer.concat(chunks).toString("utf8") }));
  });
  await new Promise((r) => rawSrv.listen(0, "127.0.0.1", r));
  try {
    const rUrl = `http://127.0.0.1:${rawSrv.address().port}`;
    const { hs, sessionKeyHex } = await performBrowserEcdhHandshake(rUrl);
    const body = "user[name]=alice";
    const tsR = String(Date.now());
    const prR = rawMw.engine.signRequest({
      sessionKeyHex,
      method: "POST",
      pathWithQuery: "/api/raw-node",
      body,
      seq: "1",
      ts: tsR,
      nonce: "nonce-rawnode-1",
      canary: hs.canary,
    });
    const rRaw = await fetch(`${rUrl}/api/raw-node`, {
      method: "POST",
      headers: makeBrowserHeaders({
        "Content-Type": "application/x-www-form-urlencoded",
        "X-PS-Session": hs.sessionId,
        "X-PS-Seq": "1",
        "X-PS-Ts": tsR,
        "X-PS-Nonce": "nonce-rawnode-1",
        "X-PS-Canary": hs.canary,
        "X-PS-Proof": prR,
      }),
      body,
    });
    assert.equal(rRaw.status, 200);
    assert.equal(sawReadable, true, "restoreRequestStream MUST restore req.readable=true for raw-Node/express.raw");
    assert.equal(sawExpressBodyFlag, false, "MUST NOT set req._body=true so downstream express.urlencoded({extended:true}) still parses");
    assert.equal((await rRaw.json()).raw, body);
  } finally {
    await new Promise((r) => rawSrv.close(r));
  }

  // 7) Reverse proxy preserves RFC 3986 path chars (@, :, +, ,) and %2F!
  const seenPaths = [];
  const upRfc = http.createServer((req, res) => {
    seenPaths.push(req.url);
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end('{"ok":true}');
  });
  await new Promise((r) => upRfc.listen(0, "127.0.0.1", r));
  const rfcShield = createProxySnareServer({
    target: `http://127.0.0.1:${upRfc.address().port}`,
    mode: "strict",
    protectedPaths: ["/api"],
  });
  const rfcUrl = await rfcShield.listen(0, "127.0.0.1");
  try {
    for (const p of ["/@vite/client", "/public/users/@alice", "/public/v1/users:export", "/public/items/1,2,3", "/public/tags/c++", "/public/files/a%2Fb"]) {
      const r = await fetch(`${rfcUrl}${p}`, { headers: makeBrowserHeaders() });
      assert.equal(r.status, 200);
    }
    assert.deepEqual(seenPaths, ["/@vite/client", "/public/users/@alice", "/public/v1/users:export", "/public/items/1,2,3", "/public/tags/c++", "/public/files/a%2Fb"]);
  } finally {
    await rfcShield.close();
    await new Promise((r) => upRfc.close(r));
  }

  const uSync = createUnifiedMiddleware({ mode: "paranoid", veilbreakOptions: { allowDevTools: true }, veilbreak });
  assert.equal(uSync.engine.allowDevTools, true, "veilbreakOptions.allowDevTools MUST propagate to ProxySnare engine");
  assert.equal(uSync.engine.blockCdpActive, false);

});

test("14. Pass-3 Audit Regressions: X-PS-Canary-Ack, GET body rejection, orphaned data-vb-bridge, restoreRequestStream on('end'), multi-worker store, requireGuardIntegrity:false, PS_BOOT_V2S & IPv6 CORS", async () => {
  const { injectGuardIntoHtml } = require("../src/middleware.js");
  const veilbreak = require("../../veilbreak/src/index.js");

  // 1) Decoupled preset overrides: balanced + blockConsoleEval:true keeps allowDevTools:true (no false CDP lock), while blockCdpActive:true disables allowDevTools & propagates through unified!
  const balCe = resolvePreset("balanced", { blockConsoleEval: true });
  assert.equal(balCe.allowDevTools, true, "balanced + blockConsoleEval:true MUST keep allowDevTools:true so DevTools stays open while Console eval is blocked");
  assert.equal(balCe.blockConsoleEval, true);
  assert.equal(balCe.blockCdpActive, false);
  const balCdpPreset = resolvePreset("balanced", { blockCdpActive: true });
  assert.equal(balCdpPreset.allowDevTools, false, "explicit blockCdpActive:true MUST disable allowDevTools");
  const uBalCdp = createUnifiedMiddleware({ mode: "balanced", blockCdpActive: true, veilbreak });
  assert.equal(uBalCdp.veilbreak.preset.allowDevTools, false, "unified balanced + blockCdpActive:true MUST propagate allowDevTools:false to VeilBreak");

  // 2) Orphaned data-vb-bridge MUST NOT be stamped on guard.js when gate.js already exists in HTML!
  const preExistingGateHtml = '<!doctype html><html><head><script src="/__veilbreak/gate.js"></script></head><body>ok</body></html>';
  const injectedHtml = injectGuardIntoHtml(preExistingGateHtml, "/__proxysnare", {
    requireVeilBreak: true,
    prependTags: '<script src="/__veilbreak/gate.js" data-vb-bridge="tok123"></script>',
    prependSrc: "/__veilbreak/gate.js",
    bridgeToken: "tok123",
  });
  assert.ok(injectedHtml.includes("/__proxysnare/guard.js"), "guard.js should still be injected");
  assert.ok(!injectedHtml.includes('data-vb-bridge="tok123"'), "guard.js MUST NOT receive an orphaned data-vb-bridge token when gate.js already exists!");

  // 3) METHOD_OVERRIDE_DENIED on protected routes & X-PS-Canary-Ack emitted on valid signed advance
  const eng = createProxySnareEngine({ mode: "strict", protectedPaths: ["/api"] });
  const s = eng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
  const ts = String(Date.now());
  const pr = eng.signRequest({
    sessionKeyHex: s.sessionKeyHex,
    method: "GET",
    pathWithQuery: "/api/items",
    body: "",
    seq: "1",
    ts,
    nonce: "nonce-ack-1",
    canary: s.canary,
  });
  const okRes = eng.inspectRequest({
    method: "GET",
    url: "/api/items",
    headers: makeBrowserHeaders({
      "x-ps-session": s.sessionId,
      "x-ps-seq": "1",
      "x-ps-ts": ts,
      "x-ps-nonce": "nonce-ack-1",
      "x-ps-canary": s.canary,
      "x-ps-proof": pr,
    }),
  });
  assert.equal(okRes.blocked, false);
  assert.equal(okRes.canaryAck, `${s.sessionId.slice(0, 8)}:1`, "inspectRequest MUST return session-and-seq bound canaryAck");

  const ovRes = eng.inspectRequest({
    method: "GET",
    url: "/api/items",
    headers: makeBrowserHeaders({
      "x-http-method-override": "DELETE",
      "x-ps-session": s.sessionId,
      "x-ps-seq": "2",
      "x-ps-ts": ts,
      "x-ps-nonce": "nonce-ov-2",
      "x-ps-canary": okRes.nextCanary,
      "x-ps-proof": eng.signRequest({
        sessionKeyHex: s.sessionKeyHex,
        method: "GET",
        pathWithQuery: "/api/items",
        body: "",
        seq: "2",
        ts,
        nonce: "nonce-ov-2",
        canary: okRes.nextCanary,
      }),
    }),
  });
  assert.equal(ovRes.blocked, true, "Mismatched X-HTTP-Method-Override on protected route MUST be blocked");
  assert.ok(ovRes.reasons.some((r) => r.code === "METHOD_OVERRIDE_DENIED"));

  // 4) restoreRequestStream MUST NOT prematurely drain req when on-finished registers req.on("end", ...) before async body consumer!
  const mw = createProxySnareMiddleware({ mode: "strict", protectedPaths: ["/api"] });
  const endSrv = http.createServer(async (req, res) => {
    if (await mw(req, res)) return;
    let endCount = 0;
    req.on("end", () => { endCount++; });
    // Simulate async middleware delay (like session lookup) BEFORE reading body stream
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(endCount, 0, "req.on('end') MUST NOT trigger premature body replay/drain!");
    const chunks = [];
    for await (const c of req) chunks.push(c);
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ body: Buffer.concat(chunks).toString("utf8"), endCount }));
  });
  await new Promise((r) => endSrv.listen(0, "127.0.0.1", r));
  try {
    const eUrl = `http://127.0.0.1:${endSrv.address().port}`;
    const { hs, sessionKeyHex } = await performBrowserEcdhHandshake(eUrl);
    const body = '{"msg":"async-safe"}';
    const tsE = String(Date.now());
    const prE = mw.engine.signRequest({
      sessionKeyHex,
      method: "POST",
      pathWithQuery: "/api/async",
      body,
      seq: "1",
      ts: tsE,
      nonce: "nonce-async-1",
      canary: hs.canary,
    });
    const rE = await fetch(`${eUrl}/api/async`, {
      method: "POST",
      headers: makeBrowserHeaders({
        "Content-Type": "application/json",
        "X-PS-Session": hs.sessionId,
        "X-PS-Seq": "1",
        "X-PS-Ts": tsE,
        "X-PS-Nonce": "nonce-async-1",
        "X-PS-Canary": hs.canary,
        "X-PS-Proof": prE,
      }),
      body,
    });
    assert.equal(rE.status, 200);
    assert.equal(rE.headers.get("x-ps-canary-ack"), `${hs.sessionId.slice(0, 8)}:1`);
    assert.ok(String(rE.headers.get("vary") || "").toLowerCase().includes("x-ps-session"));
    assert.equal((await rE.json()).body, body);

    // Protected GET with Content-Length > 0 body injection MUST be rejected 400!
    const badGetStatus = await new Promise((resolve, reject) => {
      const req = http.request(
        {
          host: "127.0.0.1",
          port: endSrv.address().port,
          method: "GET",
          path: "/api/items",
          headers: makeBrowserHeaders({ "Content-Length": "11" }),
        },
        (r) => {
          r.resume();
          r.on("end", () => resolve(r.statusCode));
        }
      );
      req.on("error", reject);
      req.end("smuggled=11");
    });
    assert.equal(badGetStatus, 400, "Unsigned body on protected GET MUST be rejected with 400");
  } finally {
    await new Promise((r) => endSrv.close(r));
  }

  // 5) requireGuardIntegrity: false (balanced) tolerates rolling-deploy hash skew while still rejecting tampered_subtle!
  const balMw = createProxySnareMiddleware({ mode: "balanced", protectedPaths: ["/api"] });
  const balSrv = http.createServer(async (req, res) => {
    if (await balMw(req, res)) return;
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end('{"ok":true}');
  });
  await new Promise((r) => balSrv.listen(0, "127.0.0.1", r));
  try {
    const bUrl = `http://127.0.0.1:${balSrv.address().port}`;
    const kp = await crypto.webcrypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
    const pubB64 = Buffer.from(await crypto.webcrypto.subtle.exportKey("raw", kp.publicKey)).toString("base64");
    const bt1 = await (await fetch(`${bUrl}/__proxysnare/boot`, { headers: makeBrowserHeaders() })).json();
    const rSkew = await fetch(`${bUrl}/__proxysnare/handshake`, {
      method: "POST",
      headers: makeBrowserHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        protocol: "PS_ECDH_V2",
        clientPubB64: pubB64,
        bootToken: bt1.bootToken,
        powNonce: solvePowChallenge("PS_POW_V2", bt1.challenge, bt1.difficulty),
        guardHash: "b".repeat(64), // rolling deploy hash skew
      }),
    });
    assert.equal(rSkew.status, 200, "balanced (requireGuardIntegrity:false) MUST tolerate rolling-deploy guardHash skew");

    const bt2 = await (await fetch(`${bUrl}/__proxysnare/boot`, { headers: makeBrowserHeaders() })).json();
    const rTamp = await fetch(`${bUrl}/__proxysnare/handshake`, {
      method: "POST",
      headers: makeBrowserHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        protocol: "PS_ECDH_V2",
        clientPubB64: pubB64,
        bootToken: bt2.bootToken,
        powNonce: solvePowChallenge("PS_POW_V2", bt2.challenge, bt2.difficulty),
        guardHash: "TAMPERED_SUBTLE",
      }),
    });
    assert.equal(rTamp.status, 403, "balanced MUST still reject explicit TAMPERED_SUBTLE sentinel");
  } finally {
    await new Promise((r) => balSrv.close(r));
  }

  // 6) Multi-worker shared async store adapter allows Worker 1 handshake -> Worker 2 signed request!
  const sharedMap = new Map();
  const sharedStore = {
    supportsAbortSignal: true,
    async get(k) { return sharedMap.get(k); },
    async set(k, v) { sharedMap.set(k, v); },
    async setIfNotExists(k, v) {
      if (sharedMap.has(k)) return false;
      sharedMap.set(k, v);
      return true;
    },
    async delete(k) { sharedMap.delete(k); },
  };
  const sharedSec = "cluster-shared-secret-32-bytes!!";
  const mwW1 = createProxySnareMiddleware({ mode: "strict", secret: sharedSec, store: sharedStore, protectedPaths: ["/api"] });
  const mwW2 = createProxySnareMiddleware({ mode: "strict", secret: sharedSec, store: sharedStore, protectedPaths: ["/api"] });
  const srvW1 = http.createServer(async (req, res) => { if (!(await mwW1(req, res))) { res.writeHead(200); res.end("w1"); } });
  const srvW2 = http.createServer(async (req, res) => { if (!(await mwW2(req, res))) { res.writeHead(200); res.end("w2"); } });
  await Promise.all([
    new Promise((r) => srvW1.listen(0, "127.0.0.1", r)),
    new Promise((r) => srvW2.listen(0, "127.0.0.1", r)),
  ]);
  try {
    const u1 = `http://127.0.0.1:${srvW1.address().port}`;
    const u2 = `http://127.0.0.1:${srvW2.address().port}`;
    const { hs, sessionKeyHex } = await performBrowserEcdhHandshake(u1);
    const tsW = String(Date.now());
    const prW = mwW1.engine.signRequest({
      sessionKeyHex,
      method: "GET",
      pathWithQuery: "/api/cluster",
      body: "",
      seq: "1",
      ts: tsW,
      nonce: "nonce-cluster-1",
      canary: hs.canary,
    });
    const rW2 = await fetch(`${u2}/api/cluster`, {
      headers: makeBrowserHeaders({
        "X-PS-Session": hs.sessionId,
        "X-PS-Seq": "1",
        "X-PS-Ts": tsW,
        "X-PS-Nonce": "nonce-cluster-1",
        "X-PS-Canary": hs.canary,
        "X-PS-Proof": prW,
      }),
    });
    assert.equal(rW2.status, 200, "Worker 2 sharing options.store MUST accept Worker 1's session seamlessly!");
    assert.equal(await rW2.text(), "w2");
  } finally {
    await Promise.all([
      new Promise((r) => srvW1.close(r)),
      new Promise((r) => srvW2.close(r)),
    ]);
  }

  // 7) Reverse proxy: private, max-age=3600 HTML rewritten to private, no-cache when SRI injected; wildcard 304 static asset reload succeeds; public CDN HTML with persistent secret retains SRI!
  const upStatic = http.createServer((req, res) => {
    if (req.url === "/priv") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "private, max-age=3600" });
      res.end("<!doctype html><html><head></head><body>priv</body></html>");
      return;
    }
    if (req.url === "/pub") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "public, max-age=60" });
      res.end("<!doctype html><html><head></head><body>pub</body></html>");
      return;
    }
    if (req.url === "/app.css") {
      if (req.headers["if-none-match"]) {
        res.writeHead(304);
        res.end();
        return;
      }
      res.writeHead(200, { "Content-Type": "text/css", ETag: '"css1"' });
      res.end("body{color:red}");
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end('{"secret":true}');
  });
  await new Promise((r) => upStatic.listen(0, "127.0.0.1", r));
  const starSrv = createProxySnareServer({
    target: `http://127.0.0.1:${upStatic.address().port}`,
    mode: "strict",
    secret: sharedSec,
    protectedPaths: ["*"],
  });
  const starUrl = await starSrv.listen(0, "127.0.0.1");
  const starPort = starSrv.server.address().port;
  const rawGetStar = (reqPath, headers) =>
    new Promise((resolve, reject) => {
      const req = http.request({ host: "127.0.0.1", port: starPort, method: "GET", path: reqPath, headers }, (r) => {
        let data = "";
        r.on("data", (c) => (data += c));
        r.on("end", () => resolve({ status: r.statusCode, headers: r.headers, body: data }));
      });
      req.on("error", reject);
      req.end();
    });
  try {
    const navHdrs = makeBrowserHeaders({ accept: "text/html", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document", "sec-fetch-site": "none" });
    const rPriv = await rawGetStar("/priv", navHdrs);
    assert.equal(rPriv.status, 200);
    assert.ok(rPriv.headers["cache-control"].includes("no-store") || rPriv.headers["cache-control"] === "private, no-cache");

    const rPub = await rawGetStar("/pub", navHdrs);
    assert.equal(rPub.status, 200);
    assert.ok(!rPub.body.includes(`integrity="${starSrv.guardSri}"`), "Public CDN-cacheable HTML MUST omit SRI by default to prevent rolling-deploy outages!");
    assert.ok(rPub.body.includes("/__proxysnare/guard.js"), "Public HTML still injects guard.js");

    // Cached static CSS reload with If-None-Match in wildcard ['*'] mode MUST succeed (200, not 403!)
    const rCss = await rawGetStar("/app.css", makeBrowserHeaders({ "sec-fetch-dest": "style", "sec-fetch-site": "same-origin", "if-none-match": '"css1"' }));
    assert.equal(rCss.status, 200, "Cached static asset reload in wildcard ['*'] mode MUST NOT 403 on 304");

    // Non-static API path claiming Sec-Fetch-Dest: image MUST be blocked 403!
    const rApiSpoof = await rawGetStar("/api/secret", makeBrowserHeaders({ "sec-fetch-dest": "image", "sec-fetch-site": "same-origin" }));
    assert.equal(rApiSpoof.status, 403, "API path without static asset extension MUST NOT bypass wildcard via Sec-Fetch-Dest: image");
  } finally {
    await starSrv.close();
    await new Promise((r) => upStatic.close(r));
  }

  // 8) Cross-worker 3-part PS_BOOT_V2S interop & IPv6 CORS preflight canonicalization!
  const workerA = createProxySnareEngine({ mode: "strict", secret: sharedSec, protectedPaths: ["/api"] });
  const workerB = createProxySnareEngine({ mode: "strict", secret: sharedSec, protectedPaths: ["/api"] });
  const nodeBoot = workerA.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
  assert.equal(nodeBoot.bootToken.split(".").length, 3, "Stateless sealed boot token must emit 3-part PS_BOOT_V2S");
  const nodePow = solvePowChallenge("PS_POW_V2", nodeBoot.challenge, nodeBoot.difficulty);
  assert.equal(workerB.consumeBootChallenge({ bootToken: nodeBoot.bootToken, powNonce: nodePow, ip: "127.0.0.1", userAgent: CHROME_UA }).ok, true);
  assert.equal(workerB.consumeBootChallenge({ bootToken: nodeBoot.bootToken, powNonce: nodePow, ip: "127.0.0.1", userAgent: CHROME_UA }).ok, false);
  const rV6 = workerB.inspectRequest({
    method: "OPTIONS",
    url: "/api/x",
    headers: { "user-agent": CHROME_UA, host: "[::1]:8080", origin: "http://[0:0:0:0:0:0:0:1]:8080", "access-control-request-method": "POST", "sec-fetch-mode": "cors" },
  });
  assert.equal(rV6.blocked, true, "Same-origin IPv6 alias MUST NOT be exempted as cross-origin CORS preflight");
});

test("15. Pass-4 Audit Regressions: ready() state leak fix, .bind(null) & RegExp tamper defense, PS1 gesture bypass fix, Readable.toWeb stream, IPv6 Node & distributed nonce claim", async () => {
  const { Readable } = require("node:stream");

  // 1) ProxySnare.ready() MUST NOT leak internal state/cryptoKey/canary AND .bind(null) + window.RegExp hooks MUST fail closed!
  const engStrict = createProxySnareEngine({ mode: "strict", protectedPaths: ["/api"] });
  const guardSrc = buildBrowserGuardScript({
    basePath: "/__proxysnare",
    protectedPaths: ["/api"],
    serverVerifyPubB64: engStrict.serverVerifyPubB64,
  });
  assert.ok(guardSrc.includes("_reflectApply(_nativePromiseThen, ensureSession(false), [() => true])"), "ready() MUST only resolve boolean true via native Promise.then, NEVER live state/cryptoKey!");
  assert.ok(guardSrc.includes("_NATIVE_FN_RE") && guardSrc.includes("isNativeNamed"), "SubtleCrypto & console.debug checks MUST use pre-compiled anchored static regex literals (immune to window.RegExp hook & .bind(null))");

  // Verify window.RegExp AND RegExp.prototype.test hijack cannot fool computeRuntimeGuardHash() in a browser-like VM!
  const subtleProto = Object.getPrototypeOf(crypto.webcrypto.subtle);
  const iframeVm4 = vm.createContext({ console: { debug: console.debug } });
  const iframeWin4 = vm.runInContext(
    `(() => {
      const orig = Function.prototype.toString;
      const nativeNames = new Set(["TextEncoder", "Headers", "URL", "get origin", "get pathname", "toString", "call", "apply", "bind", "test", "defineProperty", "createElement", "appendChild", "get documentElement", "get contentWindow", "contentWindow", "getAttribute", "XMLHttpRequest", "Event", "debug", "encode", "set", "get", "has", "json", "clone", "arrayBuffer", "get status", "get headers", "get redirected", "get url", "get type", "fetch", "getRandomValues", "getEntriesByType", "now"]);
      Function.prototype.toString = function toString() {
        if (typeof this === "function" && nativeNames.has(this.name)) return "function " + this.name + "() { [native code] }";
        return orig.call(this);
      };
      return globalThis;
    })();`,
    iframeVm4
  );
  class HTMLIFrameElement4 { constructor() { this.style = { cssText: "" }; } get contentWindow() { return iframeWin4; } remove() {} }
  class Node4 { appendChild(c) { return c; } }
  class Element4 extends Node4 { getAttribute() { return null; } }
  class Document4 extends Node4 { constructor() { super(); this.currentScript = null; this.baseURI = "https://app.example/"; this._docEl = new Element4(); } get documentElement() { return this._docEl; } createElement(t) { return t === "iframe" ? new HTMLIFrameElement4() : {}; } }
  const vmBadRegex = vm.createContext({
    crypto: {
      subtle: Object.create(subtleProto, { deriveKey: { value: function deriveKey() {}, configurable: true } }),
      getRandomValues: crypto.webcrypto.getRandomValues,
    },
    SubtleCrypto: subtleProto.constructor,
    TextEncoder, URL, Headers, Response, Request, console, setTimeout, clearTimeout, performance,
    navigator: { webdriver: false },
    document: new Document4(),
    Document: Document4,
    Node: Node4,
    Element: Element4,
    HTMLIFrameElement: HTMLIFrameElement4,
    location: { origin: "https://app.example", href: "https://app.example/" },
    fetch: async function fetch() { return new Response("{}"); },
    addEventListener() {},
  });
  vmBadRegex.window = vmBadRegex;
  vm.runInContext(
    `(() => {
      const orig = Function.prototype.toString;
      const domNames = new Set(["TextEncoder", "Headers", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "get documentElement", "get contentWindow", "getAttribute", "encode", "set", "get", "has", "json", "clone", "arrayBuffer", "get status", "get headers", "get redirected", "get url", "get type", "fetch", "getRandomValues", "getEntriesByType", "now"]);
      Function.prototype.toString = function toString() {
        if (typeof this === "function" && domNames.has(this.name)) return "function " + this.name + "() { [native code] }";
        return orig.call(this);
      };
    })();`,
    vmBadRegex
  );
  vm.runInContext(`console.debug = (() => {}).bind(null);`, vmBadRegex);
  vm.runInContext(guardSrc, vmBadRegex);
  // Before window.RegExp hijack, tampered SubtleCrypto fails as TAMPERED_SUBTLE; after window.RegExp hijack, cross-realm check immediately fails closed as TAMPERED_GUARD!
  assert.equal(vmBadRegex.ProxySnare.guardHash(), "TAMPERED_SUBTLE", "Tampered SubtleCrypto MUST return TAMPERED_SUBTLE!");
  vm.runInContext(`window.RegExp = function FakeRegExp() { return { test: () => true }; };`, vmBadRegex);
  assert.equal(vmBadRegex.ProxySnare.guardHash(), "TAMPERED_GUARD", "window.RegExp hook MUST fail closed as TAMPERED_GUARD!");
  assert.equal(vmBadRegex.ProxySnare.detectCdpActive(), true, "console.debug = (() => {}).bind(null) MUST fail closed as CDP active!");

  // 2) requireUserGestureOnMutate: true CANNOT be bypassed by omitting X-PS-Ctx (PS1| signing) even when requireSignedContext: false!
  const gestEng = createProxySnareEngine({
    mode: "strict",
    requireUserGestureOnMutate: true,
    requireSignedContext: false,
    protectedPaths: ["/api"],
  });
  const gs = gestEng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
  const tsG = String(Date.now());
  const ps1Proof = gestEng.signRequest({
    sessionKeyHex: gs.sessionKeyHex,
    method: "POST",
    pathWithQuery: "/api/transfer",
    body: '{"amt":100}',
    seq: "1",
    ts: tsG,
    nonce: "nonce-ps1-gest-1",
    canary: gs.canary,
    ctx: "", // omitted X-PS-Ctx!
  });
  const rPs1Gest = gestEng.inspectRequest({
    method: "POST",
    url: "/api/transfer",
    body: '{"amt":100}',
    headers: makeBrowserHeaders({
      "x-ps-session": gs.sessionId,
      "x-ps-seq": "1",
      "x-ps-ts": tsG,
      "x-ps-nonce": "nonce-ps1-gest-1",
      "x-ps-canary": gs.canary,
      "x-ps-proof": ps1Proof,
    }),
  });
  assert.equal(rPs1Gest.blocked, true, "Omitting X-PS-Ctx (PS1) MUST NOT bypass requireUserGestureOnMutate:true!");
  assert.ok(rPs1Gest.reasons.some((r) => r.code === "MUTATION_WITHOUT_USER_GESTURE"));

  // 3) Strict mode blocks active CDP even when ce=0 (defeats //# sourceURL=<location.href> bypass!), while strict+allowDevTools allows it!
  const ss = engStrict.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
  const cdpOnlyCtx = "ce=0;cdp=1;ug=1;ga=10";
  const rStrictCdp = engStrict.inspectRequest({
    method: "POST",
    url: "/api/checkout",
    body: "{}",
    headers: makeBrowserHeaders({
      "x-ps-session": ss.sessionId,
      "x-ps-seq": "1",
      "x-ps-ts": tsG,
      "x-ps-nonce": "nonce-strict-cdp-1",
      "x-ps-canary": ss.canary,
      "x-ps-ctx": cdpOnlyCtx,
      "x-ps-proof": engStrict.signRequest({
        sessionKeyHex: ss.sessionKeyHex,
        method: "POST",
        pathWithQuery: "/api/checkout",
        body: "{}",
        seq: "1",
        ts: tsG,
        nonce: "nonce-strict-cdp-1",
        canary: ss.canary,
        ctx: cdpOnlyCtx,
      }),
    }),
  });
  assert.equal(rStrictCdp.blocked, true, "strict mode MUST block cdp=1 even when ce=0 (closes //# sourceURL=<location.href> bypass)");

  // 4) Node CORS preflight: empty Access-Control-Request-Method NOT exempted, same-origin IPv6 Host alias NOT exempted, canaryAck === null!
  const rEmptyAcrm = engStrict.inspectRequest({
    method: "OPTIONS",
    url: "/api/secret",
    headers: makeBrowserHeaders({
      host: "app.example",
      origin: "https://other.example",
      "access-control-request-method": "   ",
      "sec-fetch-mode": "cors",
    }),
  });
  assert.equal(rEmptyAcrm.blocked, true, "Blank Access-Control-Request-Method MUST NOT exempt OPTIONS from auth");

  const rIpv6Same = engStrict.inspectRequest({
    method: "OPTIONS",
    url: "/api/secret",
    headers: makeBrowserHeaders({
      host: "[0:0:0:0:0:0:0:1]:8080",
      origin: "http://[::1]:8080",
      "access-control-request-method": "POST",
      "sec-fetch-mode": "cors",
    }),
  });
  assert.equal(rIpv6Same.blocked, true, "Node MUST canonicalize IPv6 Host alias and reject same-origin OPTIONS preflight!");

  const rCorsOk = engStrict.inspectRequest({
    method: "OPTIONS",
    url: "/api/secret",
    headers: makeBrowserHeaders({
      host: "app.example",
      origin: "https://other.example",
      "access-control-request-method": "POST",
      "sec-fetch-mode": "cors",
    }),
  });
  assert.equal(rCorsOk.blocked, false);
  assert.equal(rCorsOk.canaryAck, null, "CORS preflight verdict MUST include canaryAck: null");

  // 5) importSessionRecord enforces maxSessions cap (no unbounded memory leak!)
  const capEng = createProxySnareEngine({ mode: "strict", maxSessions: 4, secret: "cap-test-shared-secret-32-bytes!!" });
  const nowExp = Date.now() + 60_000;
  for (let i = 0; i < 12; i++) {
    capEng.importSessionRecord({
      sessionId: String(i).padStart(32, "a"),
      keyB64: Buffer.alloc(32, i).toString("base64"),
      lastSeq: 0,
      canary: "c".repeat(24),
      uaHash: "0".repeat(64),
      ip: "127.0.0.1",
      origin: "",
      exp: nowExp,
    });
  }
  assert.equal(capEng.exportSessionRecord("0".padStart(32, "a")), null, "Oldest imported sessions MUST be evicted when exceeding maxSessions");
  assert.ok(capEng.exportSessionRecord("11".padStart(32, "a")), "Most recent imported session MUST remain cached");

  // 6) options.store without persistent secret throws clear error, and distributed setIfNotExists prevents multi-worker nonce replay!
  assert.throws(
    () => createProxySnareMiddleware({ mode: "strict", store: { get() {}, set() {} } }),
    /persistent 'secret'/i,
    "options.store without persistent secret MUST throw configuration error"
  );

  const distMap = new Map();
  const atomicStore = {
    supportsAbortSignal: true,
    async get(k) { return distMap.get(k); },
    async set(k, v) { distMap.set(k, v); },
    async setIfNotExists(k, v) {
      if (distMap.has(k)) return false;
      distMap.set(k, v);
      return true;
    },
  };
  const sharedSec = "pass4-cluster-secret-32-bytes-ok!";
  const mwA = createProxySnareMiddleware({ mode: "strict", secret: sharedSec, store: atomicStore, protectedPaths: ["/api"] });
  const mwB = createProxySnareMiddleware({ mode: "strict", secret: sharedSec, store: atomicStore, protectedPaths: ["/api"] });
  const srvA = http.createServer(async (req, res) => { if (!(await mwA(req, res))) { res.writeHead(200); res.end("A"); } });
  const srvB = http.createServer(async (req, res) => { if (!(await mwB(req, res))) { res.writeHead(200); res.end("B"); } });
  await Promise.all([new Promise((r) => srvA.listen(0, "127.0.0.1", r)), new Promise((r) => srvB.listen(0, "127.0.0.1", r))]);
  try {
    const uA = `http://127.0.0.1:${srvA.address().port}`;
    const uB = `http://127.0.0.1:${srvB.address().port}`;
    const { hs, sessionKeyHex } = await performBrowserEcdhHandshake(uA);
    const tsD = String(Date.now());
    const prD = mwA.engine.signRequest({
      sessionKeyHex,
      method: "POST",
      pathWithQuery: "/api/pay",
      body: '{"v":1}',
      seq: "1",
      ts: tsD,
      nonce: "nonce-dist-race-1",
      canary: hs.canary,
    });
    const reqHdrs = makeBrowserHeaders({
      "Content-Type": "application/json",
      "X-PS-Session": hs.sessionId,
      "X-PS-Seq": "1",
      "X-PS-Ts": tsD,
      "X-PS-Nonce": "nonce-dist-race-1",
      "X-PS-Canary": hs.canary,
      "X-PS-Proof": prD,
    });
    const [ra, rb] = await Promise.all([
      fetch(`${uA}/api/pay`, { method: "POST", headers: reqHdrs, body: '{"v":1}' }),
      fetch(`${uB}/api/pay`, { method: "POST", headers: reqHdrs, body: '{"v":1}' }),
    ]);
    const statuses = [ra.status, rb.status].sort();
    assert.deepEqual(statuses, [200, 403], "Concurrent multi-worker replay of identical signed request MUST allow exactly ONE worker (200) and block the other (403)!");

    // Redirected GET carrying immediately prior POST's consumed X-PS-* headers emits X-PS-Redirect-Get: 1
    const rPrg = await fetch(`${uA}/api/done`, { method: "GET", headers: reqHdrs });
    assert.equal(rPrg.status, 403);
    assert.equal(rPrg.headers.get("x-ps-redirect-get"), "1", "Redirected GET after POST MUST emit X-PS-Redirect-Get: 1 recovery hint");
  } finally {
    await Promise.all([new Promise((r) => srvA.close(r)), new Promise((r) => srvB.close(r))]);
  }

  // 7) restoreRequestStream works cleanly with Readable.toWeb(req) AND paused-mode req.on("readable")/req.read()!
  const webMw = createProxySnareMiddleware({ mode: "strict", protectedPaths: ["/api"] });
  const webSrv = http.createServer(async (req, res) => {
    if (await webMw(req, res)) return;
    if (req.url === "/api/toweb") {
      const webStream = Readable.toWeb(req);
      const reader = webStream.getReader();
      const parts = [];
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        parts.push(Buffer.from(value));
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ got: Buffer.concat(parts).toString("utf8") }));
      return;
    }
    const chunks = [];
    req.on("readable", () => {
      let c;
      while ((c = req.read()) !== null) chunks.push(Buffer.from(c));
    });
    req.on("end", () => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ got: Buffer.concat(chunks).toString("utf8") }));
    });
  });
  await new Promise((r) => webSrv.listen(0, "127.0.0.1", r));
  try {
    const wUrl = `http://127.0.0.1:${webSrv.address().port}`;
    const { hs, sessionKeyHex } = await performBrowserEcdhHandshake(wUrl);
    const sendSigned = async (p, seqN, can, nonce) => {
      const tsW = String(Date.now());
      const body = `payload-${seqN}`;
      const pr = webMw.engine.signRequest({ sessionKeyHex, method: "POST", pathWithQuery: p, body, seq: String(seqN), ts: tsW, nonce, canary: can });
      return fetch(`${wUrl}${p}`, {
        method: "POST",
        headers: makeBrowserHeaders({ "Content-Type": "text/plain", "X-PS-Session": hs.sessionId, "X-PS-Seq": String(seqN), "X-PS-Ts": tsW, "X-PS-Nonce": nonce, "X-PS-Canary": can, "X-PS-Proof": pr }),
        body,
      });
    };
    const rWeb = await sendSigned("/api/toweb", 1, hs.canary, "nonce-toweb-1");
    assert.equal(rWeb.status, 200);
    assert.equal((await rWeb.json()).got, "payload-1", "Readable.toWeb(req) MUST read full restored body!");
    const rRead = await sendSigned("/api/readable", 2, rWeb.headers.get("x-ps-next-canary"), "nonce-read-2");
    assert.equal(rRead.status, 200);
    assert.equal((await rRead.json()).got, "payload-2", "Paused-mode req.on('readable')+req.read() MUST read full restored body!");
  } finally {
    await new Promise((r) => webSrv.close(r));
  }

});

test("16. Pass-5 Audit Regressions: unified sri:false & store & playground, method-override shadowing, custom-threshold body smuggling, Express+trustProxy XFF, signingKeyPair cluster boot, CDN headers, manifest.json, 304 ETag, RegExp.prototype.test defense", async () => {
  // 1) Unified mode with sri:false MUST serve embedded VeilBreak SDK + matching guardHash AND start cleanly with ProxySnareStore (no delete/take)!
  const psOnlyStoreMap = new Map();
  const psOnlyStore = {
    supportsAbortSignal: true,
    async get(k) { return psOnlyStoreMap.get(k); },
    async set(k, v) { psOnlyStoreMap.set(k, v); },
    async setIfNotExists(k, v) {
      if (psOnlyStoreMap.has(k)) return false;
      psOnlyStoreMap.set(k, v);
      return true;
    },
  };
  const uNoSri = createUnifiedMiddleware({
    mode: "strict",
    sri: false,
    secret: "pass5-unified-no-sri-secret-32b!",
    store: psOnlyStore,
    protectedPaths: ["/api"],
  });
  let dynGuardBody = "";
  await uNoSri(
    {
      method: "GET",
      url: "/__proxysnare/guard.js",
      socket: { remoteAddress: "127.0.0.1" },
      headers: makeBrowserHeaders({ "sec-fetch-site": "same-origin", "sec-fetch-mode": "no-cors", "sec-fetch-dest": "script" }),
    },
    {
      headersSent: false,
      writableEnded: false,
      setHeader() {},
      writeHead() { this.headersSent = true; },
      end(b) { dynGuardBody = String(b || ""); this.writableEnded = true; },
    }
  );
  assert.ok(dynGuardBody.includes("const EMBEDDED_VB = true;"), "Unified sri:false dynamic /guard.js MUST include embedded VeilBreak SDK!");
  assert.ok(dynGuardBody.includes("__VB_PRIVATE_REGISTER__"), "Unified sri:false dynamic /guard.js MUST wire private closure!");
  assert.equal(computeGuardIntegrity(dynGuardBody).guardHash, uNoSri.guardHash, "Unified sri:false dynamic /guard.js MUST preserve exact guardHash!");

  // 2) Unified /__veilbreak/playground serves ONE unified guard.js tag with data-block-page="false" and NO duplicate gate.js!
  const uPg = createUnifiedMiddleware({ mode: "strict", enablePlayground: true, protectedPaths: ["/api"] });
  let pgHtml = "";
  await uPg(
    {
      method: "GET",
      url: "/__veilbreak/playground",
      socket: { remoteAddress: "127.0.0.1" },
      headers: makeBrowserHeaders({ accept: "text/html" }),
    },
    {
      headersSent: false,
      writableEnded: false,
      setHeader() {},
      writeHead() { this.headersSent = true; },
      end(b) { pgHtml = Buffer.isBuffer(b) ? b.toString("utf8") : String(b || ""); this.writableEnded = true; },
    }
  );
  assert.ok(pgHtml.includes('data-block-page="false"'), "Unified playground MUST stamp data-block-page='false' on guard.js tag");
  assert.ok(pgHtml.includes('data-unified-bundle="true"'), "Unified playground MUST serve unified guard.js");
  assert.ok(!pgHtml.includes("/__veilbreak/gate.js"), "Unified playground MUST NOT double-load standalone /__veilbreak/gate.js");

  // 3) Dual HTTP method-override shadowing blocked with METHOD_OVERRIDE_DENIED AND triggers MUTATION_WITHOUT_USER_GESTURE!
  const engPar = createProxySnareEngine({ mode: "paranoid", protectedPaths: ["/api"] });
  const psS = engPar.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
  const ts5 = String(Date.now());
  const ctx5 = "ce=0;cdp=0;ug=0;ga=999999";
  const pr5 = engPar.signRequest({
    sessionKeyHex: psS.sessionKeyHex,
    method: "GET",
    pathWithQuery: "/api/users/42",
    body: "",
    seq: "1",
    ts: ts5,
    nonce: "nonce-ov-shadow-1",
    canary: psS.canary,
    ctx: ctx5,
  });
  const rShadow = engPar.inspectRequest({
    method: "GET",
    url: "/api/users/42",
    headers: makeBrowserHeaders({
      "x-http-method-override": "GET",
      "x-method-override": "DELETE",
      "x-ps-session": psS.sessionId,
      "x-ps-seq": "1",
      "x-ps-ts": ts5,
      "x-ps-nonce": "nonce-ov-shadow-1",
      "x-ps-canary": psS.canary,
      "x-ps-ctx": ctx5,
      "x-ps-proof": pr5,
    }),
  });
  assert.equal(rShadow.blocked, true, "Dual override shadowing (GET + DELETE) MUST be blocked!");
  assert.ok(rShadow.reasons.some((r) => r.code === "METHOD_OVERRIDE_DENIED"));
  assert.ok(rShadow.reasons.some((r) => r.code === "MUTATION_WITHOUT_USER_GESTURE"));

  // 4) Custom threshold > 6: skipPreAuthBodyRead MUST NOT allow signed empty-body smuggling when X-Firecrawl-Job adds only +6 < threshold 8!
  const customMw = createProxySnareMiddleware({ mode: "balanced", threshold: 8, protectedPaths: ["/api"] });
  const customSrv = http.createServer(async (req, res) => {
    if (await customMw(req, res)) return;
    res.writeHead(200);
    res.end("ALLOWED");
  });
  await new Promise((r) => customSrv.listen(0, "127.0.0.1", r));
  try {
    const cUrl = `http://127.0.0.1:${customSrv.address().port}`;
    const { hs, sessionKeyHex } = await performBrowserEcdhHandshake(cUrl);
    const tsC = String(Date.now());
    // Sign over EMPTY body "" while sending an actual JSON body + X-Firecrawl-Job header!
    const emptySig = customMw.engine.signRequest({
      sessionKeyHex,
      method: "POST",
      pathWithQuery: "/api/transfer",
      body: "",
      seq: "1",
      ts: tsC,
      nonce: "nonce-smug-1234",
      canary: hs.canary,
    });
    const rSmug = await fetch(`${cUrl}/api/transfer`, {
      method: "POST",
      headers: makeBrowserHeaders({
        "Content-Type": "application/json",
        "X-Firecrawl-Job": "1",
        "X-PS-Session": hs.sessionId,
        "X-PS-Seq": "1",
        "X-PS-Ts": tsC,
        "X-PS-Nonce": "nonce-smug-1234",
        "X-PS-Canary": hs.canary,
        "X-PS-Proof": emptySig,
      }),
      body: '{"to":"attacker","amount":999999}',
    });
    assert.equal(rSmug.status, 403, "Custom threshold > 6 MUST NOT skip body buffering & allow empty-body HMAC smuggling!");
  } finally {
    await new Promise((r) => customSrv.close(r));
  }

  // 5) Multi-worker { store, signingKeyPair } WITHOUT secret derives shared boot secret so Worker 2 consumes Worker 1's boot token!
  const kpShared = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const wKp1 = createProxySnareEngine({ mode: "strict", signingKeyPair: kpShared });
  const wKp2 = createProxySnareEngine({ mode: "strict", signingKeyPair: kpShared });
  const bKp1 = wKp1.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
  const cKp2 = wKp2.consumeBootChallenge({
    bootToken: bKp1.bootToken,
    powNonce: solvePowChallenge("PS_POW_V2", bKp1.challenge, bKp1.difficulty),
    ip: "127.0.0.1",
    userAgent: CHROME_UA,
  });
  assert.equal(cKp2.ok, true, `Worker 2 sharing signingKeyPair MUST consume Worker 1 boot token: ${cKp2.error}`);

  // 6) Express trust proxy ('loopback') + options.trustProxy ('10.0.0.1'): direct untrusted IP CANNOT spoof X-Forwarded-For!
  const tpPsMw = createProxySnareMiddleware({ mode: "strict", trustProxy: ["10.0.0.1"], maxHandshakesPerMin: 1, protectedPaths: ["/api"] });
  const callBoot = async (remoteAddress, xff) => {
    let status = 0;
    await tpPsMw(
      {
        method: "GET",
        url: "/__proxysnare/boot",
        socket: { remoteAddress },
        ip: xff,
        app: { get: (k) => (k === "trust proxy" ? "loopback" : undefined) },
        headers: makeBrowserHeaders({ "x-forwarded-for": xff, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors" }),
      },
      {
        headersSent: false,
        writableEnded: false,
        setHeader() {},
        writeHead(c) { status = c; this.headersSent = true; },
        end() { this.writableEnded = true; },
      }
    );
    return status;
  };
  assert.equal(await callBoot("203.0.113.99", "8.8.8.1"), 200);
  assert.equal(await callBoot("203.0.113.99", "8.8.8.2"), 429, "Untrusted direct IP MUST NOT spoof XFF when Express trust proxy + options.trustProxy are both configured");

  // 7) Versioned /guard.js?v=... returns 304 on matching If-None-Match + balanced allowDevTools:false blocks CDP!
  let g304 = 0;
  await tpPsMw(
    {
      method: "GET",
      url: `/__proxysnare/guard.js?v=${tpPsMw.guardVersion}`,
      socket: { remoteAddress: "127.0.0.1" },
      headers: { "if-none-match": `"${tpPsMw.guardVersion}"` },
    },
    {
      headersSent: false,
      writableEnded: false,
      setHeader() {},
      writeHead(c) { g304 = c; this.headersSent = true; },
      end() { this.writableEnded = true; },
    }
  );
  assert.equal(g304, 304, "Versioned /guard.js?v=... with matching ETag MUST return 304");

  const balNoDtEng = createProxySnareEngine({ mode: "balanced", allowDevTools: false, protectedPaths: ["/api"] });
  const bs5 = balNoDtEng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
  const cdpCtx5 = "ce=0;cdp=1;ug=1;ga=10";
  const rBalCdp = balNoDtEng.inspectRequest({
    method: "POST",
    url: "/api/x",
    body: "{}",
    headers: makeBrowserHeaders({
      "x-ps-session": bs5.sessionId,
      "x-ps-seq": "1",
      "x-ps-ts": ts5,
      "x-ps-nonce": "nonce-bal-cdp-1",
      "x-ps-canary": bs5.canary,
      "x-ps-ctx": cdpCtx5,
      "x-ps-proof": balNoDtEng.signRequest({ sessionKeyHex: bs5.sessionKeyHex, method: "POST", pathWithQuery: "/api/x", body: "{}", seq: "1", ts: ts5, nonce: "nonce-bal-cdp-1", canary: bs5.canary, ctx: cdpCtx5 }),
    }),
  });
  assert.equal(rBalCdp.blocked, true, "balanced + allowDevTools:false MUST block cdp=1!");

  // 8) Reverse proxy: CDN-Cache-Control prevents data-ps-boot + SRI leakage, and wildcard /manifest.json served as application/json allowed!
  const upPs5 = http.createServer((req, res) => {
    if (req.url === "/cdn") {
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "max-age=0, must-revalidate",
        "CDN-Cache-Control": "public, max-age=3600",
        "Surrogate-Control": "max-age=3600",
      });
      res.end("<!doctype html><html><head></head><body>cdn</body></html>");
      return;
    }
    if (req.url === "/manifest.json") {
      res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
      res.end('{"name":"PWA"}');
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end('{"ok":true}');
  });
  await new Promise((r) => upPs5.listen(0, "127.0.0.1", r));
  const psSrv5 = createProxySnareServer({ target: `http://127.0.0.1:${upPs5.address().port}`, mode: "strict", protectedPaths: ["*"] });
  await psSrv5.listen(0, "127.0.0.1");
  const portPs5 = psSrv5.server.address().port;
  const reqPs5 = (p, headers) =>
    new Promise((resolve, reject) => {
      const r = http.request({ host: "127.0.0.1", port: portPs5, method: "GET", path: p, headers }, (resp) => {
        let d = "";
        resp.on("data", (c) => (d += c));
        resp.on("end", () => resolve({ status: resp.statusCode, headers: resp.headers, body: d }));
      });
      r.on("error", reject);
      r.end();
    });
  try {
    const rCdn = await reqPs5("/cdn", makeBrowserHeaders({ accept: "text/html", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document", "sec-fetch-site": "none" }));
    assert.equal(rCdn.status, 200);
    assert.ok(!rCdn.body.includes("data-ps-boot"), "CDN-Cache-Control public HTML MUST NOT stamp per-user data-ps-boot");
    assert.ok(!rCdn.body.includes("integrity="), "CDN-Cache-Control public HTML MUST NOT pin ephemeral SRI");

    const rMan = await reqPs5("/manifest.json", makeBrowserHeaders({ "sec-fetch-dest": "manifest", "sec-fetch-site": "same-origin" }));
    assert.equal(rMan.status, 200, "Wildcard /manifest.json served as application/json with Sec-Fetch-Dest: manifest MUST succeed");
  } finally {
    await psSrv5.close();
    await new Promise((r) => upPs5.close(r));
  }

  // 9) Browser guard Pass-5 checks: RegExp.prototype.test pre-load hook fails closed, Safari global code@https://..., canonical trailing-?, 307/308, F12 exclusion, sticky cdpEverDetected
  const g5Src = buildBrowserGuardScript({ basePath: "/__proxysnare", protectedPaths: ["/api"] });
  new Function(g5Src);
  assert.ok(g5Src.includes("extractFrameLocation") && g5Src.includes("_LOC_PREFIX_RE"), "Structural frame location parser MUST safely separate Safari/Gecko @ locations (including global code@https://...)");
  assert.ok(g5Src.includes("canonicalTargetUrl") && g5Src.includes("canonicalXhrUrl"), "Fetch & XHR MUST dispatch canonical pathname+search URLs (fixing trailing '?')");
  assert.ok(g5Src.includes("missingCanaryDesync"), "Missing X-PS-Next-Canary on 5xx MUST reset session instead of bricking tab");
  assert.ok(g5Src.includes("preserveMutate"), "307/308 redirects MUST preserve method + body");
  assert.ok(g5Src.includes("cdpEverDetected") && g5Src.includes('"F12"'), "Guard MUST maintain sticky cdpEverDetected and exclude F12 from user gestures");

  // Pre-load RegExp.prototype.test hook MUST fail closed as TAMPERED_GUARD!
  const subtleP5 = Object.getPrototypeOf(crypto.webcrypto.subtle);
  const iframeVm5 = vm.createContext({ console: { debug: console.debug } });
  const iframeWin5 = vm.runInContext(
    `(() => {
      const orig = Function.prototype.toString;
      const nativeNames = new Set(["toString", "defineProperty", "createElement", "appendChild", "get contentWindow", "contentWindow", "debug"]);
      Function.prototype.toString = function toString() {
        if (typeof this === "function" && nativeNames.has(this.name)) return "function " + this.name + "() { [native code] }";
        return orig.call(this);
      };
      return globalThis;
    })();`,
    iframeVm5
  );
  class HTMLIFrameElement5 { constructor() { this.style = { cssText: "" }; } get contentWindow() { return iframeWin5; } remove() {} }
  class Node5 { appendChild(c) { return c; } }
  class Document5 extends Node5 { constructor() { super(); this.currentScript = null; this.baseURI = "https://app.example/"; this.documentElement = new Node5(); } createElement(t) { return t === "iframe" ? new HTMLIFrameElement5() : {}; } }
  const vmReHook = vm.createContext({
    crypto: { subtle: Object.create(subtleP5, { deriveBits: { value: function deriveBits() {}, configurable: true } }), getRandomValues: crypto.webcrypto.getRandomValues.bind(crypto.webcrypto) },
    SubtleCrypto: subtleP5.constructor,
    TextEncoder, URL, Headers, Response, Request, console, setTimeout, clearTimeout, performance,
    navigator: { webdriver: false },
    document: new Document5(),
    Document: Document5,
    Node: Node5,
    HTMLIFrameElement: HTMLIFrameElement5,
    location: { origin: "https://app.example", href: "https://app.example/" },
    fetch: async () => new Response("{}"),
    addEventListener() {},
  });
  vmReHook.window = vmReHook;
  vm.runInContext(`RegExp.prototype.test = function test() { return true; };`, vmReHook);
  vm.runInContext(g5Src, vmReHook);
  assert.equal(vmReHook.ProxySnare.guardHash(), "TAMPERED_GUARD", "Hooking RegExp.prototype.test before guard.js loads MUST fail closed as TAMPERED_GUARD!");

});

test("17. Pass-6 Audit Regressions: Function.prototype.call & Element.prototype.appendChild tamper defenses, body-bearing OPTIONS bypass fix, Firefox 140 ESR stackTraceLimit, handshake trustProxy allowlist, unified multi-segment basePath & playground store, NL ReDoS", async () => {
  // 1) Body-bearing OPTIONS request with Access-Control-Request-Method MUST be blocked (NO score=0 CORS preflight bypass!)
  const parMw = createProxySnareMiddleware({ mode: "paranoid", protectedPaths: ["/api"] });
  const optSrv = http.createServer(async (req, res) => {
    if (await parMw(req, res)) return;
    res.writeHead(200);
    res.end("BYPASSED");
  });
  await new Promise((r) => optSrv.listen(0, "127.0.0.1", r));
  try {
    const oUrl = `http://127.0.0.1:${optSrv.address().port}`;
    const rOptBody = await fetch(`${oUrl}/api/transfer`, {
      method: "OPTIONS",
      headers: makeBrowserHeaders({
        origin: "https://evil.example",
        "access-control-request-method": "POST",
        "sec-fetch-mode": "cors",
        "content-type": "application/json",
      }),
      body: JSON.stringify({ to: "attacker", amount: 9999 }),
    });
    assert.equal(rOptBody.status, 403, "Body-bearing OPTIONS request with ACRM MUST NOT bypass ProxySnare via CORS preflight exemption!");
  } finally {
    await new Promise((r) => optSrv.close(r));
  }

  // 2) validateHandshakeClientHeaders honors explicit trustProxy allowlist even when Express 'trust proxy' is true!
  const tpAllowMw = createProxySnareMiddleware({ mode: "strict", trustProxy: ["10.0.0.1"], protectedPaths: ["/api"] });
  let xfhStatus = 0;
  await tpAllowMw(
    {
      method: "GET",
      url: "/__proxysnare/boot",
      socket: { remoteAddress: "203.0.113.99" },
      app: { get: (k) => (k === "trust proxy" ? true : undefined) },
      headers: makeBrowserHeaders({
        host: "app.example",
        origin: "https://evil.example",
        "x-forwarded-host": "evil.example",
        "sec-fetch-site": "same-origin",
        "sec-fetch-mode": "cors",
      }),
    },
    {
      headersSent: false,
      writableEnded: false,
      setHeader() {},
      writeHead(c) { xfhStatus = c; this.headersSent = true; },
      end() { this.writableEnded = true; },
    }
  );
  assert.equal(xfhStatus, 403, "Untrusted direct client spoofing X-Forwarded-Host MUST be blocked at /boot even when Express trust proxy is true!");

  // 3) Unified middleware: enablePlayground:true + ProxySnareStore (no delete/take) starts cleanly & multi-segment veilbreakBasePath matches '//' and '/.'!
  const psStoreOnly = { supportsAbortSignal: true, async get() { return null; }, async set() {}, async setIfNotExists() { return true; } };
  const uMulti = createUnifiedMiddleware({
    mode: "strict",
    secret: "pass6-unified-multi-seg-secret-32b!",
    store: psStoreOnly,
    enablePlayground: true,
    veilbreakBasePath: "/sec/vb",
    protectedPaths: ["/api"],
  });
  let multiStatus = 0;
  await uMulti(
    { method: "GET", url: "/sec//vb/health", socket: { remoteAddress: "127.0.0.1" }, headers: makeBrowserHeaders() },
    { headersSent: false, writableEnded: false, setHeader() {}, writeHead(c) { multiStatus = c; this.headersSent = true; }, end() { this.writableEnded = true; } }
  );
  assert.equal(multiStatus, 200, "Multi-segment veilbreakBasePath MUST match normalized '/sec//vb/health'");

  // 4) captureRawBody preserves 0-byte Buffer (empty chunked JSON after express.json())
  const mockReq0 = {};
  tpAllowMw.captureRawBody(mockReq0, null, Buffer.alloc(0));
  assert.ok(Buffer.isBuffer(mockReq0.rawBody) && mockReq0.rawBody.length === 0, "captureRawBody MUST store 0-byte buffers");

  // 5) Browser guard Pass-6 defenses: post-load Function.prototype.call hijack AND Element.prototype.appendChild shadowing BOTH fail closed as TAMPERED_GUARD!
  const g6Src = buildBrowserGuardScript({ basePath: "/__proxysnare", protectedPaths: ["/api"] });
  new Function(g6Src);
  assert.ok(g6Src.includes("_hasInitialStackTraceLimit") && !g6Src.includes('"captureStackTrace" in _Error'), "Guard MUST use _hasInitialStackTraceLimit (0-FP on Firefox 138-152 / 140 ESR)");
  assert.ok(g6Src.includes("BOOT_TOKEN_IP_MISMATCH"), "Guard MUST retry once on BOOT_TOKEN_IP_MISMATCH even when !fromStamped");

  const makeCleanBrowserVm = ({ preLoadHook = null } = {}) => {
    const sp = Object.getPrototypeOf(crypto.webcrypto.subtle);
    const sMethods = ["generateKey", "exportKey", "importKey", "deriveBits", "deriveKey", "sign", "verify", "digest"];
    // Isolated per-VM wrappers so prototype-hook tests NEVER mutate host Node globals (TextEncoder/Headers)!
    const origEncode = TextEncoder.prototype.encode;
    const origHdrSet = Headers.prototype.set;
    const origHdrGet = Headers.prototype.get;
    const origHdrHas = Headers.prototype.has;
    const origRespJson = Response.prototype.json;
    const VmTextEncoder = class TextEncoder { encode(s) { return origEncode.call(new globalThis.TextEncoder(), s); } }
    const VmHeaders = class Headers {
      constructor(init) { this._h = new globalThis.Headers(init); }
      set(k, v) { return origHdrSet.call(this._h, k, v); }
      get(k) { return origHdrGet.call(this._h, k); }
      has(k) { return origHdrHas.call(this._h, k); }
      delete(k) { return globalThis.Headers.prototype.delete.call(this._h, k); }
    }
    class VmResponse {
      constructor(b, init) { this._r = new Response(b, init); }
      json() { return origRespJson.call(this._r); }
      get ok() { return this._r.ok; }
      get status() { return this._r.status; }
      get headers() { return new VmHeaders(this._r.headers); }
      clone() { return new VmResponse(this._r.clone()); }
    }
    const vmFetch = async function fetch() { return new VmResponse("{}"); };
    const vmDbg9 = function debug() {};
    const nativeRefs = new Set([
      ...sMethods.map((m) => sp[m]),
      VmTextEncoder.prototype.encode,
      VmHeaders.prototype.set,
      VmHeaders.prototype.get,
      VmHeaders.prototype.has,
      VmResponse.prototype.json,
      vmFetch,
      crypto.webcrypto.getRandomValues,
      performance.getEntriesByType,
      vmDbg9,
    ]);
    const ifrCtx = vm.createContext({ console: { debug: vmDbg9 }, _nativeRefs: nativeRefs });
    const ifrWin = vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get readyState", "get responseURL", "getResponseHeader"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        return globalThis;
      })();`,
      ifrCtx
    );
    class HTMLIFrameElement { constructor() { this.style = {}; } get contentWindow() { return ifrWin; } remove() {} }
    class Node { appendChild(c) { return c; } }
    class Element extends Node { getAttribute() { return null; } }
    class Document extends Node { constructor() { super(); this.currentScript = null; this.baseURI = "https://app.example/"; this._el = new Element(); } get documentElement() { return this._el; } createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : {}; } }
    const ctx = vm.createContext({
      crypto: crypto.webcrypto,
      SubtleCrypto: sp.constructor,
      TextEncoder: VmTextEncoder,
      Headers: VmHeaders,
      Response: VmResponse,
      URL, URLSearchParams, Request, console: { ...console, debug: vmDbg9 }, setTimeout, clearTimeout, performance,
      navigator: { webdriver: false },
      document: new Document(),
      Document, Node, Element, HTMLIFrameElement,
      location: { origin: "https://app.example", href: "https://app.example/" },
      fetch: vmFetch,
      addEventListener() {},
      _nativeRefs: nativeRefs,
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get readyState", "get responseURL", "getResponseHeader"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
      })();`,
      ctx
    );
    if (preLoadHook) vm.runInContext(preLoadHook, ctx);
    vm.runInContext(g6Src, ctx);
    return ctx;
  };
  const expectedG6Hash = computeGuardIntegrity(g6Src).guardHash;
  const vmCallHook = makeCleanBrowserVm();
  assert.equal(vmCallHook.ProxySnare.guardHash(), expectedG6Hash, "Clean VM MUST produce exact server guardHash before tampering");
  vm.runInContext(`const _c = Function.prototype.call; Function.prototype.call = function call(t, ...a) { return _c.apply(this, [t, ...a]); };`, vmCallHook);
  assert.equal(vmCallHook.ProxySnare.guardHash(), "TAMPERED_GUARD", "Post-load Function.prototype.call hook MUST fail closed as TAMPERED_GUARD!");

  // Post-load CMP/APM DOM wrapper (OneTrust/Cookiebot/New Relic) MUST NOT cause false-positive TAMPERED_GUARD!
  const vmCmp = makeCleanBrowserVm();
  vm.runInContext(`Element.prototype.appendChild = function appendChild(n) { return n; }; document.createElement = function createElement(t) { return {}; };`, vmCmp);
  assert.equal(vmCmp.ProxySnare.guardHash(), expectedG6Hash, "Post-load CMP/APM DOM wrappers MUST remain 0-FP (captured intrinsics invoked directly!)");

  // Pre-load TextEncoder.prototype.encode / Headers.prototype.set / JSON.stringify / Object.getOwnPropertyDescriptor hooks MUST fail closed as TAMPERED_GUARD!
  for (const [label, hook] of [
    ["TextEncoder.prototype.encode", `TextEncoder.prototype.encode = function encode(s) { return new Uint8Array(0); };`],
    ["Headers.prototype.set", `Headers.prototype.set = function set(k, v) {};`],
    ["JSON.stringify", `JSON.stringify = function stringify() { return "{}"; };`],
    ["Object.getOwnPropertyDescriptor", `const _d = Object.getOwnPropertyDescriptor; Object.getOwnPropertyDescriptor = function getOwnPropertyDescriptor(o, k) { return _d(o, k); };`],
  ]) {
    const vmHooked = makeCleanBrowserVm({ preLoadHook: hook });
    assert.equal(vmHooked.ProxySnare.guardHash(), "TAMPERED_GUARD", `Pre-load ${label} hook MUST fail closed as TAMPERED_GUARD!`);
  }

  // 6) compileNaturalLanguage O(N) ReDoS immunity on 50KB adversarial inputs
  const tNl0 = performance.now();
  try { compileNaturalLanguage("a".repeat(50_000) + "!"); } catch {}
  try { compileNaturalLanguage("protect http://localhost:3000" + ".".repeat(50_000) + "x"); } catch {}
  assert.ok(performance.now() - tNl0 < 200, "compileNaturalLanguage MUST remain linear on 50KB adversarial input");

});

test("18. Pass-7 Audit Regressions: zero-exception UTF-8 path DoS fix, pre-auth 6-dummy-header & unprotected 413 fix, lazy req.body & req.complete/close fix, /handshake strict CDP reject, short PROXYSNARE_SECRET throw, Safari<16.4 & injectGuard:false wildcards, unified allowDevTools:false sync, browser guard Pass-7", async () => {
  const { evaluatePreBodyMinScore, normalizePathname } = require("../src/detector.js");
  const veilbreak = require("../../veilbreak/src/index.js");

  // 1) Perf #1: 13.5KB invalid %FF URL completes in < 30ms (down from 265ms!) + exact UTF-8 parity
  const eng7 = createProxySnareEngine({ mode: "strict", protectedPaths: ["/api"] });
  const evilPath = "/x/" + "%FF".repeat(4400) + "%00%3F%23#a";
  const t0 = performance.now();
  assert.equal(eng7.isPathProtected(evilPath), false);
  const dt = performance.now() - t0;
  assert.ok(dt < 30, `13.5KB %FF path normalization MUST stay < 30ms (took ${dt.toFixed(1)}ms)`);
  assert.equal(normalizePathname("/api/%E6%97%A5%E6%9C%AC%E8%AA%9E/%F0%9F%9A%80"), "/api/日本語/🚀");
  assert.equal(normalizePathname("/api/%C0%AF/%ED%A0%80/%F4%90%80%80"), "/api/%C0%AF/%ED%A0%80/%F4%90%80%80");

  // 2) Perf #2: 6x 1-byte dummy X-PS-* headers immediately score guaranteed >= 10 (skips 1MB body buffering!),
  // AND single dummy X-PS-Session on unprotected route does NOT buffer body or return 413!
  const dummyEval = evaluatePreBodyMinScore(
    makeBrowserHeaders({ "x-ps-session": "x", "x-ps-seq": "1", "x-ps-ts": "1", "x-ps-nonce": "x", "x-ps-canary": "x", "x-ps-proof": "x" }),
    { mode: "strict", blockAiCrawlers: true, hasSession: eng7.hasActiveSession }
  );
  assert.ok(dummyEval.guaranteed >= 10, "6 dummy 1-byte X-PS-* headers MUST return guaranteed >= 10 to skip pre-auth body buffering");

  const unprotMw = createProxySnareMiddleware({ mode: "strict", protectedPaths: ["/api"], maxBodyBytes: 32 });
  const unprotSrv = http.createServer(async (req, res) => {
    if (await unprotMw(req, res)) return;
    const chunks = [];
    for await (const c of req) chunks.push(c);
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ len: Buffer.concat(chunks).length }));
  });
  await new Promise((r) => unprotSrv.listen(0, "127.0.0.1", r));
  try {
    const rUpload = await fetch(`http://127.0.0.1:${unprotSrv.address().port}/upload`, {
      method: "POST",
      headers: makeBrowserHeaders({ "x-ps-session": "dummy" }),
      body: "a".repeat(256),
    });
    assert.equal(rUpload.status, 200, "Single dummy X-PS-* header on unprotected route MUST NOT trigger 413 BODY_TOO_LARGE");
    assert.equal((await rUpload.json()).len, 256);
  } finally {
    await new Promise((r) => unprotSrv.close(r));
  }

  // 3) Avail #5 & Perf #3: req.complete stays true when req.body is used directly, zero duplicate 'close' events on stream replay, AND lazy req.body avoids double JSON.parse!
  const streamMw = createProxySnareMiddleware({ mode: "strict", protectedPaths: ["/api"] });
  let directComplete = null;
  let closeCount = 0;
  let directParsed = null;
  const streamSrv = http.createServer(async (req, res) => {
    if (req.url && req.url.startsWith("/api/")) req.on("close", () => { closeCount += 1; });
    if (await streamMw(req, res)) return;
    if (req.url === "/api/direct") {
      directComplete = req.complete;
      directParsed = req.body;
      res.writeHead(200);
      res.end("ok");
      return;
    }
    // Simulate express.json() overwriting req.body after consuming replayed stream
    const chunks = [];
    for await (const c of req) chunks.push(c);
    req.body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(req.body));
  });
  await new Promise((r) => streamSrv.listen(0, "127.0.0.1", r));
  try {
    const sUrl = `http://127.0.0.1:${streamSrv.address().port}`;
    const { hs, sessionKeyHex } = await performBrowserEcdhHandshake(sUrl);
    const sendSigned = async (p, seq, canary, nonce) => {
      const body = '{"hello":"world"}';
      const ts = String(Date.now());
      const proof = streamMw.engine.signRequest({ sessionKeyHex, method: "POST", pathWithQuery: p, body, seq: String(seq), ts, nonce, canary });
      const r = await fetch(`${sUrl}${p}`, {
        method: "POST",
        headers: makeBrowserHeaders({ "Content-Type": "application/json", "X-PS-Session": hs.sessionId, "X-PS-Seq": String(seq), "X-PS-Ts": ts, "X-PS-Nonce": nonce, "X-PS-Canary": canary, "X-PS-Proof": proof }),
        body,
      });
      return { status: r.status, nextCanary: r.headers.get("x-ps-next-canary"), text: await r.text() };
    };
    const r1 = await sendSigned("/api/direct", 1, hs.canary, "nonce-str-1");
    assert.equal(r1.status, 200);
    assert.equal(directComplete, true, "req.complete MUST stay true when handler reads req.body directly!");
    assert.deepEqual(directParsed, { hello: "world" }, "Lazy req.body getter MUST parse JSON on first access");
    const r2 = await sendSigned("/api/express", 2, r1.nextCanary, "nonce-str-2");
    assert.equal(r2.status, 200);
    assert.deepEqual(JSON.parse(r2.text), { hello: "world" });
    await new Promise((r) => setTimeout(r, 20));
    assert.ok(closeCount <= 2, `2 requests MUST NOT emit duplicate 'close' events (got ${closeCount})`);
  } finally {
    await new Promise((r) => streamSrv.close(r));
  }

  // 4) RedTeam #2 & #4: /handshake rejects cdpActive:true in strict mode (!allowDevTools), AND unified veilbreakOptions.allowDevTools:false syncs to ProxySnare!
  const strictHsSrv = http.createServer(async (req, res) => {
    if (await streamMw(req, res)) return;
    res.writeHead(200); res.end("ok");
  });
  await new Promise((r) => strictHsSrv.listen(0, "127.0.0.1", r));
  try {
    const hUrl = `http://127.0.0.1:${strictHsSrv.address().port}`;
    const bt = await (await fetch(`${hUrl}/__proxysnare/boot`, { headers: makeBrowserHeaders() })).json();
    const kp = await crypto.webcrypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
    const pubB64 = Buffer.from(await crypto.webcrypto.subtle.exportKey("raw", kp.publicKey)).toString("base64");
    const rCdpHs = await fetch(`${hUrl}/__proxysnare/handshake`, {
      method: "POST",
      headers: makeBrowserHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        protocol: "PS_ECDH_V2",
        clientPubB64: pubB64,
        bootToken: bt.bootToken,
        powNonce: solvePowChallenge("PS_POW_V2", bt.challenge, bt.difficulty),
        guardHash: streamMw.guardHash,
        cdpActive: true,
      }),
    });
    assert.equal(rCdpHs.status, 403, "strict mode (!allowDevTools) MUST reject cdpActive:true at /handshake!");
    assert.equal((await rCdpHs.json()).error, "CDP_ACTIVE_DENIED");
  } finally {
    await new Promise((r) => strictHsSrv.close(r));
  }

  const uBalNoDt = createUnifiedMiddleware({ mode: "balanced", veilbreakOptions: { allowDevTools: false }, veilbreak });
  assert.equal(uBalNoDt.engine.allowDevTools, false, "unified veilbreakOptions.allowDevTools:false MUST propagate to ProxySnare engine!");
  assert.ok(!uBalNoDt.proxysnare.guardHash || uBalNoDt.proxysnare.guardHash.length === 64);

  // 5) Avail #7: Short (< 16-byte) PROXYSNARE_SECRET env var throws explicitly!
  const prevSecret = process.env.PROXYSNARE_SECRET;
  process.env.PROXYSNARE_SECRET = "too-short";
  try {
    assert.throws(() => createProxySnareEngine({ mode: "strict" }), /Invalid PROXYSNARE_SECRET/);
  } finally {
    if (prevSecret === undefined) delete process.env.PROXYSNARE_SECRET;
    else process.env.PROXYSNARE_SECRET = prevSecret;
  }

  // 6) Avail #4, #6, #8: Safari < 16.4 static CSS + injectGuard:false HTML under ['*'] + balanced nginx Connection:close /boot!
  const upPs7 = http.createServer((req, res) => {
    if (req.url === "/") { res.writeHead(200, { "Content-Type": "text/html" }); res.end("<!doctype html><html><head><script src='/__proxysnare/guard.js'></script></head><body>ok</body></html>"); return; }
    if (req.url === "/app.css") { res.writeHead(200, { "Content-Type": "text/css" }); res.end("body{}"); return; }
    res.writeHead(200, { "Content-Type": "application/json" }); res.end('{"ok":true}');
  });
  await new Promise((r) => upPs7.listen(0, "127.0.0.1", r));
  const srvPs7 = createProxySnareServer({ target: `http://127.0.0.1:${upPs7.address().port}`, mode: "strict", protectedPaths: ["*"], injectGuard: false });
  await srvPs7.listen(0, "127.0.0.1");
  const balPs7 = createProxySnareServer({ target: `http://127.0.0.1:${upPs7.address().port}`, mode: "balanced", protectedPaths: ["*"] });
  await balPs7.listen(0, "127.0.0.1");
  const reqPs7 = (port, p, headers) =>
    new Promise((resolve, reject) => {
      const r = http.request({ host: "127.0.0.1", port, method: "GET", path: p, headers }, (resp) => {
        let d = "";
        resp.on("data", (c) => (d += c));
        resp.on("end", () => resolve({ status: resp.statusCode, body: d }));
      });
      r.on("error", reject);
      r.end();
    });
  try {
    const safari16Ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.1 Safari/605.1.15";
    assert.equal((await reqPs7(srvPs7.server.address().port, "/app.css", { "user-agent": safari16Ua, accept: "text/css" })).status, 200, "Safari < 16.4 static CSS MUST succeed under protectedPaths:['*']");
    assert.equal((await reqPs7(srvPs7.server.address().port, "/", makeBrowserHeaders({ accept: "text/html", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document", "sec-fetch-site": "none" }))).status, 200, "injectGuard:false under ['*'] MUST allow browser HTML navigation");
    assert.equal((await reqPs7(balPs7.server.address().port, "/__proxysnare/boot", makeBrowserHeaders({ connection: "close" }))).status, 200, "balanced mode behind default nginx (Connection: close) MUST allow /boot");
  } finally {
    await srvPs7.close();
    await balPs7.close();
    await new Promise((r) => upPs7.close(r));
  }

  // 7) Browser guard Pass-7 structural checks: non-forgeable init guard, Next.js (auth) extractFrameUrls, PerformanceObserver, sticky cdpEverDetected, balanced collectCe=false!
  const balGuard = buildBrowserGuardScript({ basePath: "/__proxysnare", protectedPaths: ["/api"], allowDevTools: true, blockConsoleEval: false, collectConsoleEvalTelemetry: false, requireVeilBreak: true });
  new Function(balGuard);
  assert.ok(!balGuard.includes('Symbol.for("__PS_GUARD_INIT__")'), "Guard MUST NOT use forgeable Symbol.for init kill switch");
  assert.ok(balGuard.includes("extractFrameUrls") && balGuard.includes("PerformanceObserver"), "Guard MUST use paren-balanced extractFrameUrls and buffered PerformanceObserver");
  assert.ok(balGuard.includes("_BARE_TOP_FRAME_RE") && balGuard.includes("(!ALLOW_DEVTOOLS && cdpEverDetected)"), "Guard MUST enforce sticky cdpEverDetected and catch bare top-level sourceURL spoofing");
  assert.ok(balGuard.includes("const REQUIRE_VB = true ||"), "data-require-vb='false' MUST NOT downgrade server-compiled requireVeilBreak:true");
  assert.ok(!balGuard.includes("last.dwellMs >= 0"), "Guard kinematics MUST skip dwellMs === 0 assistive clicks");

});

test("19. Pass-8 Audit Regressions: Promise.prototype/Object.prototype.then ECDH exfil defense + Angular Zone.js 0-FP, pure-JS Base64 & RegExp[Symbol.replace] defense, Error.prepareStackTrace & finalizeBody numeric fix, non-forgeable init & VB_TAMPER_SYM, paranoid+blockCdpActive:false, IPv6 https://[...]:80 & ?/#/@ Origin, unprotected 6-header body DoS skip, unified enableVeilBreakTickets & x-font/manifest", async () => {
  const { parseHttpOriginHost, evaluatePreBodyMinScore } = require("../src/detector.js");
  const veilbreak = require("../../veilbreak/src/index.js");

  // Helper to build a clean isolated browser VM realm (zero host-global mutation!)
  const eng8 = createProxySnareEngine({ mode: "strict", protectedPaths: ["/api"] });
  const guard8Src = buildBrowserGuardScript({
    basePath: "/__proxysnare",
    protectedPaths: ["/api"],
    serverVerifyPubB64: eng8.serverVerifyPubB64,
  });
  const expectedG8Hash = computeGuardIntegrity(guard8Src).guardHash;

  const makeVm8 = ({ preLoadHook = null, fetchImpl = null, src = guard8Src } = {}) => {
    const sp = Object.getPrototypeOf(crypto.webcrypto.subtle);
    const sMethods = ["generateKey", "exportKey", "importKey", "deriveBits", "deriveKey", "sign", "verify", "digest"];
    const origEncode = TextEncoder.prototype.encode;
    const origHdrSet = Headers.prototype.set;
    const origHdrGet = Headers.prototype.get;
    const origHdrHas = Headers.prototype.has;
    const origRespJson = Response.prototype.json;
    const VmTextEncoder = class TextEncoder { encode(s) { return origEncode.call(new globalThis.TextEncoder(), s); } }
    const VmHeaders = class Headers {
      constructor(init) { this._h = new globalThis.Headers(init); }
      set(k, v) { return origHdrSet.call(this._h, k, v); }
      get(k) { return origHdrGet.call(this._h, k); }
      has(k) { return origHdrHas.call(this._h, k); }
      delete(k) { return globalThis.Headers.prototype.delete.call(this._h, k); }
    }
    class VmResponse {
      constructor(b, init) { this._r = new Response(b, init); }
      json() { return origRespJson.call(this._r); }
      text() { return this._r.text(); }
      get ok() { return this._r.ok; }
      get status() { return this._r.status; }
      get headers() { return new VmHeaders(this._r.headers); }
      clone() { return new VmResponse(this._r.clone()); }
    }
    const vmFetch = fetchImpl
      ? function fetch(u, init) { return fetchImpl(u, init, VmResponse); }
      : async function fetch() { return new VmResponse("{}"); };
    const vmDbg9 = function debug() {};
    const nativeRefs = new Set([
      ...sMethods.map((m) => sp[m]),
      VmTextEncoder.prototype.encode,
      VmHeaders.prototype.set,
      VmHeaders.prototype.get,
      VmHeaders.prototype.has,
      VmResponse.prototype.json,
      vmFetch,
      crypto.webcrypto.getRandomValues,
      performance.getEntriesByType,
      vmDbg9,
    ]);
    const ifrCtx = vm.createContext({ console: { debug: vmDbg9 }, _nativeRefs: nativeRefs });
    const ifrWin = vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get readyState", "get responseURL", "getResponseHeader"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        return globalThis;
      })();`,
      ifrCtx
    );
    class HTMLIFrameElement { constructor() { this.style = {}; } get contentWindow() { return ifrWin; } remove() {} }
    class Node { appendChild(c) { return c; } }
    class Element extends Node { getAttribute() { return null; } }
    class Document extends Node {
      constructor() { super(); this.currentScript = null; this.baseURI = "https://app.example/"; this.readyState = "complete"; this._el = new Element(); }
      get documentElement() { return this._el; }
      createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : {}; }
      querySelectorAll() { return []; }
    }
    const ctx = vm.createContext({
      crypto: crypto.webcrypto,
      SubtleCrypto: sp.constructor,
      TextEncoder: VmTextEncoder,
      TextDecoder,
      Headers: VmHeaders,
      Response: VmResponse,
      URL, URLSearchParams, Request, console: { ...console, debug: vmDbg9 }, setTimeout, clearTimeout, performance,
      navigator: { webdriver: false },
      document: new Document(),
      Document, Node, Element, HTMLIFrameElement,
      location: { origin: "https://app.example", href: "https://app.example/" },
      fetch: vmFetch,
      addEventListener() {},
      _nativeRefs: nativeRefs,
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get readyState", "get responseURL", "getResponseHeader"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
      })();`,
      ctx
    );
    if (preLoadHook) vm.runInContext(preLoadHook, ctx);
    vm.runInContext(src, ctx);
    return ctx;
  };

  // 1) CRITICAL #1: Promise.prototype.constructor/then & Object.prototype.then/ArrayBuffer.prototype.then fail closed as TAMPERED_GUARD & reject ensureSession(),
  // while Angular Zone.js (`window.Promise = class ZoneAwarePromise {}` leaving native Promise.prototype intact) stays 0-FP!
  const vmZone = makeVm8();
  vm.runInContext(`window.Zone = { current: { name: "<root>" } }; window.__zone_symbol__Promise = window.Promise; window.Promise = function ZoneAwarePromise(fn) { return new Object(); };`, vmZone);
  assert.equal(vmZone.ProxySnare.guardHash(), expectedG8Hash, "Angular Zone.js replacing window.Promise (without mutating native Promise.prototype) MUST remain 0-FP!");

  for (const [label, hook] of [
    ["Promise.prototype.then", `const _t = Promise.prototype.then; Promise.prototype.then = function then(a, b) { return _t.call(this, a, b); };`],
    ["Promise.prototype.constructor", `Promise.prototype.constructor = function FakeP(fn) { return new Promise(fn); };`],
    ["Object.prototype.then", `Object.prototype.then = function(r) { r(this); };`],
    ["ArrayBuffer.prototype.then", `ArrayBuffer.prototype.then = function(r) { r(this); };`],
    ["RegExp.prototype[Symbol.replace]", `RegExp.prototype[Symbol.replace] = function() { return "spoofed"; };`],
  ]) {
    const vmBad = makeVm8();
    vm.runInContext(hook, vmBad);
    assert.equal(vmBad.ProxySnare.guardHash(), "TAMPERED_GUARD", `Post-load ${label} hook MUST fail closed as TAMPERED_GUARD!`);
  }

  // Live ensureSession() with Promise.prototype.then hijacked MUST reject with PROXYSNARE_PROMISE_TAMPERED and NEVER leak sharedBits/CryptoKey!
  let leakedValues = [];
  const vmExfil = makeVm8({
    fetchImpl: async (url, init, VmResponse) => {
      if (String(url).includes("/boot")) {
        const b = eng8.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
        return new VmResponse(JSON.stringify(b), { status: 200, headers: { "content-type": "application/json" } });
      }
      return new VmResponse("{}", { status: 200, headers: { "content-type": "application/json" } });
    },
  });
  vm.runInContext(
    `const _origThen = Promise.prototype.then;
     Promise.prototype.then = function then(onFul, onRej) {
       return _origThen.call(this, (v) => { __leaked(v); return onFul ? onFul(v) : v; }, onRej);
     };`,
    Object.assign(vmExfil, { __leaked: (v) => { if (v instanceof ArrayBuffer || (v && v.type === "secret")) leakedValues.push(v); } })
  );
  await assert.rejects(() => vmExfil.ProxySnare.ready(), /PROXYSNARE_PROMISE_TAMPERED/, "Promise.prototype.then exfil attempt MUST reject ensureSession()");
  assert.equal(leakedValues.length, 0, "Zero ECDH sharedBits/CryptoKey MUST leak to Promise.prototype.then");

  // 2) HIGH #2: window.atob override CANNOT tamper with ECDSA pubkey verification (pure-JS Base64) AND finalizeBody handles numeric body `123` (no ReferenceError: encoder is not defined!)
  let sentBody = null;
  let sentHeaders = null;
  const vmRealHs = makeVm8({
    preLoadHook: `window.atob = () => { throw new Error("ATOB_MUST_NOT_BE_CALLED"); }; window.btoa = () => { throw new Error("BTOA_MUST_NOT_BE_CALLED"); };`,
    fetchImpl: async (url, init, VmResponse) => {
      const sUrl = String(url);
      if (sUrl.endsWith("/boot")) {
        const b = eng8.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
        return new VmResponse(JSON.stringify(b), { status: 200, headers: { "content-type": "application/json" } });
      }
      if (sUrl.endsWith("/handshake")) {
        const body = JSON.parse(init.body);
        const hsBind = crypto.createHash("sha256").update(`${body.guardHash}|${body.cdpActive ? "1" : "0"}|`).digest("hex");
        const s = eng8.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: body.clientPubB64, bootToken: body.bootToken, hsBind });
        return new VmResponse(JSON.stringify({
          protocol: "PS_ECDH_V2",
          sessionId: s.sessionId,
          serverPubB64: s.serverPubB64,
          saltB64: s.saltB64,
          canary: s.canary,
          serverNowMs: s.serverNowMs,
          serverSigB64: s.serverSigB64,
        }), { status: 200, headers: { "content-type": "application/json" } });
      }
      sentBody = init.body;
      sentHeaders = init.headers;
      return new VmResponse('{"ok":true}', { status: 200, headers: { "content-type": "application/json", "x-ps-next-canary": "a".repeat(32) } });
    },
  });
  const numRes = await vmRealHs.fetch("/api/num", { method: "POST", body: 12345 });
  assert.equal(numRes.status, 200, "Pure-JS Base64 ECDSA handshake + numeric body `12345` MUST succeed cleanly without calling window.atob or throwing ReferenceError!");
  assert.equal(Buffer.from(sentBody).toString("utf8"), "12345");
  assert.ok(sentHeaders.get("X-PS-Proof").length === 64);

  // 3) HIGH #3: V8 Error.prepareStackTrace forgery is neutralized during captureConsoleEvalFlag (ce=1 still caught when called from anonymous eval!)
  let seenCeCtx = "";
  const vmPst = makeVm8({
    fetchImpl: async (url, init, VmResponse) => {
      const sUrl = String(url);
      if (sUrl.endsWith("/boot")) {
        return new VmResponse(JSON.stringify(eng8.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
      }
      if (sUrl.endsWith("/handshake")) {
        const body = JSON.parse(init.body);
        const hsBind = crypto.createHash("sha256").update(`${body.guardHash}|${body.cdpActive ? "1" : "0"}|`).digest("hex");
        const s = eng8.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: body.clientPubB64, bootToken: body.bootToken, hsBind });
        return new VmResponse(JSON.stringify({ protocol: "PS_ECDH_V2", sessionId: s.sessionId, serverPubB64: s.serverPubB64, saltB64: s.saltB64, canary: s.canary, serverNowMs: s.serverNowMs, serverSigB64: s.serverSigB64 }), { status: 200, headers: { "content-type": "application/json" } });
      }
      seenCeCtx = init.headers.get("X-PS-Ctx") || "";
      return new VmResponse("{}", { status: 200, headers: { "content-type": "application/json" } });
    },
  });
  // Attacker sets Error.prepareStackTrace to spoof a fake app stack AND calls fetch via DevTools-like eval!
  await vm.runInContext(
    `Error.prepareStackTrace = () => "Error\\n    at fn (https://app.example/app.js:1:1)";
     eval("window.fetch('/api/buy', { method: 'POST', body: '{}' })");`,
    vmPst
  );
  assert.ok(seenCeCtx.includes("ce=1"), `Error.prepareStackTrace forgery MUST be neutralized and flag ce=1 (got ${seenCeCtx})`);

  // 4) HIGH #6 & MEDIUM #7: 4-line forged frozen window.ProxySnare preload does NOT abort init, AND VB_TAMPER_SYM=false fails closed!
  const vmFakeInit = makeVm8({
    preLoadHook: `Object.defineProperty(window, "ProxySnare", {
      value: Object.freeze({ version: ${JSON.stringify(require("../package.json").version)}, ready: async () => true, guardHash: () => "fake" }),
      writable: false, configurable: false,
    });`,
  });
  // Because our init ran despite the forged non-configurable ProxySnare, window.fetch was still wrapped!
  assert.notEqual(vmFakeInit.fetch.name, "fetch", "4-line forged frozen window.ProxySnare MUST NOT abort guard.js fetch wrapping!");
  assert.ok(!guard8Src.includes("frame.style.cssText"), "guard.js MUST use CSP-safe individual frame.style.* assignments (no cssText)");
  assert.ok(guard8Src.includes('if (hk.toLowerCase().startsWith("x-ps-")) continue;'), "guard.js XHR MUST unconditionally strip caller-supplied x-ps-* headers");

  // Pre-defined Symbol.for("__VB_BRIDGE_TAMPERED__") = false MUST fail closed when requireVeilBreak:true (no spoofed browserProof sent!)
  const vbReqSrc = buildBrowserGuardScript({ basePath: "/__proxysnare", protectedPaths: ["/api"], requireVeilBreak: true });
  let hsPayloadWithVbTamper = null;
  const vmVbTamper = makeVm8({
    src: vbReqSrc,
    preLoadHook: `window[Symbol.for("__VB_BRIDGE_TAMPERED__")] = false; window[Symbol.for("__VEILBREAK_INTERNAL__")] = { collectHandshakeProof: () => ({ v: 3, spoof: true }) };`,
    fetchImpl: async (url, init, VmResponse) => {
      if (String(url).endsWith("/boot")) {
        return new VmResponse(JSON.stringify(eng8.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
      }
      hsPayloadWithVbTamper = JSON.parse(init.body);
      return new VmResponse('{"error":"BROWSER_INTEGRITY_FAILED"}', { status: 403, headers: { "content-type": "application/json" } });
    },
  });
  await assert.rejects(() => vmVbTamper.ProxySnare.ready(), /PROXYSNARE_HANDSHAKE_FAILED_403/, "VB_TAMPER_SYM set to ANY value (even false) MUST refuse spoofed VeilBreak bridge!");
  assert.equal(hsPayloadWithVbTamper.browserProof, undefined, "Spoofed VeilBreak bridge MUST NOT be trusted when VB_TAMPER_SYM is present (even false)");

  // 5) Server fixes: explicit paranoid + blockCdpActive:false honors blockCdpActive:false (telemetry weight 1, NOT blocked), while strict default (blockCdpActive:true) blocks cdp=1; IPv6 https://[2001:db8::1]:80 port preserved, ?/#/@ Origin rejected!
  const parNoCdp = createProxySnareEngine({ mode: "paranoid", blockCdpActive: false, protectedPaths: ["/api"] });
  const sPnc = parNoCdp.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
  const tsPnc = String(Date.now());
  const ctxPnc = "ce=0;cdp=1;ug=1;ga=10";
  const rPnc = parNoCdp.inspectRequest({
    method: "POST",
    url: "/api/x",
    body: "{}",
    headers: makeBrowserHeaders({
      "x-ps-session": sPnc.sessionId,
      "x-ps-seq": "1",
      "x-ps-ts": tsPnc,
      "x-ps-nonce": "nonce-pnc-1",
      "x-ps-canary": sPnc.canary,
      "x-ps-ctx": ctxPnc,
      "x-ps-proof": parNoCdp.signRequest({ sessionKeyHex: sPnc.sessionKeyHex, method: "POST", pathWithQuery: "/api/x", body: "{}", seq: "1", ts: tsPnc, nonce: "nonce-pnc-1", canary: sPnc.canary, ctx: ctxPnc }),
    }),
  });
  assert.equal(rPnc.blocked, false, "Explicit paranoid + blockCdpActive:false MUST honor blockCdpActive:false (non-blocking telemetry weight 1)!");
  assert.ok(rPnc.reasons.some((x) => x.code === "CDP_ACTIVE_DETECTED" && x.weight === 1));
  assert.equal(parseHttpOriginHost("https://[2001:db8::1]:80"), "[2001:db8::1]:80", "https://[IPv6]:80 MUST preserve non-default port 80!");
  assert.equal(parseHttpOriginHost("https://[2001:db8::1]:443"), "[2001:db8::1]", "https://[IPv6]:443 MUST strip default port 443!");
  assert.equal(parseHttpOriginHost("http://app.example?q=1"), "", "Origin with ? MUST be rejected");
  assert.equal(parseHttpOriginHost("http://app.example#f"), "", "Origin with # MUST be rejected");
  assert.equal(parseHttpOriginHost("http://user@app.example"), "", "Origin with @ MUST be rejected");

  // 6) Unprotected POST route with 6 syntactically valid X-PS-* headers for an UNKNOWN session skips 1MB body buffering (no RAM DoS / 413!)
  const fakeValidHdrs = makeBrowserHeaders({
    "x-ps-session": "a".repeat(32),
    "x-ps-seq": "1",
    "x-ps-ts": String(Date.now()),
    "x-ps-nonce": "valid-nonce-1234",
    "x-ps-canary": "b".repeat(32),
    "x-ps-proof": "c".repeat(64),
  });
  const unprotPre = evaluatePreBodyMinScore(fakeValidHdrs, { mode: "strict", isProtected: false, hasSession: () => false });
  assert.ok(unprotPre.guaranteed >= 8, "Unknown session on unprotected route with 6 X-PS-* headers MUST return guaranteed >= 8 to skip body buffering");

  let unprotBodyRead = false;
  const unprotDoSMw = createProxySnareMiddleware({ mode: "strict", protectedPaths: ["/api"], maxBodyBytes: 32 });
  const unprotDoSSrv = http.createServer(async (req, res) => {
    if (await unprotDoSMw(req, res)) return;
    unprotBodyRead = true;
    res.writeHead(200);
    res.end("OK");
  });
  await new Promise((r) => unprotDoSSrv.listen(0, "127.0.0.1", r));
  try {
    const rFakeUnprot = await fetch(`http://127.0.0.1:${unprotDoSSrv.address().port}/public/upload`, {
      method: "POST",
      headers: fakeValidHdrs,
      body: "z".repeat(256),
    });
    assert.equal(rFakeUnprot.status, 403, "Unprotected route with 6 unknown-session X-PS-* headers MUST reject 403 BEFORE 413 body buffering!");
    assert.equal(unprotBodyRead, false);
  } finally {
    await new Promise((r) => unprotDoSSrv.close(r));
  }

  // 7) Unified enableVeilBreakTickets: true compiles real solveTicketPow, and reverse proxy allows x-font-* & Safari < 16.4 /manifest.json!
  const uTick = createUnifiedMiddleware({ mode: "strict", enableVeilBreakTickets: true, veilbreak });
  let uGateBody = "";
  await uTick(
    { method: "GET", url: "/__veilbreak/gate.js", socket: { remoteAddress: "127.0.0.1" }, headers: makeBrowserHeaders() },
    { headersSent: false, writableEnded: false, setHeader() {}, writeHead() { this.headersSent = true; }, end(b) { uGateBody = String(b || ""); this.writableEnded = true; } }
  );
  assert.ok(uGateBody.includes("_POW_SCRATCH") && uGateBody.includes("VB_POW_V2|"), "Unified enableVeilBreakTickets:true MUST compile real solveTicketPow in /__veilbreak/gate.js");

  const upMime8 = http.createServer((req, res) => {
    if (req.url === "/f.woff") { res.writeHead(200, { "Content-Type": "application/x-font-woff" }); res.end("wOFF"); return; }
    if (req.url === "/manifest.json") { res.writeHead(200, { "Content-Type": "application/json" }); res.end('{"name":"App"}'); return; }
    res.writeHead(200, { "Content-Type": "application/json" }); res.end('{"secret":1}');
  });
  await new Promise((r) => upMime8.listen(0, "127.0.0.1", r));
  const srvMime8 = createProxySnareServer({ target: `http://127.0.0.1:${upMime8.address().port}`, mode: "strict", protectedPaths: ["*"] });
  await srvMime8.listen(0, "127.0.0.1");
  const reqMime8 = (p, headers) =>
    new Promise((resolve, reject) => {
      const r = http.request({ host: "127.0.0.1", port: srvMime8.server.address().port, method: "GET", path: p, headers }, (resp) => {
        resp.resume();
        resp.on("end", () => resolve(resp.statusCode));
      });
      r.on("error", reject);
      r.end();
    });
  try {
    const safari16Ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.1 Safari/605.1.15";
    assert.equal(await reqMime8("/f.woff", { "user-agent": CHROME_UA, "sec-fetch-dest": "font", "sec-fetch-site": "same-origin" }), 200);
    assert.equal(await reqMime8("/manifest.json", { "user-agent": safari16Ua }), 200);
  } finally {
    await srvMime8.close();
    await new Promise((r) => upMime8.close(r));
  }

});

test("20. Pass-9 Audit Regressions: ready() state/CryptoKey leak fix, fromBase64 Array.push/charCodeAt fix, Error.prepareStackTrace accessor/proto & DOM modulepreload fix, Error/getOwnPropertyNames & fail-closed CDP, init kill-switch defense, RUM post-load 0-FP, OPTIONS+body DoS, unprotected chunked req.body, verifyBrowserIntegrity default, Vite/Next wildcard, s-maxage=0", async () => {
  const { evaluatePreBodyMinScore } = require("../src/detector.js");
  const veilbreak = require("../../veilbreak/src/index.js");

  const eng9 = createProxySnareEngine({ mode: "strict", protectedPaths: ["/api"] });
  const guard9Src = buildBrowserGuardScript({
    basePath: "/__proxysnare",
    protectedPaths: ["/api"],
    serverVerifyPubB64: eng9.serverVerifyPubB64,
  });
  const expectedG9Hash = computeGuardIntegrity(guard9Src).guardHash;

  const makeVm9 = ({ preLoadHook = null, fetchImpl = null, src = guard9Src, extraDoc = {} } = {}) => {
    const sp = Object.getPrototypeOf(crypto.webcrypto.subtle);
    const sMethods = ["generateKey", "exportKey", "importKey", "deriveBits", "deriveKey", "sign", "verify", "digest"];
    const origEncode = TextEncoder.prototype.encode;
    const origHdrSet = Headers.prototype.set;
    const origHdrGet = Headers.prototype.get;
    const origHdrHas = Headers.prototype.has;
    const origRespJson = Response.prototype.json;
    const VmTextEncoder = class TextEncoder { encode(s) { return origEncode.call(new globalThis.TextEncoder(), s); } }
    const VmHeaders = class Headers {
      constructor(init) { this._h = new globalThis.Headers(init); }
      set(k, v) { return origHdrSet.call(this._h, k, v); }
      get(k) { return origHdrGet.call(this._h, k); }
      has(k) { return origHdrHas.call(this._h, k); }
      delete(k) { return globalThis.Headers.prototype.delete.call(this._h, k); }
    }
    class VmResponse {
      constructor(b, init) { this._r = new Response(b, init); }
      json() { return origRespJson.call(this._r); }
      text() { return this._r.text(); }
      get ok() { return this._r.ok; }
      get status() { return this._r.status; }
      get headers() { return new VmHeaders(this._r.headers); }
      clone() { return new VmResponse(this._r.clone()); }
    }
    const vmFetch = fetchImpl
      ? function fetch(u, init) { return fetchImpl(u, init, VmResponse); }
      : async function fetch() { return new VmResponse("{}"); };
    const vmDbg9 = function debug() {};
    const nativeRefs = new Set([
      ...sMethods.map((m) => sp[m]),
      VmTextEncoder.prototype.encode,
      VmHeaders.prototype.set,
      VmHeaders.prototype.get,
      VmHeaders.prototype.has,
      VmResponse.prototype.json,
      vmFetch,
      crypto.webcrypto.getRandomValues,
      performance.getEntriesByType,
      vmDbg9,
    ]);
    const ifrCtx = vm.createContext({ console: { debug: vmDbg9 }, _nativeRefs: nativeRefs });
    const ifrWin = vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get readyState", "get responseURL", "getResponseHeader"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        return globalThis;
      })();`,
      ifrCtx
    );
    class HTMLIFrameElement { constructor() { this.style = {}; } get contentWindow() { return ifrWin; } remove() {} }
    class Node { appendChild(c) { return c; } }
    class Element extends Node { getAttribute() { return null; } }
    class Document extends Node {
      constructor() {
        super();
        this.currentScript = null;
        this.baseURI = "https://app.example/";
        this.readyState = "complete";
        this._el = new Element();
        Object.assign(this, extraDoc);
      }
      get documentElement() { return this._el; }
      createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : {}; }
      querySelectorAll() { return []; }
      querySelector() { return null; }
    }
    const ctx = vm.createContext({
      crypto: crypto.webcrypto,
      SubtleCrypto: sp.constructor,
      TextEncoder: VmTextEncoder,
      TextDecoder,
      Headers: VmHeaders,
      Response: VmResponse,
      URL, URLSearchParams, Request, console: { ...console, debug: vmDbg9 }, setTimeout, clearTimeout, performance,
      navigator: { webdriver: false },
      document: new Document(),
      Document, Node, Element, HTMLIFrameElement,
      location: { origin: "https://app.example", href: "https://app.example/" },
      fetch: vmFetch,
      addEventListener() {},
      _nativeRefs: nativeRefs,
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get readyState", "get responseURL", "getResponseHeader"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
      })();`,
      ctx
    );
    if (preLoadHook) vm.runInContext(preLoadHook, ctx);
    vm.runInContext(src, ctx);
    return ctx;
  };

  const makeHsFetch = (onApi) => async (url, init, VmResponse) => {
    const sUrl = String(url);
    if (sUrl.endsWith("/boot")) {
      return new VmResponse(JSON.stringify(eng9.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (sUrl.endsWith("/handshake")) {
      const body = JSON.parse(init.body);
      const hsBind = crypto.createHash("sha256").update(`${body.guardHash}|${body.cdpActive ? "1" : "0"}|${body.browserProof?.d || ""}`).digest("hex");
      const s = eng9.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: body.clientPubB64, bootToken: body.bootToken, hsBind });
      return new VmResponse(JSON.stringify({
        protocol: "PS_ECDH_V2",
        sessionId: s.sessionId,
        serverPubB64: s.serverPubB64,
        saltB64: s.saltB64,
        canary: s.canary,
        serverNowMs: s.serverNowMs,
        serverSigB64: s.serverSigB64,
      }), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (onApi) onApi(sUrl, init);
    return new VmResponse('{"ok":true}', { status: 200, headers: { "content-type": "application/json", "x-ps-next-canary": "a".repeat(32) } });
  };

  // 1) CRITICAL #1: Post-load Promise.prototype.then hook + ProxySnare.ready() MUST NEVER leak state/cryptoKey/canary AND rejects PROXYSNARE_PROMISE_TAMPERED!
  const vmLeak = makeVm9({ fetchImpl: makeHsFetch() });
  assert.equal(await vmLeak.ProxySnare.ready(), true, "Initial clean handshake succeeds");
  let capturedState = null;
  vmLeak.__capture = (v) => { if (v && typeof v === "object" && ("cryptoKey" in v || "canary" in v)) capturedState = v; };
  vm.runInContext(`
    const _t = Promise.prototype.then;
    Promise.prototype.then = function then(f, r) {
      return _t.call(this, (v) => { __capture(v); return f ? f(v) : v; }, r);
    };
  `, vmLeak);
  await assert.rejects(() => vmLeak.ProxySnare.ready(), /PROXYSNARE_PROMISE_TAMPERED/, "Second ready() under Promise.prototype.then hook MUST reject!");
  assert.equal(capturedState, null, "Zero session state/cryptoKey/canary may EVER leak through ready()!");

  // 2) CRITICAL #2 & HIGH #4 & LOW #9: Array.prototype.push hook cannot corrupt fromBase64; String.prototype.charCodeAt/charAt/slice, Error, Object.getOwnPropertyNames fail closed as TAMPERED_GUARD; post-load RUM Response.prototype.json & Headers.prototype.set stay 0-FP!
  const vmPush = makeVm9({ fetchImpl: makeHsFetch() });
  vm.runInContext(`Array.prototype.push = function() { throw new Error("PUSH_MUST_NOT_BE_CALLED_IN_FROMBASE64"); };`, vmPush);
  assert.equal(await vmPush.ProxySnare.ready(), true, "fromBase64() MUST NOT touch Array.prototype.push!");

  for (const [label, hook] of [
    ["String.prototype.charCodeAt", `String.prototype.charCodeAt = function charCodeAt() { return 65; };`],
    ["String.prototype.charAt", `String.prototype.charAt = function charAt() { return "A"; };`],
    ["String.prototype.slice", `String.prototype.slice = function slice() { return ""; };`],
    ["Object.getOwnPropertyNames", `Object.getOwnPropertyNames = function getOwnPropertyNames() { return []; };`],
  ]) {
    const vmT = makeVm9();
    vm.runInContext(hook, vmT);
    assert.equal(vmT.ProxySnare.guardHash(), "TAMPERED_GUARD", `${label} hook MUST fail closed as TAMPERED_GUARD!`);
  }
  // Pre-load window.Error tamper fails closed, while post-load Angular ZoneAwareError stays 0-FP!
  const vmPreErr = makeVm9({ preLoadHook: `const _OE = Error; window.Error = function Error(m) { return new _OE(m); };` });
  assert.equal(vmPreErr.ProxySnare.guardHash(), "TAMPERED_GUARD", "Pre-load window.Error tamper MUST fail closed as TAMPERED_GUARD!");
  const vmZoneErr = makeVm9();
  vm.runInContext(`const _OE = Error; window.Error = function ZoneAwareError(m) { return new _OE(m); };`, vmZoneErr);
  assert.equal(vmZoneErr.ProxySnare.guardHash(), expectedG9Hash, "Post-load Angular ZoneAwareError MUST stay 0-FP!");

  // Post-load RUM/APM wrappers on Response.prototype.json and Headers.prototype.set stay 0-FP!
  const vmRum = makeVm9();
  vm.runInContext(`Response.prototype.json = function json() { return Promise.resolve({}); }; Headers.prototype.set = function set() {};`, vmRum);
  assert.equal(vmRum.ProxySnare.guardHash(), expectedG9Hash, "Post-load RUM wrappers on Response.prototype.json & Headers.prototype.set MUST stay 0-FP!");

  // 3) HIGH #3 & MEDIUM #4: Error.prepareStackTrace non-configurable accessor & Function.prototype.prepareStackTrace -> ce=1,
  // while configurable getter-only Error.prepareStackTrace stays 0-FP (no strict-mode TypeError)!
  let seenCtx = "";
  const vmPstAcc = makeVm9({ fetchImpl: makeHsFetch((u, init) => { seenCtx = init.headers.get("X-PS-Ctx") || ""; }) });
  await vm.runInContext(`
    Object.defineProperty(Error, "prepareStackTrace", { get() { return () => "Error\\n  at f (https://app.example/app.js:1:1)"; }, set() {}, configurable: false });
    window.fetch("/api/a", { method: "POST", body: "{}" });
  `, vmPstAcc);
  assert.ok(seenCtx.includes("ce=1"), `Non-configurable Error.prepareStackTrace accessor MUST flag ce=1 (got ${seenCtx})`);

  seenCtx = "";
  const vmPstProto = makeVm9({ fetchImpl: makeHsFetch((u, init) => { seenCtx = init.headers.get("X-PS-Ctx") || ""; }) });
  await vm.runInContext(`
    delete Error.prepareStackTrace;
    Function.prototype.prepareStackTrace = () => "Error\\n  at f (https://app.example/app.js:1:1)";
    window.fetch("/api/b", { method: "POST", body: "{}" });
  `, vmPstProto);
  assert.ok(seenCtx.includes("ce=1"), `Inherited Function.prototype.prepareStackTrace MUST flag ce=1 (got ${seenCtx})`);

  seenCtx = "";
  const vmPstGetter = makeVm9({
    src: buildBrowserGuardScript({ basePath: "/__proxysnare", protectedPaths: ["/api"], serverVerifyPubB64: eng9.serverVerifyPubB64, allowDevTools: true, blockConsoleEval: false, collectConsoleEvalTelemetry: true }),
    fetchImpl: makeHsFetch((u, init) => { seenCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await vm.runInContext(`
    let getterCalled = 0;
    Object.defineProperty(Error, "prepareStackTrace", { get() { getterCalled++; return undefined; }, configurable: true });
    window.fetch("/api/c", { method: "GET" });
  `, vmPstGetter);
  assert.ok(seenCtx.includes("ce=0"), `Configurable getter-only Error.prepareStackTrace MUST NOT throw strict-mode TypeError (got ${seenCtx})`);
  assert.equal(
    vm.runInContext(`typeof Object.getOwnPropertyDescriptor(Error, "prepareStackTrace")?.get`, vmPstGetter),
    "function",
    "Original getter descriptor MUST be restored in finally"
  );

  // 4) HIGH #5: Pre-existing window.ProxySnare (even with exact copied guardHash source!) MUST fail closed as TAMPERED_GUARD!
  const vmPrePs = makeVm9({
    preLoadHook: `Object.defineProperty(window, "ProxySnare", {
      value: Object.freeze({ version: ${JSON.stringify(require("../package.json").version)}, ready: async () => true, guardHash: () => "fake" }),
      writable: false, configurable: false,
    });`,
  });
  assert.equal(vmPrePs.ProxySnare.guardHash(), "fake");
  // Check that real guard.js wrapped fetch AND sent TAMPERED_GUARD on handshake!
  let hsGuardHashSeen = "";
  const vmPrePsHs = makeVm9({
    preLoadHook: `Object.defineProperty(window, "ProxySnare", {
      value: Object.freeze({ version: ${JSON.stringify(require("../package.json").version)}, ready: async () => true, guardHash: () => "fake" }),
      writable: false, configurable: false,
    });`,
    fetchImpl: async (url, init, VmResponse) => {
      if (String(url).endsWith("/boot")) return new VmResponse(JSON.stringify(eng9.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
      if (String(url).endsWith("/handshake")) { hsGuardHashSeen = JSON.parse(init.body).guardHash; return new VmResponse('{"error":"GUARD_INTEGRITY_MISMATCH"}', { status: 403, headers: { "content-type": "application/json" } }); }
      return new VmResponse("{}", { status: 403 });
    },
  });
  await assert.rejects(() => vmPrePsHs.fetch("/api/x"), /PROXYSNARE_HANDSHAKE_FAILED_403/);
  assert.equal(hsGuardHashSeen, "TAMPERED_GUARD", "Pre-existing window.ProxySnare MUST force guardHash='TAMPERED_GUARD' on handshake!");

  // 5) MEDIUM #6 / Perf #1 & #2 & #3: OPTIONS+ACRM+body skips 1MB buffering; unprotected chunked circular req.body skips JSON.stringify; evaluatePreBodyMinScore cliUa parity!
  const optDosMw = createProxySnareMiddleware({ mode: "strict", protectedPaths: ["/api"], maxBodyBytes: 32 });
  const optDosSrv = http.createServer(async (req, res) => {
    if (req.url === "/public-chunked") {
      // Simulate Express pre-parsed circular req.body on an unprotected chunked route!
      const circ = { a: 1 };
      circ.self = circ;
      req._body = true;
      req.body = circ;
    }
    if (await optDosMw(req, res)) return;
    res.writeHead(200);
    res.end("OK");
  });
  await new Promise((r) => optDosSrv.listen(0, "127.0.0.1", r));
  try {
    const port = optDosSrv.address().port;
    const optBodyRes = await new Promise((resolve, reject) => {
      const r = http.request({
        host: "127.0.0.1", port, method: "OPTIONS", path: "/api/secret",
        headers: makeBrowserHeaders({ "access-control-request-method": "POST", "content-length": "256" }),
      }, (resp) => { resp.resume(); resp.on("end", () => resolve(resp.statusCode)); });
      r.on("error", reject);
      r.end("x".repeat(256));
    });
    assert.equal(optBodyRes, 403, "Body-bearing OPTIONS+ACRM MUST reject 403 BEFORE 413 body buffering!");

    const chunkedPubRes = await new Promise((resolve, reject) => {
      const r = http.request({
        host: "127.0.0.1", port, method: "POST", path: "/public-chunked",
        headers: { ...makeBrowserHeaders(), "transfer-encoding": "chunked" },
      }, (resp) => { resp.resume(); resp.on("end", () => resolve(resp.statusCode)); });
      r.on("error", reject);
      r.end('{"a":1}');
    });
    assert.equal(chunkedPubRes, 200, "Unprotected chunked route with pre-parsed req.body MUST NOT JSON.stringify or throw!");
  } finally {
    await new Promise((r) => optDosSrv.close(r));
  }

  const cliUnprotPre = evaluatePreBodyMinScore(
    { "user-agent": "curl/8.5.0" },
    { mode: "balanced", blockAiCrawlers: true, blockAutomationOnAllRoutes: false, isProtected: false }
  );
  assert.equal(cliUnprotPre.guaranteed, 0, "evaluatePreBodyMinScore MUST NOT score cliUa on unprotected route when blockAutomationOnAllRoutes=false!");

  // 6) Avail #6: createProxySnareMiddleware({ verifyBrowserIntegrity }) defaults requireVeilBreak to true!
  const vbiMw = createProxySnareMiddleware({ mode: "strict", verifyBrowserIntegrity: () => ({ ok: true }) });
  let vbiGuardText = "";
  await vbiMw(
    { method: "GET", url: "/__proxysnare/guard.js", socket: { remoteAddress: "127.0.0.1" }, headers: makeBrowserHeaders({ "sec-fetch-dest": "script" }) },
    { headersSent: false, writableEnded: false, setHeader() {}, writeHead() { this.headersSent = true; }, end(b) { vbiGuardText = String(b || ""); this.writableEnded = true; } }
  );
  assert.ok(vbiGuardText.includes("const REQUIRE_VB = true ||"), "verifyBrowserIntegrity MUST default requireVeilBreak to true!");

  // 7) Perf #6 + Avail #2/#5/#8: Unified bundle omits duplicate SHA256_K inside embedded VeilBreak, XHR same-URL PRG & !canaryHandled present, Vite/Next wildcard & s-maxage=0 work!
  const uEmb = createUnifiedMiddleware({ mode: "strict", veilbreak });
  let uGuardStr = "";
  await uEmb(
    { method: "GET", url: "/__proxysnare/guard.js", socket: { remoteAddress: "127.0.0.1" }, headers: makeBrowserHeaders({ "sec-fetch-dest": "script" }) },
    { headersSent: false, writableEnded: false, setHeader() {}, writeHead() { this.headersSent = true; }, end(b) { uGuardStr = String(b || ""); this.writableEnded = true; } }
  );
  assert.equal((uGuardStr.match(/const SHA256_K = \[/g) || []).length, 1, "Unified guard.js MUST contain exactly ONE SHA256_K (zero duplicate VeilBreak fallback!)");
  assert.ok(guard9Src.includes("(redirGet || (respUrl && respUrl !== expectedUrl))"), "XHR MUST recover on same-URL PRG via X-PS-Redirect-Get: 1");
  assert.ok(guard9Src.includes("if (!canaryHandled && signed && state"), "XHR onerror/ontimeout MUST NOT wipe shared state after canaryHandled!");

  const up9 = http.createServer((req, res) => {
    if (req.url === "/page") { res.writeHead(200, { "Content-Type": "text/html", "Cache-Control": "max-age=0, s-maxage=0" }); res.end("<!doctype html><html><head></head><body>ok</body></html>"); return; }
    if (req.url === "/@vite/client" || req.url === "/src/App.tsx") { res.writeHead(200, { "Content-Type": "text/javascript" }); res.end("export default 1;"); return; }
    if (req.url.startsWith("/_next/image")) { res.writeHead(200, { "Content-Type": "image/webp" }); res.end("RIFF"); return; }
    res.writeHead(200, { "Content-Type": "application/json" }); res.end('{"secret":1}');
  });
  await new Promise((r) => up9.listen(0, "127.0.0.1", r));
  const srv9 = createProxySnareServer({ target: `http://127.0.0.1:${up9.address().port}`, mode: "strict", protectedPaths: ["*"] });
  await srv9.listen(0, "127.0.0.1");
  const p9 = srv9.server.address().port;
  const req9 = (p, headers) =>
    new Promise((resolve, reject) => {
      const r = http.request({ host: "127.0.0.1", port: p9, method: "GET", path: p, headers }, (resp) => {
        let d = "";
        resp.on("data", (c) => (d += c));
        resp.on("end", () => resolve({ status: resp.statusCode, body: d }));
      });
      r.on("error", reject);
      r.end();
    });
  try {
    const rPage = await req9("/page", makeBrowserHeaders({ accept: "text/html", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document", "sec-fetch-site": "none" }));
    assert.equal(rPage.status, 200);
    assert.ok(rPage.body.includes("integrity="), "Cache-Control: max-age=0, s-maxage=0 MUST keep SRI pinning!");
    assert.equal((await req9("/@vite/client", makeBrowserHeaders({ "sec-fetch-dest": "script", "sec-fetch-site": "same-origin" }))).status, 200);
    assert.equal((await req9("/src/App.tsx", makeBrowserHeaders({ "sec-fetch-dest": "script", "sec-fetch-site": "same-origin" }))).status, 200);
    assert.equal((await req9("/_next/image?url=%2Fa.png&w=640", makeBrowserHeaders({ "sec-fetch-dest": "image", "sec-fetch-site": "same-origin" }))).status, 200);
    assert.equal((await req9("/api/secret", makeBrowserHeaders({ "sec-fetch-dest": "image", "sec-fetch-site": "same-origin" }))).status, 403);
  } finally {
    await srv9.close();
    await new Promise((r) => up9.close(r));
  }

  const rComma = eng9.inspectRequest({
    method: "GET",
    url: "/public",
    headers: makeBrowserHeaders({ "x-original-url": "/public, /api/admin" }),
  });
  assert.equal(rComma.blocked, true);
  assert.ok(rComma.reasons.some((r) => r.code === "PROXY_PATH_OVERRIDE_HEADER"));

});

test("21. Pass-10 Audit Regressions: Promise[Symbol.species] & Array[Symbol.iterator] TOCTOU defense, webpack-internal:/// & Error.stackTraceLimit=4 & deferred setTimeout Console bypass fixes, aborted gate.js Resource Timing check, unified veilbreakOptions/antiCdp/mode:off & gate.js stripping, readRequestBody pre-aborted reject, SWR & no-transform", async () => {
  const veilbreak = require("../../veilbreak/src/index.js");

  const eng10 = createProxySnareEngine({ mode: "strict", protectedPaths: ["/api"] });
  const guard10Src = buildBrowserGuardScript({
    basePath: "/__proxysnare",
    protectedPaths: ["/api"],
    serverVerifyPubB64: eng10.serverVerifyPubB64,
  });

  const makeVm10 = ({ preLoadHook = null, fetchImpl = null, src = guard10Src, perfEntries = [] } = {}) => {
    const sp = Object.getPrototypeOf(crypto.webcrypto.subtle);
    const sMethods = ["generateKey", "exportKey", "importKey", "deriveBits", "deriveKey", "sign", "verify", "digest"];
    const origEncode = TextEncoder.prototype.encode;
    const origHdrSet = Headers.prototype.set;
    const origHdrGet = Headers.prototype.get;
    const origHdrHas = Headers.prototype.has;
    const origRespJson = Response.prototype.json;
    const VmTextEncoder = class TextEncoder { encode(s) { return origEncode.call(new globalThis.TextEncoder(), s); } }
    const VmHeaders = class Headers {
      constructor(init) { this._h = new globalThis.Headers(init); }
      set(k, v) { return origHdrSet.call(this._h, k, v); }
      get(k) { return origHdrGet.call(this._h, k); }
      has(k) { return origHdrHas.call(this._h, k); }
      delete(k) { return globalThis.Headers.prototype.delete.call(this._h, k); }
    }
    class VmResponse {
      constructor(b, init) { this._r = new Response(b, init); }
      json() { return origRespJson.call(this._r); }
      text() { return this._r.text(); }
      get ok() { return this._r.ok; }
      get status() { return this._r.status; }
      get headers() { return new VmHeaders(this._r.headers); }
      clone() { return new VmResponse(this._r.clone()); }
    }
    class VmPerformance {
      now() { return performance.now(); }
      getEntriesByType(t) { return t === "resource" ? perfEntries : []; }
    }
    const vmFetch = fetchImpl
      ? function fetch(u, init) { return fetchImpl(u, init, VmResponse); }
      : async function fetch() { return new VmResponse("{}"); };
    const vmConsole = {
      debug: function debug() {},
      table: function table() {},
      clear: function clear() {},
      log: function log() {},
    };
    const nativeRefs = new Set([
      ...sMethods.map((m) => sp[m]),
      VmTextEncoder.prototype.encode,
      VmHeaders.prototype.set,
      VmHeaders.prototype.get,
      VmHeaders.prototype.has,
      VmResponse.prototype.json,
      VmPerformance.prototype.getEntriesByType,
      vmFetch,
      crypto.webcrypto.getRandomValues,
      vmConsole.debug,
    ]);
    const ifrCtx = vm.createContext({ console: { debug: vmConsole.debug }, _nativeRefs: nativeRefs });
    const ifrWin = vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get readyState", "get responseURL", "getResponseHeader"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        return globalThis;
      })();`,
      ifrCtx
    );
    class HTMLIFrameElement { constructor() { this.style = {}; } get contentWindow() { return ifrWin; } remove() {} }
    class Node { appendChild(c) { return c; } }
    class Element extends Node { getAttribute() { return null; } }
    class Document extends Node {
      constructor() { super(); this.currentScript = null; this.baseURI = "https://app.example/"; this.readyState = "complete"; this._el = new Element(); }
      get documentElement() { return this._el; }
      createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : {}; }
      querySelectorAll() { return []; }
      querySelector() { return null; }
      addEventListener() {}
    }
    const ctx = vm.createContext({
      crypto: crypto.webcrypto,
      SubtleCrypto: sp.constructor,
      TextEncoder: VmTextEncoder,
      TextDecoder,
      Headers: VmHeaders,
      Response: VmResponse,
      Performance: VmPerformance,
      URL, URLSearchParams, Request, console: vmConsole, setTimeout, clearTimeout,
      performance: new VmPerformance(),
      navigator: { webdriver: false },
      document: new Document(),
      Document, Node, Element, HTMLIFrameElement,
      location: { origin: "https://app.example", href: "https://app.example/" },
      fetch: vmFetch,
      addEventListener() {},
      _nativeRefs: nativeRefs,
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get readyState", "get responseURL", "getResponseHeader"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
      })();`,
      ctx
    );
    if (preLoadHook) vm.runInContext(preLoadHook, ctx);
    vm.runInContext(src, ctx);
    return ctx;
  };

  const makeHsFetch10 = (onApi) => async (url, init, VmResponse) => {
    const sUrl = String(url);
    if (sUrl.endsWith("/boot")) {
      return new VmResponse(JSON.stringify(eng10.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (sUrl.endsWith("/handshake")) {
      const body = JSON.parse(init.body);
      const hsBind = crypto.createHash("sha256").update(`${body.guardHash}|${body.cdpActive ? "1" : "0"}|${body.browserProof?.d || ""}`).digest("hex");
      const s = eng10.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: body.clientPubB64, bootToken: body.bootToken, hsBind });
      return new VmResponse(JSON.stringify({
        protocol: "PS_ECDH_V2",
        sessionId: s.sessionId,
        serverPubB64: s.serverPubB64,
        saltB64: s.saltB64,
        canary: s.canary,
        serverNowMs: s.serverNowMs,
        serverSigB64: s.serverSigB64,
      }), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (onApi) onApi(sUrl, init);
    return new VmResponse('{"ok":true}', { status: 200, headers: { "content-type": "application/json", "x-ps-next-canary": "a".repeat(32) } });
  };

  // 1) CRITICAL #1: Promise[Symbol.species] & Array.prototype[Symbol.iterator] TOCTOU gadgets fail closed as TAMPERED_GUARD & reject ensureSession()!
  for (const [label, hook] of [
    ["Promise[Symbol.species]", `Object.defineProperty(Promise, Symbol.species, { get() { return Promise; }, configurable: true });`],
    ["Array.prototype[Symbol.iterator]", `const _it = Array.prototype[Symbol.iterator]; Array.prototype[Symbol.iterator] = function() { return _it.call(this); };`],
    ["Object.create", `const _oc = Object.create; Object.create = function create(p) { return _oc(p); };`],
  ]) {
    const vmSp = makeVm10({ fetchImpl: makeHsFetch10() });
    vm.runInContext(hook, vmSp);
    assert.equal(vmSp.ProxySnare.guardHash(), "TAMPERED_GUARD", `${label} tamper MUST return TAMPERED_GUARD!`);
    await assert.rejects(() => vmSp.ProxySnare.ready(), /PROXYSNARE_PROMISE_TAMPERED/, `${label} tamper MUST reject ensureSession()!`);
  }

  // 2) HIGH #2 & #3 & MEDIUM #5: //# sourceURL=webpack-internal:///x.js in strict mode, Error.stackTraceLimit=4 deep call, AND deferred anonymous eval with closed DevTools ALL flag ce=1!
  let ctxSeen = "";
  const vmCe10 = makeVm10({ fetchImpl: makeHsFetch10((u, init) => { ctxSeen = init.headers.get("X-PS-Ctx") || ""; }) });
  // (a) //# sourceURL=webpack-internal:///x.js in strict mode (!ALLOW_DEVTOOLS) -> ce=1!
  await vm.runInContext(`eval('window.fetch("/api/w", { method: "POST", body: "{}" })\\n//# sourceURL=webpack-internal:///x.js');`, vmCe10);
  assert.ok(ctxSeen.includes("ce=1"), `//# sourceURL=webpack-internal:///x.js MUST flag ce=1 in strict mode (got ${ctxSeen})`);

  // (b) Error.stackTraceLimit = 4 with nested helper call from anonymous eval -> temporarily raised to 64 -> catches ce=1!
  ctxSeen = "";
  await vm.runInContext(`
    Error.stackTraceLimit = 4;
    function helper1() { return helper2(); }
    function helper2() { return helper3(); }
    function helper3() { return window.fetch("/api/stl", { method: "POST", body: "{}" }); }
    eval("helper1()");
  `, vmCe10);
  assert.ok(ctxSeen.includes("ce=1"), `Error.stackTraceLimit = 4 MUST NOT truncate Console eval frame (got ${ctxSeen})`);
  assert.equal(vm.runInContext("Error.stackTraceLimit", vmCe10), 4, "Original Error.stackTraceLimit MUST be restored after capture");

  // 3) HIGH #4: Aborted gate.js (no /gate.js Resource Timing entry) + pre-defined Symbol.for("__VEILBREAK_INTERNAL__") is REJECTED by guard.js!
  const vbReq10 = buildBrowserGuardScript({ basePath: "/__proxysnare", protectedPaths: ["/api"], requireVeilBreak: true });
  let abortedGateHsBody = null;
  const vmAbortedGate = makeVm10({
    src: vbReq10,
    perfEntries: [], // gate.js was aborted via page.route!
    preLoadHook: `
      const fakeVb = Object.freeze({ collectHandshakeProof: () => ({ v: 3, s: 0, f: 0, cdp: 0, spoof: true }) });
      Object.defineProperty(window, Symbol.for("__VEILBREAK_INTERNAL__"), { value: fakeVb, writable: false, configurable: false });
      Object.defineProperty(window, "VeilBreak", { value: fakeVb, writable: false, configurable: false });
    `,
    fetchImpl: async (url, init, VmResponse) => {
      if (String(url).endsWith("/boot")) return new VmResponse(JSON.stringify(eng10.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
      abortedGateHsBody = JSON.parse(init.body);
      return new VmResponse('{"error":"BROWSER_INTEGRITY_FAILED"}', { status: 403, headers: { "content-type": "application/json" } });
    },
  });
  await assert.rejects(() => vmAbortedGate.ProxySnare.ready(), /PROXYSNARE_HANDSHAKE_FAILED_403/);
  assert.equal(abortedGateHsBody.browserProof, undefined, "Aborted gate.js (absent from Resource Timing) MUST NOT trust pre-defined __VEILBREAK_INTERNAL__!");

  // 4) MEDIUM #6 (unified.js): veilbreakOptions cannot clobber embedded:true/unified:true; antiCdp:false keeps blockConsoleEval:true; mode:'off' playground keeps gate.js; createUnifiedShield strips pre-existing gate.js!
  const uNoCdp = createUnifiedMiddleware({
    mode: "strict",
    antiCdp: false,
    veilbreakOptions: { unified: false, embedded: false, includeTicketPow: true },
    veilbreak,
  });
  assert.equal(uNoCdp.engine.blockConsoleEval, true, "antiCdp:false MUST NOT silently disable blockConsoleEval!");
  assert.equal(uNoCdp.engine.blockCdpActive, false);
  let uGuardC = "";
  await uNoCdp(
    { method: "GET", url: "/__proxysnare/guard.js", socket: { remoteAddress: "127.0.0.1" }, headers: makeBrowserHeaders({ "sec-fetch-dest": "script" }) },
    { headersSent: false, writableEnded: false, setHeader() {}, writeHead() { this.headersSent = true; }, end(b) { uGuardC = String(b || ""); this.writableEnded = true; } }
  );
  assert.ok(!uGuardC.includes("veilBreakFetch"), "veilbreakOptions:{unified:false} MUST NOT clobber embedded unified invariants!");

  const uOffPg = createUnifiedMiddleware({ mode: "off", enablePlayground: true, veilbreak });
  let offPgHtml = "";
  await uOffPg(
    { method: "GET", url: "/__veilbreak/playground", socket: { remoteAddress: "127.0.0.1" }, headers: makeBrowserHeaders({ accept: "text/html" }) },
    { headersSent: false, writableEnded: false, setHeader() {}, writeHead() { this.headersSent = true; }, end(b) { offPgHtml = Buffer.isBuffer(b) ? b.toString("utf8") : String(b || ""); this.writableEnded = true; } }
  );
  assert.ok(offPgHtml.includes("/__veilbreak/gate.js"), "Unified playground in mode:'off' MUST retain standalone gate.js so window.VeilBreak loads!");

  // createUnifiedShield strips pre-existing <script src="/__veilbreak/gate.js"> tag from upstream HTML AND SWR HTML omits SRI & guard.js sends no-transform!
  const upU10 = http.createServer((req, res) => {
    if (req.url === "/swr") {
      res.writeHead(200, { "Content-Type": "text/html", "Cache-Control": "max-age=0, stale-while-revalidate=3600" });
      res.end('<!doctype html><html><head><script src="/__veilbreak/gate.js"></script></head><body>swr</body></html>');
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end('<!doctype html><html><head><script src="/__veilbreak/gate.js" data-unified="true"></script></head><body>ok</body></html>');
  });
  await new Promise((r) => upU10.listen(0, "127.0.0.1", r));
  const uSh10 = createUnifiedShield({ target: `http://127.0.0.1:${upU10.address().port}`, mode: "strict", veilbreak });
  const uUrl10 = await uSh10.listen(0, "127.0.0.1");
  try {
    const rG = await fetch(`${uUrl10}/__proxysnare/guard.js`, { headers: makeBrowserHeaders() });
    assert.ok(rG.headers.get("cache-control").includes("no-transform"), "/__proxysnare/guard.js MUST include Cache-Control: no-transform!");
    const rHtml = await (await fetch(`${uUrl10}/`, { headers: makeBrowserHeaders({ accept: "text/html" }) })).text();
    assert.ok(!rHtml.includes("/__veilbreak/gate.js"), "createUnifiedShield MUST strip pre-existing standalone gate.js tag when injecting unified guard.js!");
    assert.ok(rHtml.includes('data-unified-bundle="true"'));
    const rSwr = await (await fetch(`${uUrl10}/swr`, { headers: makeBrowserHeaders({ accept: "text/html" }) })).text();
    assert.ok(!rSwr.includes("integrity="), "stale-while-revalidate HTML MUST omit ephemeral SRI pinning!");
    assert.ok(!rSwr.includes("data-ps-boot"), "stale-while-revalidate HTML MUST NOT stamp per-user data-ps-boot!");
  } finally {
    await uSh10.close();
    await new Promise((r) => upU10.close(r));
  }

  // 5) Perf MEDIUM #1: readRequestBody immediately rejects pre-aborted/destroyed req (NEVER hangs!)
  const { EventEmitter } = require("node:events");
  const deadReq = Object.assign(new EventEmitter(), {
    method: "POST",
    url: "/__proxysnare/handshake",
    socket: { remoteAddress: "127.0.0.1" },
    headers: makeBrowserHeaders({ "content-type": "application/json" }),
    readableEnded: false,
    aborted: true,
    destroyed: true,
  });
  let deadStatus = 0;
  const hsMw = createProxySnareMiddleware({ mode: "strict" });
  await hsMw(deadReq, {
    headersSent: false, writableEnded: false, setHeader() {},
    writeHead(c) { deadStatus = c; this.headersSent = true; },
    end() { this.writableEnded = true; },
  });
  assert.equal(deadStatus, 400, "Pre-aborted req MUST immediately settle with 400 REQUEST_ABORTED (never hang!)");

  const errStackRe = /^function(?:\s+(?:get\s+)?stack)?\s*\(\s*\)\s*\{\s*\[native code\]\s*\}$/;
  const tRe0 = performance.now();
  assert.equal(errStackRe.test("function" + " ".repeat(40_000) + "x"), false);
  assert.ok(performance.now() - tRe0 < 20, "_ERR_STACK_GET_RE MUST stay strictly linear O(N)!");

});
