"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const http = require("node:http");

const {
  SECURITY_PRESETS,
  resolvePreset,
  createProxySnareEngine,
  createUnifiedMiddleware,
  createUnifiedShield,
  buildBrowserGuardScript,
  computeGuardIntegrity,
  solvePowChallenge,
} = require("../src/index.js");

const {
  vm,
  CHROME_UA,
  makeBrowserHeaders,
  performBrowserEcdhHandshake,
} = require("./helpers.js");

test("7. v2 CIDR trustProxy, observe alias monitor canary rotation, and modular subpath exports with .d.ts", () => {
  const { createProxySnareEngine } = require("../src/detector.js");
  const engine = createProxySnareEngine({
    mode: "observe",
    trustProxy: ["10.0.0.0/8", "172.16.0.0/12"],
    protectedPaths: ["/api"],
  });
  assert.equal(engine.mode, "monitor");

  const realIp = engine.extractClientIp({
    socket: { remoteAddress: "::ffff:10.24.5.9" },
    headers: { "x-forwarded-for": "1.2.3.4, 203.0.113.77, 172.20.1.5" },
  });
  assert.equal(realIp, "203.0.113.77");

  const sess = engine.issueSession({
    ip: "203.0.113.77",
    userAgent: "Mozilla/5.0 Chrome/130.0.0.0",
  });
  const ts = String(Date.now());
  const nonce = "nonce-observe-1";
  const proof = engine.signRequest({
    sessionKeyHex: sess.sessionKeyHex,
    method: "POST",
    pathWithQuery: "/api/order",
    body: '{"item":1}',
    seq: "1",
    ts,
    nonce,
    canary: sess.canary,
  });
  const v = engine.inspectRequest({
    method: "POST",
    url: "/api/order",
    body: '{"item":1}',
    ip: "203.0.113.77",
    headers: {
      "user-agent": "Mozilla/5.0 Chrome/130.0.0.0",
      "x-ps-session": sess.sessionId,
      "x-ps-seq": "1",
      "x-ps-ts": ts,
      "x-ps-nonce": nonce,
      "x-ps-canary": sess.canary,
      "x-ps-proof": proof,
    },
  });
  assert.equal(v.blocked, false);
  assert.ok(v.nextCanary && v.nextCanary !== sess.canary, "monitor mode must rotate valid canary");

  const pkg = require("../package.json");
  assert.equal(pkg.exports["./detector"].default, "./src/detector.js");
  assert.equal(pkg.exports["./detector"].types, "./src/detector.d.ts");
  assert.equal(pkg.exports["./middleware"].types, "./src/middleware.d.ts");
  assert.equal(pkg.exports["."].types, "./src/index.d.ts");
  const { execFileSync } = require("node:child_process");
  const pathMod = require("node:path");
  const npmPackArgs = ["pack", "--dry-run", "--json"];
  const packOut = JSON.parse(
    execFileSync(process.platform === "win32" ? "npm.cmd" : "npm", npmPackArgs, {
      cwd: pathMod.resolve(__dirname, ".."),
      encoding: "utf8",
      shell: process.platform === "win32",
    })
  );
  const packedPaths = (packOut[0]?.files || []).map((f) => String(f.path || ""));
  assert.ok(packedPaths.length > 0, "npm pack --dry-run --json MUST list packed files");
  const packedSet = new Set(packedPaths.map((p) => p.replace(/^\.\//, "")));
  for (const [subpath, target] of Object.entries(pkg.exports || {})) {
    const entries = typeof target === "string" ? [["default", target]] : Object.entries(target || {});
    for (const [cond, rel] of entries) {
      if (typeof rel !== "string") continue;
      const norm = rel.replace(/^\.\//, "");
      assert.ok(
        packedSet.has(norm),
        `Pass-36 #4: npm tarball MUST include declared export ${subpath}.${cond} -> ${norm} (packed=${JSON.stringify(packedPaths)})`
      );
    }
  }
  const isAllowedPackedPath = (p) =>
    p === "package.json" ||
    p === "LICENSE" ||
    p === "README.md" ||
    p.startsWith("src/") ||
    p.startsWith("bin/") ||
    p.startsWith("docs/");
  assert.deepEqual(
    packedPaths
      .map((p) => p.replace(/^\.\//, ""))
      .filter((p) => !isAllowedPackedPath(p) || /(^|\/)__pycache__\/|\.py[cwo]?$|\.tgz$/i.test(p)),
    [],
    `npm tarball MUST only include allowlisted package files (src/, bin/, docs/, LICENSE, README.md, package.json) (got ${JSON.stringify(packedPaths)})`
  );
});

test("11. Bypasses 1–4 mitigations, active CDP, Firecrawl/AI crawlers, zero-FP presets, multi-worker ECDSA parity & Unified ProxySnare+VeilBreak shield", async () => {
  const veilbreak = require("../../veilbreak/src/index.js");

  // 1) Adjustable presets: zero false positives in balanced vs maximum hardening in paranoid
  const balPreset = resolvePreset("balanced");
  assert.equal(balPreset.bindIp, false, "balanced mode must keep bindIp=false for mobile Wi-Fi<->5G roaming");
  assert.equal(balPreset.blockConsoleEval, false);
  assert.equal(balPreset.blockCdpActive, false);
  assert.equal(balPreset.blockAiCrawlers, true);
  assert.equal(SECURITY_PRESETS.paranoid.requireUserGestureOnMutate, true);
  assert.equal(SECURITY_PRESETS.paranoid.blockCdpActive, true);

  // Mobile roaming IP change & human dev with DevTools open -> ZERO false positives in balanced mode!
  const balEng = createProxySnareEngine({ mode: "balanced", protectedPaths: ["/api"] });
  const balSess = balEng.issueSession({ ip: "198.51.100.1", userAgent: CHROME_UA });
  const ts0 = String(Date.now());
  const ctxDev = "ce=0;cdp=1;ug=0;ga=999999";
  const proofBal = balEng.signRequest({
    sessionKeyHex: balSess.sessionKeyHex,
    method: "GET",
    pathWithQuery: "/api/poll",
    body: "",
    seq: "1",
    ts: ts0,
    nonce: "nonce-bal-mobile-1",
    canary: balSess.canary,
    ctx: ctxDev,
  });
  const rBalOk = balEng.inspectRequest({
    method: "GET",
    url: "/api/poll",
    ip: "203.0.113.99", // switched cell tower / Wi-Fi!
    headers: makeBrowserHeaders({
      "x-ps-session": balSess.sessionId,
      "x-ps-seq": "1",
      "x-ps-ts": ts0,
      "x-ps-nonce": "nonce-bal-mobile-1",
      "x-ps-canary": balSess.canary,
      "x-ps-ctx": ctxDev,
      "x-ps-proof": proofBal,
    }),
  });
  assert.equal(rBalOk.blocked, false, `balanced mode must NOT false-positive on mobile IP switch + open DevTools: ${JSON.stringify(rBalOk.reasons)}`);

  // 2) Bypass 1 — DevTools Console fetch() (ce=1) blocked in strict/paranoid; tampering X-PS-Ctx breaks PS2 HMAC!
  const strictEng = createProxySnareEngine({ mode: "strict", protectedPaths: ["/api"] });
  const sSess = strictEng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
  const ts1 = String(Date.now());
  const ceCtx = "ce=1;cdp=1;ug=0;ga=999999";
  const ceProof = strictEng.signRequest({
    sessionKeyHex: sSess.sessionKeyHex,
    method: "POST",
    pathWithQuery: "/api/checkout",
    body: '{"price":1}',
    seq: "1",
    ts: ts1,
    nonce: "nonce-console-eval-1",
    canary: sSess.canary,
    ctx: ceCtx,
  });
  const rBypass1 = strictEng.inspectRequest({
    method: "POST",
    url: "/api/checkout",
    body: '{"price":1}',
    headers: makeBrowserHeaders({
      "x-ps-session": sSess.sessionId,
      "x-ps-seq": "1",
      "x-ps-ts": ts1,
      "x-ps-nonce": "nonce-console-eval-1",
      "x-ps-canary": sSess.canary,
      "x-ps-ctx": ceCtx,
      "x-ps-proof": ceProof,
    }),
  });
  assert.equal(rBypass1.blocked, true, "Bypass 1 (DevTools Console fetch ce=1) MUST be blocked in strict mode");
  assert.ok(rBypass1.reasons.some((x) => x.code === "CONSOLE_EVAL_DETECTED"));

  // Tampering ce=1 -> ce=0 in transit breaks PS2 HMAC immediately!
  const rCtxTamper = strictEng.inspectRequest({
    method: "POST",
    url: "/api/checkout",
    body: '{"price":1}',
    headers: makeBrowserHeaders({
      "x-ps-session": sSess.sessionId,
      "x-ps-seq": "1",
      "x-ps-ts": ts1,
      "x-ps-nonce": "nonce-console-eval-2",
      "x-ps-canary": sSess.canary,
      "x-ps-ctx": "ce=0;cdp=0;ug=1;ga=10",
      "x-ps-proof": ceProof,
    }),
  });
  assert.equal(rCtxTamper.blocked, true);
  assert.ok(rCtxTamper.reasons.some((x) => x.code === "REPEATER_BODY_OR_PATH_TAMPERED"));

  // Paranoid mode enforces active CDP, signed context, and user gesture on POST (while allowing background GET!)
  const paraEng = createProxySnareEngine({ mode: "paranoid", protectedPaths: ["/api"] });
  const pSess = paraEng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
  const tsP1 = String(Date.now());
  const bgGetCtx = "ce=0;cdp=0;ug=0;ga=999999";
  const bgGetProof = paraEng.signRequest({
    sessionKeyHex: pSess.sessionKeyHex,
    method: "GET",
    pathWithQuery: "/api/status",
    body: "",
    seq: "1",
    ts: tsP1,
    nonce: "nonce-para-get-1",
    canary: pSess.canary,
    ctx: bgGetCtx,
  });
  const rParaGet = paraEng.inspectRequest({
    method: "GET",
    url: "/api/status",
    headers: makeBrowserHeaders({
      "x-ps-session": pSess.sessionId,
      "x-ps-seq": "1",
      "x-ps-ts": tsP1,
      "x-ps-nonce": "nonce-para-get-1",
      "x-ps-canary": pSess.canary,
      "x-ps-ctx": bgGetCtx,
      "x-ps-proof": bgGetProof,
    }),
  });
  assert.equal(rParaGet.blocked, false, "paranoid mode MUST NOT break background GET polling without user gesture");

  const noUgPostProof = paraEng.signRequest({
    sessionKeyHex: pSess.sessionKeyHex,
    method: "POST",
    pathWithQuery: "/api/transfer",
    body: '{"amt":50}',
    seq: "2",
    ts: tsP1,
    nonce: "nonce-para-post-2",
    canary: rParaGet.nextCanary,
    ctx: bgGetCtx,
  });
  const rParaPost = paraEng.inspectRequest({
    method: "POST",
    url: "/api/transfer",
    body: '{"amt":50}',
    headers: makeBrowserHeaders({
      "x-ps-session": pSess.sessionId,
      "x-ps-seq": "2",
      "x-ps-ts": tsP1,
      "x-ps-nonce": "nonce-para-post-2",
      "x-ps-canary": rParaGet.nextCanary,
      "x-ps-ctx": bgGetCtx,
      "x-ps-proof": noUgPostProof,
    }),
  });
  assert.equal(rParaPost.blocked, true, "paranoid mode MUST block non-gesture POST mutations");
  assert.ok(rParaPost.reasons.some((x) => x.code === "MUTATION_WITHOUT_USER_GESTURE"));

  // 3) Bypass 2 — Verify server computeGuardIntegrity().guardHash matches browser runtime window.ProxySnare.guardHash() EXACTLY!
  const testGuardSrc = buildBrowserGuardScript({
    basePath: "/__proxysnare",
    protectedPaths: ["/api"],
    serverVerifyPubB64: strictEng.serverVerifyPubB64,
  });
  const { sri: expectedSri, guardHash: expectedHash } = computeGuardIntegrity(testGuardSrc);
  assert.ok(expectedSri.startsWith("sha384-"));

  // Run guard.js inside an isolated browser-like VM realm with native WebIDL-formatted SubtleCrypto.prototype + clean iframe realm
  const runGuardInBrowserVm = (src, { tamperSubtle = false, spoofNodeProcess = false, omitSubtleCtor = false } = {}) => {
    const subtleProto = Object.getPrototypeOf(crypto.webcrypto.subtle);
    const SubtleCryptoCtor = subtleProto.constructor;
    const subtleMethods = new Set(["generateKey", "exportKey", "importKey", "deriveBits", "deriveKey", "sign", "verify", "digest"]);
    const iframeRealm = vm.createContext({ console: { debug: console.debug } });
    const iframeWin = vm.runInContext(
      `(() => {
        const origToStr = Function.prototype.toString;
        const names = new Set(${JSON.stringify([...subtleMethods, "TextEncoder", "Headers", "URL", "get origin", "get pathname", "toString", "call", "apply", "bind", "test", "defineProperty", "createElement", "appendChild", "get documentElement", "get contentWindow", "contentWindow", "getAttribute", "debug", "encode", "set", "get", "has", "json", "clone", "arrayBuffer", "get status", "get headers", "get redirected", "get url", "get type", "fetch", "getRandomValues", "getEntriesByType", "now"])});
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && names.has(this.name)) {
            return "function " + this.name + "() { [native code] }";
          }
          return origToStr.call(this);
        };
        return globalThis;
      })();`,
      iframeRealm
    );
    class HTMLIFrameElement {
      constructor() { this.style = { cssText: "" }; }
      get contentWindow() { return iframeWin; }
      remove() {}
    }
    class Node { appendChild(c) { return c; } }
    class Element extends Node { getAttribute() { return null; } }
    class Document extends Node {
      constructor() {
        super();
        this.currentScript = null;
        this.baseURI = "https://app.example/";
        this._docEl = new Element();
      }
      get documentElement() { return this._docEl; }
      createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : {}; }
    }
    const ctx = vm.createContext({
      crypto: tamperSubtle
        ? {
            subtle: Object.create(subtleProto, {
              deriveKey: { value: function deriveKey() {}, configurable: true },
            }),
            getRandomValues: crypto.webcrypto.getRandomValues,
          }
        : crypto.webcrypto,
      TextEncoder,
      URL,
      Headers,
      Response,
      Request,
      console,
      setTimeout,
      clearTimeout,
      performance,
      navigator: { webdriver: false },
      document: new Document(),
      Document,
      Node,
      Element,
      HTMLIFrameElement,
      location: { origin: "https://app.example", href: "https://app.example/" },
      fetch: async function fetch() { return new Response("{}"); },
      addEventListener() {},
      ...(omitSubtleCtor ? {} : { SubtleCrypto: SubtleCryptoCtor }),
      ...(spoofNodeProcess ? { process: { versions: { node: "20.0.0" } } } : {}),
    });
    ctx.window = ctx;
    // Simulate real browser WebIDL Function.prototype.toString for Node's JS-implemented SubtleCrypto + mock DOM methods
    vm.runInContext(
      `(() => {
        const origToStr = Function.prototype.toString;
        const proto = Object.getPrototypeOf(crypto.subtle);
        const subtleNames = new Set(${JSON.stringify([...subtleMethods])});
        const domNames = new Set(["TextEncoder", "Headers", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "get documentElement", "get contentWindow", "getAttribute", "encode", "set", "get", "has", "json", "clone", "arrayBuffer", "get status", "get headers", "get redirected", "get url", "get type", "fetch", "getRandomValues", "getEntriesByType", "now"]);
        const wrapped = function toString() {
          if (typeof this === "function" && ((subtleNames.has(this.name) && proto[this.name] === this) || domNames.has(this.name))) {
            return "function " + this.name + "() { [native code] }";
          }
          return origToStr.call(this);
        };
        Function.prototype.toString = wrapped;
      })();`,
      ctx
    );
    vm.runInContext(src, ctx);
    return ctx;
  };

  const vmWin = runGuardInBrowserVm(testGuardSrc);
  assert.equal(
    vmWin.ProxySnare.guardHash(),
    expectedHash,
    "Browser runtime guardHash() MUST match server computeGuardIntegrity().guardHash byte-for-byte!"
  );

  // Spoofing window.process = { versions: { node } } MUST NOT bypass SubtleCrypto tampering checks!
  const vmSpoofedNodeTamper = runGuardInBrowserVm(testGuardSrc, { tamperSubtle: true, spoofNodeProcess: true });
  assert.equal(
    vmSpoofedNodeTamper.ProxySnare.guardHash(),
    "TAMPERED_SUBTLE",
    "window.process.versions.node spoofing MUST NOT bypass SubtleCrypto integrity check!"
  );
  const vmOmitSubtle = runGuardInBrowserVm(testGuardSrc, { omitSubtleCtor: true, spoofNodeProcess: true });
  assert.equal(
    vmOmitSubtle.ProxySnare.guardHash(),
    "TAMPERED_SUBTLE",
    "Deleting window.SubtleCrypto MUST fail closed as TAMPERED_SUBTLE!"
  );

  // Simulating Caido Match & Replace editing false, ["sign"] -> true, ["sign"] OR ALLOW_DEVTOOLS=false -> true invalidates BOTH SRI and guardHash!
  const tamperedGuardSrc = testGuardSrc.replace(/false,(\s*\["sign"\])/, "true,$1");
  assert.notEqual(tamperedGuardSrc, testGuardSrc);
  const tamperedDigests = computeGuardIntegrity(tamperedGuardSrc);
  assert.notEqual(tamperedDigests.sri, expectedSri, "1-byte Match & Replace edit MUST invalidate sha384 SRI");
  assert.notEqual(tamperedDigests.guardHash, expectedHash, "1-byte Match & Replace edit MUST invalidate runtime guardHash");
  const tamperedDevToolsSrc = testGuardSrc.replace("const ALLOW_DEVTOOLS = false;", "const ALLOW_DEVTOOLS = true;");
  assert.notEqual(tamperedDevToolsSrc, testGuardSrc);
  assert.notEqual(
    computeGuardIntegrity(tamperedDevToolsSrc).guardHash,
    expectedHash,
    "Whole-closure guardHash MUST invalidate on top-level ALLOW_DEVTOOLS edit!"
  );

  const sharedSecret = "super-secret-cluster-key-32bytes!";
  const worker1 = createProxySnareEngine({ mode: "strict", secret: sharedSecret });
  const worker2 = createProxySnareEngine({ mode: "strict", secret: sharedSecret });
  assert.equal(worker1.serverVerifyPubB64, worker2.serverVerifyPubB64, "Cluster workers sharing secret MUST derive identical ECDSA verify pubkey");
  const kpMitm = await crypto.webcrypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  const clientPubB64 = Buffer.from(await crypto.webcrypto.subtle.exportKey("raw", kpMitm.publicKey)).toString("base64");
  const s1 = worker1.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64, bootToken: "bt-123" });
  assert.ok(s1.serverSigB64);
  assert.equal(
    worker2.verifyHandshakeSignature({
      sessionId: s1.sessionId,
      clientPubB64,
      serverPubB64: s1.serverPubB64,
      saltB64: s1.saltB64,
      bootToken: "bt-123",
      serverNowMs: s1.serverNowMs,
      canary: s1.canary,
      serverSigB64: s1.serverSigB64,
    }),
    true,
    "Worker 2 MUST verify Worker 1's ECDSA handshake signature"
  );
  // Active MITM substituting serverPubB64 or shifting serverNowMs MUST fail verification!
  assert.equal(
    worker2.verifyHandshakeSignature({
      sessionId: s1.sessionId,
      clientPubB64,
      serverPubB64: clientPubB64, // MITM substituted pubkey!
      saltB64: s1.saltB64,
      bootToken: "bt-123",
      serverNowMs: s1.serverNowMs,
      canary: s1.canary,
      serverSigB64: s1.serverSigB64,
    }),
    false,
    "MITM ECDH public key substitution MUST fail ECDSA signature verification"
  );
  assert.equal(
    worker2.verifyHandshakeSignature({
      sessionId: s1.sessionId,
      clientPubB64,
      serverPubB64: s1.serverPubB64,
      saltB64: s1.saltB64,
      bootToken: "bt-123",
      serverNowMs: s1.serverNowMs + 300_000, // MITM shifted clock forward!
      canary: s1.canary,
      serverSigB64: s1.serverSigB64,
    }),
    false,
    "MITM serverNowMs shift MUST fail ECDSA signature verification"
  );

  // 5) Bypass 4 + Firecrawl + Unified ProxySnare + VeilBreak Shield (Single Server, Single HTML Pass, Zero Extra Ticket Round-Trips!)
  const backend = http.createServer((req, res) => {
    if (req.url === "/api/checkout" && req.method === "POST") {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, order: body }));
      });
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end("<!doctype html><html><head><title>Unified</title></head><body><h1>Shop</h1></body></html>");
  });
  await new Promise((r) => backend.listen(0, "127.0.0.1", r));

  const unified = createUnifiedShield({
    target: `http://127.0.0.1:${backend.address().port}`,
    mode: "strict",
    protectedPaths: ["/api"],
    veilbreak,
  });
  const uUrl = await unified.listen(0, "127.0.0.1");
  try {
    // HTML response injects ONE combined SRI-pinned unified bundle (embedding VeilBreak inside ProxySnare's private lexical closure — zero MutationObserver/Symbol.for bridge hijack!)
    const pageResp = await fetch(`${uUrl}/`, { headers: makeBrowserHeaders() });
    assert.equal(pageResp.status, 200);
    const pageHtml = await pageResp.text();
    assert.ok(pageHtml.includes(`src="/__proxysnare/guard.js?v=${unified.guardVersion}" integrity="${unified.guardSri}"`), "must inject SRI-pinned versioned unified guard.js bundle");
    assert.ok(pageHtml.includes('data-require-vb="true"'), "must mark ProxySnare guard.js to require VeilBreak proof");
    assert.ok(pageHtml.includes('data-unified-bundle="true"'), "must mark single-bundle lexical-closure unified script");
    assert.ok(!pageHtml.includes("data-vb-bridge"), "single-bundle unified script MUST NOT expose hijackable data-vb-bridge");

    // Static /__veilbreak/gate.js is still served cleanly for standalone/playground use with exact SRI hash!
    const gateResp = await fetch(`${uUrl}/__veilbreak/gate.js`, { headers: makeBrowserHeaders() });
    assert.equal(gateResp.status, 200);
    const gateText = await gateResp.text();
    const actualGateSri = `sha384-${crypto.createHash("sha384").update(gateText, "utf8").digest("base64")}`;
    assert.equal(actualGateSri, unified.gateSri);

    // Firecrawl, Apify, Browserless, GPTBot & x-firecrawl-* header BLOCKED on HTML, /boot, and /api!
    for (const badHeaders of [
      { "user-agent": "FirecrawlAgent/1.0" },
      { "user-agent": "Mozilla/5.0 Chrome/130.0.0.0", "x-firecrawl-request-id": "fc-999" },
      { "user-agent": "ApifyBot/2.0" },
      { "user-agent": "Mozilla/5.0 Chrome/130.0.0.0", "x-browserless-token": "tok" },
      { "user-agent": "GPTBot/1.0" },
    ]) {
      const rPage = await fetch(`${uUrl}/`, { headers: badHeaders });
      assert.equal(rPage.status, 403, `Crawler must be blocked on /: ${JSON.stringify(badHeaders)}`);
      const rBoot = await fetch(`${uUrl}/__proxysnare/boot`, { headers: badHeaders });
      assert.equal(rBoot.status, 403, `Crawler must be blocked on /boot: ${JSON.stringify(badHeaders)}`);
    }

    // Bypass 4 — Standalone 40-line PS_ECDH_V2 script WITHOUT VeilBreak browserProof -> BLOCKED 403 at /handshake!
    const bootNoVb = await (await fetch(`${uUrl}/__proxysnare/boot`, { headers: makeBrowserHeaders() })).json();
    const kpScript = await crypto.webcrypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
    const pubScript = Buffer.from(await crypto.webcrypto.subtle.exportKey("raw", kpScript.publicKey)).toString("base64");
    const rScriptHs = await fetch(`${uUrl}/__proxysnare/handshake`, {
      method: "POST",
      headers: makeBrowserHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        protocol: "PS_ECDH_V2",
        clientPubB64: pubScript,
        bootToken: bootNoVb.bootToken,
        powNonce: solvePowChallenge("PS_POW_V2", bootNoVb.challenge, bootNoVb.difficulty),
        guardHash: unified.guardHash,
      }),
    });
    assert.equal(rScriptHs.status, 403, "Bypass 4 standalone script lacking VeilBreak proof MUST fail /handshake");
    assert.equal((await rScriptHs.json()).error, "BROWSER_INTEGRITY_FAILED");

    // Bypass 2 — Tampered guardHash at /handshake -> BLOCKED 403 GUARD_INTEGRITY_MISMATCH!
    const bootBadGuard = await (await fetch(`${uUrl}/__proxysnare/boot`, { headers: makeBrowserHeaders() })).json();
    const rTamperedGuard = await fetch(`${uUrl}/__proxysnare/handshake`, {
      method: "POST",
      headers: makeBrowserHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        protocol: "PS_ECDH_V2",
        clientPubB64: pubScript,
        bootToken: bootBadGuard.bootToken,
        powNonce: solvePowChallenge("PS_POW_V2", bootBadGuard.challenge, bootBadGuard.difficulty),
        guardHash: "f".repeat(64),
        browserProof: veilbreak.buildHandshakeProof({
          mode: "strict",
          challenge: bootBadGuard.challenge,
          telemetry: { platform: "Linux x86_64", webglRenderer: "ANGLE (Intel Mesa)" },
        }),
      }),
    });
    assert.equal(rTamperedGuard.status, 403);
    assert.equal((await rTamperedGuard.json()).error, "GUARD_INTEGRITY_MISMATCH");

    // Stealth browser (Playwright / CloakBrowser noise) -> BLOCKED 403 at /handshake!
    const bootStealth = await (await fetch(`${uUrl}/__proxysnare/boot`, { headers: makeBrowserHeaders() })).json();
    const stealthProof = veilbreak.buildHandshakeProof({
      mode: "strict",
      challenge: bootStealth.challenge,
      telemetry: { platform: "Linux x86_64", canvas2dUniqueColors: 6, cdpRuntimeEnable: true },
    });
    const rStealth = await fetch(`${uUrl}/__proxysnare/handshake`, {
      method: "POST",
      headers: makeBrowserHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        protocol: "PS_ECDH_V2",
        clientPubB64: pubScript,
        bootToken: bootStealth.bootToken,
        powNonce: solvePowChallenge("PS_POW_V2", bootStealth.challenge, bootStealth.difficulty),
        guardHash: unified.guardHash,
        browserProof: stealthProof,
      }),
    });
    assert.equal(rStealth.status, 403);
    assert.equal((await rStealth.json()).error, "BROWSER_INTEGRITY_FAILED");

    // Genuine clean browser with valid challenge-bound VeilBreak proof -> PASSES handshake + API POST with score=0!
    const { hs, sessionKeyHex } = await performBrowserEcdhHandshake(uUrl, {}, {
      browserProof: (challenge) =>
        veilbreak.buildHandshakeProof({
          mode: "strict",
          challenge,
          telemetry: { platform: "Linux x86_64", webglRenderer: "ANGLE (Intel Mesa)" },
        }),
    });
    const body = '{"item":"pro-plan","price":49}';
    const tsOk = String(Date.now());
    const ctxOk = "ce=0;cdp=0;ug=1;ga=120;ik=0";
    const proofOk = unified.engine.signRequest({
      sessionKeyHex,
      method: "POST",
      pathWithQuery: "/api/checkout",
      body,
      seq: "1",
      ts: tsOk,
      nonce: "nonce-unified-ok-1",
      canary: hs.canary,
      ctx: ctxOk,
    });
    const rOk = await fetch(`${uUrl}/api/checkout`, {
      method: "POST",
      headers: makeBrowserHeaders({
        "Content-Type": "application/json",
        "X-PS-Session": hs.sessionId,
        "X-PS-Seq": "1",
        "X-PS-Ts": tsOk,
        "X-PS-Nonce": "nonce-unified-ok-1",
        "X-PS-Canary": hs.canary,
        "X-PS-Ctx": ctxOk,
        "X-PS-Proof": proofOk,
      }),
      body,
    });
    assert.equal(rOk.status, 200);
    assert.equal(rOk.headers.get("x-proxysnare-score"), "0");
    assert.equal((await rOk.json()).order, body);

    // Unified middleware helper headTags() emits the single SRI-pinned combined bundle tag (zero hijackable data-vb-bridge!)
    const uMw = createUnifiedMiddleware({ mode: "balanced", veilbreak });
    const tags = uMw.headTags();
    assert.ok(tags.includes("/__proxysnare/guard.js") && tags.includes('data-require-vb="true"') && tags.includes('data-unified-bundle="true"'));
    assert.ok(!tags.includes("data-vb-bridge"));
  } finally {
    await unified.close();
    await new Promise((r) => backend.close(r));
  }
});
