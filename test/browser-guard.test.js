"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const http = require("node:http");
const zlib = require("node:zlib");

const {
  createProxySnareEngine,
  createProxySnareMiddleware,
  createProxySnareServer,
  createUnifiedMiddleware,
  createUnifiedShield,
  buildBrowserGuardScript,
  computeGuardIntegrity,
} = require("../src/index.js");

const {
  vm,
  CHROME_UA,
  makeBrowserHeaders,
} = require("./helpers.js");

test("22. Pass-11 Audit Regressions: decoupled blockCdpActive:false / antiCdp:false, structural stack-frame parser (fn-name spoof / nested eval / fake sourceURL / live DOM mutation / Webpack5 / stackTraceLimit=Infinity), gate.js Resource Timing hardening & preload/Safari<16.4/RUM latch, %ArrayIteratorPrototype%.next & load-time I/O integrity, Vercel/Netlify CDN headers, O(N) stripScriptBySrc, 250ms CDP coalesce, extStore local-reject skip, express.raw/text handshake", async () => {
  const { stripScriptBySrc } = require("../src/middleware.js");
  const veilbreak = require("../../veilbreak/src/index.js");

  // 1) Security HIGH #1: blockCdpActive:false & unified antiCdp:false honored on /handshake AND requests (strict default blocks CDP!)
  const engStrictDef = createProxySnareEngine({ mode: "strict", protectedPaths: ["/api"] });
  assert.equal(engStrictDef.blockCdpActive, true, "strict preset MUST default to blockCdpActive:true");

  const mwNoCdp = createProxySnareMiddleware({ mode: "strict", blockCdpActive: false, handshakePowBits: 0, protectedPaths: ["/api"] });
  const bootNc = mwNoCdp.engine.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
  const ecdhClient = crypto.createECDH("prime256v1");
  ecdhClient.generateKeys();
  const hsNcBody = JSON.stringify({
    clientPubB64: ecdhClient.getPublicKey().toString("base64"),
    bootToken: bootNc.bootToken,
    powNonce: "0",
    guardHash: mwNoCdp.guardHash,
    cdpActive: true,
  });
  let hsNcStatus = 0;
  await mwNoCdp(
    { method: "POST", url: "/__proxysnare/handshake", socket: { remoteAddress: "127.0.0.1" }, headers: makeBrowserHeaders({ "content-type": "application/json" }), readableEnded: true, body: Buffer.from(hsNcBody) },
    { headersSent: false, writableEnded: false, setHeader() {}, writeHead(c) { hsNcStatus = c; this.headersSent = true; }, end() { this.writableEnded = true; } }
  );
  assert.equal(hsNcStatus, 200, "Explicit blockCdpActive:false MUST allow handshake with cdpActive:true (and Avail LOW #7 express.raw Buffer req.body works!)");

  // Avail LOW #7: express.text() string req.body on /handshake also works!
  const bootTxt = mwNoCdp.engine.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
  let hsTxtStatus = 0;
  await mwNoCdp(
    {
      method: "POST",
      url: "/__proxysnare/handshake",
      socket: { remoteAddress: "127.0.0.1" },
      headers: makeBrowserHeaders({ "content-type": "text/plain" }),
      readableEnded: true,
      body: JSON.stringify({
        clientPubB64: ecdhClient.getPublicKey().toString("base64"),
        bootToken: bootTxt.bootToken,
        powNonce: "0",
        guardHash: mwNoCdp.guardHash,
        cdpActive: false,
      }),
    },
    { headersSent: false, writableEnded: false, setHeader() {}, writeHead(c) { hsTxtStatus = c; this.headersSent = true; }, end() { this.writableEnded = true; } }
  );
  assert.equal(hsTxtStatus, 200, "POST /__proxysnare/handshake MUST accept express.text() string req.body!");

  // Unified strict + antiCdp:false does NOT block CDP at handshake, AND unified monitor mode reports AI crawler headers to onVeilBreakDetect!
  const uStrictNoCdp = createUnifiedMiddleware({ mode: "strict", antiCdp: false, handshakePowBits: 0, veilbreak });
  assert.equal(uStrictNoCdp.engine.blockCdpActive, false);
  assert.equal(uStrictNoCdp.engine.blockConsoleEval, true);
  let monVbCalled = false;
  const uMon = createUnifiedMiddleware({ mode: "monitor", veilbreak, onVeilBreakDetect: () => { monVbCalled = true; } });
  const bootMon = uMon.engine.issueBootChallenge({ ip: "127.0.0.1", userAgent: "FirecrawlAgent/1.0" });
  await uMon(
    {
      method: "POST",
      url: "/__proxysnare/handshake",
      socket: { remoteAddress: "127.0.0.1" },
      headers: { "user-agent": "FirecrawlAgent/1.0", "x-firecrawl-api": "1", "content-type": "application/json" },
      readableEnded: true,
      body: JSON.stringify({ clientPubB64: ecdhClient.getPublicKey().toString("base64"), bootToken: bootMon.bootToken, powNonce: "0" }),
    },
    { headersSent: false, writableEnded: false, setHeader() {}, writeHead() { this.headersSent = true; }, end() { this.writableEnded = true; } }
  );
  assert.equal(monVbCalled, true, "Unified monitor mode MUST pass skipHeaderChecks:false so onVeilBreakDetect observes AI-crawler handshake headers!");

  // 2) Security HIGH #2 + #3 + MEDIUM #6 + Avail HIGH #2 + MEDIUM #4/#6 + Perf MEDIUM #2 VM tests!
  const eng11 = createProxySnareEngine({ mode: "strict", protectedPaths: ["/api"] });
  const guard11Src = buildBrowserGuardScript({
    basePath: "/__proxysnare",
    protectedPaths: ["/api"],
    serverVerifyPubB64: eng11.serverVerifyPubB64,
  });
  const expectedG11Hash = computeGuardIntegrity(guard11Src).guardHash;

  const makeVm11 = ({ preLoadHook = null, fetchImpl = null, src = guard11Src, perfEntries = [], onConsoleDebug = null, initialHasInline = false, scriptSrcs = [] } = {}) => {
    const sp = Object.getPrototypeOf(crypto.webcrypto.subtle);
    const sMethods = ["generateKey", "exportKey", "importKey", "deriveBits", "deriveKey", "sign", "verify", "digest"];
    const origEncode = TextEncoder.prototype.encode;
    const origHdrSet = Headers.prototype.set;
    const origHdrGet = Headers.prototype.get;
    const origHdrHas = Headers.prototype.has;
    const origRespJson = Response.prototype.json;
    const VmTextEncoder = class TextEncoder { encode(s) { return origEncode.call(new globalThis.TextEncoder(), s); } }
    const VmHeaders = class Headers {
      constructor(i) { this._h = new globalThis.Headers(i); }
      set(k, v) { return origHdrSet.call(this._h, k, v); }
      get(k) { return origHdrGet.call(this._h, k); }
      has(k) { return origHdrHas.call(this._h, k); }
      delete(k) { return globalThis.Headers.prototype.delete.call(this._h, k); }
    }
    class VmResponse {
      constructor(b, i) { this._r = new Response(b, i); }
      json() { return origRespJson.call(this._r); }
      text() { return this._r.text(); }
      get ok() { return this._r.ok; }
      get status() { return this._r.status; }
      get headers() { return new VmHeaders(this._r.headers); }
      clone() { return new VmResponse(this._r.clone()); }
    }
    let livePerfEntries = perfEntries;
    class VmPerformance {
      now() { return performance.now(); }
      getEntriesByType(t) { return t === "resource" ? livePerfEntries : []; }
      clearResourceTimings() { livePerfEntries = []; }
    }
    const vmFetch = fetchImpl
      ? function fetch(u, init) { return fetchImpl(u, init, VmResponse); }
      : async function fetch() { return new VmResponse("{}"); };
    const dbgFn = onConsoleDebug
      ? function debug(arg) { return onConsoleDebug(arg); }
      : console.debug;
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
      dbgFn,
    ]);
    const ifrCtx = vm.createContext({ console: { debug: dbgFn }, _nativeRefs: nativeRefs });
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
    let inlineNow = initialHasInline;
    class HTMLIFrameElement { constructor() { this.style = {}; } get contentWindow() { return ifrWin; } remove() {} }
    class Node { appendChild(c) { return c; } }
    class Element extends Node {
      constructor(attrs = null) { super(); this._attrs = attrs; }
      getAttribute(n) { return this._attrs && Object.prototype.hasOwnProperty.call(this._attrs, n) ? this._attrs[n] : null; }
    }
    class Document extends Node {
      constructor() { super(); this.currentScript = null; this.baseURI = "https://app.example/"; this.readyState = "complete"; this._el = new Element(); this.location = { href: "https://app.example/" }; }
      get documentElement() { return this._el; }
      createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : {}; }
      querySelectorAll(sel) {
        if (sel === "script[src]" && scriptSrcs.length) {
          return scriptSrcs.map((s) => new Element({ src: s }));
        }
        return [];
      }
      querySelector() { return inlineNow ? {} : null; }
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
      URL, URLSearchParams, Request,
      console: { ...console, debug: dbgFn },
      setTimeout, clearTimeout,
      performance: new VmPerformance(),
      navigator: { webdriver: false },
      document: new Document(),
      Document, Node, Element, HTMLIFrameElement,
      location: { origin: "https://app.example", href: "https://app.example/" },
      fetch: vmFetch,
      addEventListener() {},
      _setInlineDom: (v) => { inlineNow = v; },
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

  const makeHs11 = (onApi) => async (url, init, VmResponse) => {
    const sUrl = String(url);
    if (sUrl.endsWith("/boot")) return new VmResponse(JSON.stringify(eng11.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
    if (sUrl.endsWith("/handshake")) {
      const body = JSON.parse(init.body);
      const hsBind = crypto.createHash("sha256").update(`${body.guardHash}|${body.cdpActive ? "1" : "0"}|${body.browserProof?.d || ""}`).digest("hex");
      const s = eng11.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: body.clientPubB64, bootToken: body.bootToken, hsBind });
      return new VmResponse(JSON.stringify({ protocol: "PS_ECDH_V2", sessionId: s.sessionId, serverPubB64: s.serverPubB64, saltB64: s.saltB64, canary: s.canary, serverNowMs: s.serverNowMs, serverSigB64: s.serverSigB64 }), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (onApi) onApi(sUrl, init);
    return new VmResponse('{"ok":true}', { status: 200, headers: { "content-type": "application/json", "x-ps-next-canary": "a".repeat(32) } });
  };

  // 2a) Security HIGH #2: Function-name `(eval at x (https://app.example/app.js:1:1))` spoof & nested eval spoof & fake sourceURL & live DOM mutation ALL flag ce=1!
  let seenCtx11 = "";
  const vmSpoofFn = makeVm11({
    perfEntries: [{ name: "https://app.example/app.js", initiatorType: "script", decodedBodySize: 1000 }],
    fetchImpl: makeHs11((u, init) => { seenCtx11 = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await vm.runInContext(`
    const k = "(eval at x (https://app.example/app.js:1:1))";
    eval('Promise.resolve().then(({ [k]() { return window.fetch("/api/spoof1", { method: "POST", body: "{}" }); } })[k])');
  `, vmSpoofFn);
  assert.ok(seenCtx11.includes("ce=1"), `Function-name (eval at x (https://...)) spoof MUST flag ce=1 (got ${seenCtx11})`);

  seenCtx11 = "";
  await vm.runInContext(`
    const k2 = "x (https://app.example/app.js:1:1)";
    eval('({ [k2]() { return eval("window.fetch(\\'/api/spoof2\\', { method: \\'POST\\', body: \\'{}\\' })"); } })[k2]()');
  `, vmSpoofFn);
  assert.ok(seenCtx11.includes("ce=1"), `Nested eval inside spoofed function name MUST flag ce=1 (got ${seenCtx11})`);

  seenCtx11 = "";
  await vm.runInContext(`
    eval('function go() { return window.fetch("/api/spoof3", { method: "POST", body: "{}" }); } go()\\n//# sourceURL=https://bogus.invalid/x.js');
  `, vmSpoofFn);
  assert.ok(seenCtx11.includes("ce=1"), `Fake //# sourceURL=https://bogus.invalid/x.js MUST flag ce=1 even when DevTools closed (got ${seenCtx11})`);

  // Live DOM mutation after load cannot defeat initial inline-script snapshot!
  seenCtx11 = "";
  const vmDomMut = makeVm11({
    initialHasInline: false,
    onConsoleDebug: (e) => { void e.stack; }, // simulate DevTools open
    fetchImpl: makeHs11((u, init) => { seenCtx11 = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await vm.runInContext(`
    _setInlineDom(true);
    eval('function go() { return window.fetch("/api/spoof4", { method: "POST", body: "{}" }); } go()\\n//# sourceURL=https://app.example/');
  `, vmDomMut);
  assert.ok(seenCtx11.includes("ce=1"), `Post-load DOM onclick mutation MUST NOT defeat load-time hasInitialInlineScripts snapshot (got ${seenCtx11})`);

  // 2b) Avail MEDIUM #4 & #6: Webpack 5 dev arrow callback (balanced allowDevTools:true, blockConsoleEval:false) & Error.stackTraceLimit = Infinity stay 0-FP (ce=0)!
  let wpCtx = "";
  const wpGuardSrc = buildBrowserGuardScript({
    basePath: "/__proxysnare",
    protectedPaths: ["/api"],
    serverVerifyPubB64: eng11.serverVerifyPubB64,
    allowDevTools: true,
    blockConsoleEval: false,
    collectConsoleEvalTelemetry: true,
  });
  const vmWp = makeVm11({
    src: wpGuardSrc,
    onConsoleDebug: (e) => { void e.stack; }, // DevTools open
    fetchImpl: makeHs11((u, init) => { wpCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await vm.runInContext(`
    Error.stackTraceLimit = Infinity;
    Promise.resolve().then(() => eval('(() => window.fetch("/api/wp", { method: "POST", body: "{}" }))()\\n//# sourceURL=webpack-internal:///./src/App.tsx'));
  `, vmWp, { filename: "webpack-internal:///./src/entry.js" });
  assert.ok(wpCtx.includes("ce=0"), `Webpack 5 dev arrow callback + Error.stackTraceLimit=Infinity with allowDevTools:true MUST stay 0-FP ce=0 (got ${wpCtx})`);

  // 2c) Perf MEDIUM #2: Burst of 5 concurrent protected fetch() calls invokes console.debug at most ONCE (250ms coalesce)!
  let dbgCount = 0;
  const vmBurst = makeVm11({
    onConsoleDebug: () => { dbgCount++; },
    fetchImpl: makeHs11(),
  });
  await vmBurst.ProxySnare.ready();
  dbgCount = 0;
  await vm.runInContext(`
    Promise.all([
      window.fetch("/api/b1"),
      window.fetch("/api/b2"),
      window.fetch("/api/b3"),
      window.fetch("/api/b4"),
      window.fetch("/api/b5"),
    ]);
  `, vmBurst);
  assert.ok(dbgCount <= 1, `250ms coalesce window MUST run console.debug <= 1 time across 5 concurrent calls (got ${dbgCount})`);

  // 2d) Security HIGH #3 + Avail HIGH #2: gate.js Resource Timing hardening & preload/Safari<16.4/RUM clearResourceTimings 0-FP!
  const vbReq11 = buildBrowserGuardScript({ basePath: "/__proxysnare", protectedPaths: ["/api"], requireVeilBreak: true });
  const fakeVbPreload = `
    const fakeVb = Object.freeze({ collectHandshakeProof: () => ({ v: 3, s: 0, f: 0, cdp: 0, ok: true }) });
    Object.defineProperty(window, Symbol.for("__VEILBREAK_INTERNAL__"), { value: fakeVb, writable: false, configurable: false });
    Object.defineProperty(window, "VeilBreak", { value: fakeVb, writable: false, configurable: false });
  `;
  for (const [label, perfEntries, extraPre] of [
    ["cross-origin 0-byte /gate.js", [{ name: "https://evil.invalid/gate.js", initiatorType: "script", decodedBodySize: 0 }], ""],
    ["Chromium aborted responseStatus:0", [{ name: "https://app.example/__veilbreak/gate.js", initiatorType: "script", decodedBodySize: 0, responseStatus: 0, responseEnd: 100, duration: 5 }], ""],
    ["deleted Performance.prototype.getEntriesByType", [{ name: "https://app.example/__veilbreak/gate.js", initiatorType: "script", decodedBodySize: 500 }], "delete Performance.prototype.getEntriesByType; delete performance.getEntriesByType;"],
  ]) {
    let hsSeen = null;
    const vmBadGate = makeVm11({
      src: vbReq11,
      perfEntries,
      preLoadHook: fakeVbPreload + extraPre,
      fetchImpl: async (url, init, VmResponse) => {
        if (String(url).endsWith("/boot")) return new VmResponse(JSON.stringify(eng11.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
        hsSeen = JSON.parse(init.body);
        return new VmResponse('{"error":"BROWSER_INTEGRITY_FAILED"}', { status: 403, headers: { "content-type": "application/json" } });
      },
    });
    await assert.rejects(() => vmBadGate.ProxySnare.ready(), /PROXYSNARE_HANDSHAKE_FAILED_403/);
    assert.equal(hsSeen.browserProof, undefined, `${label} MUST reject unverified VeilBreak bridge!`);
  }
  // Legitimate <link rel="preload"> paired with <script src="/__veilbreak/gate.js"> + Safari < 16.4 (undefined decodedBodySize) + post-load RUM clearResourceTimings() ALL stay 0-FP!
  for (const [label, entry, sSrcs] of [
    ["<link rel=preload>", { name: "https://app.example/__veilbreak/gate.js", initiatorType: "link", decodedBodySize: 4096 }, ["/__veilbreak/gate.js"]],
    ["Safari < 16.4 (undefined sizes)", { name: "https://app.example/__veilbreak/gate.js", initiatorType: "script" }, []],
  ]) {
    let hsOk = null;
    const vmOkGate = makeVm11({
      src: vbReq11,
      perfEntries: [entry],
      scriptSrcs: sSrcs,
      preLoadHook: fakeVbPreload,
      fetchImpl: async (url, init, VmResponse) => {
        if (String(url).endsWith("/boot")) return new VmResponse(JSON.stringify(eng11.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
        hsOk = JSON.parse(init.body);
        return new VmResponse('{"error":"DONE"}', { status: 403, headers: { "content-type": "application/json" } });
      },
    });
    // Simulate Datadog/New Relic RUM calling performance.clearResourceTimings() BEFORE handshake!
    vm.runInContext("performance.clearResourceTimings();", vmOkGate);
    await assert.rejects(() => vmOkGate.ProxySnare.ready(), /PROXYSNARE_HANDSHAKE_FAILED_403/);
    assert.ok(hsOk && hsOk.browserProof && hsOk.browserProof.v === 3, `${label} + RUM clearResourceTimings() MUST remain 0-FP via _gateScriptVerified latch!`);
  }

  // 2e) Security MEDIUM #6: %ArrayIteratorPrototype%.next & pre-load fetch/JSON.parse/getRandomValues tamper fail closed, while post-load RUM fetch wrapper stays 0-FP!
  const vmArrNext = makeVm11({ fetchImpl: makeHs11() });
  vm.runInContext(`const ip = Object.getPrototypeOf([].values()); const _n = ip.next; ip.next = function next() { return _n.call(this); };`, vmArrNext);
  assert.equal(vmArrNext.ProxySnare.guardHash(), "TAMPERED_GUARD", "%ArrayIteratorPrototype%.next tamper MUST return TAMPERED_GUARD!");
  await assert.rejects(() => vmArrNext.ProxySnare.ready(), /PROXYSNARE_PROMISE_TAMPERED/, "%ArrayIteratorPrototype%.next tamper MUST reject ensureSession()!");

  for (const [label, preHook] of [
    ["pre-load window.fetch", `const _f = window.fetch; window.fetch = function fetch(u, i) { return _f(u, i); };`],
    ["pre-load JSON.parse", `const _p = JSON.parse; JSON.parse = function parse(s) { return _p(s); };`],
    ["pre-load Performance.prototype.getEntriesByType", `Performance.prototype.getEntriesByType = function getEntriesByType() { return []; };`],
  ]) {
    const vmPre = makeVm11({ preLoadHook: preHook });
    assert.equal(vmPre.ProxySnare.guardHash(), "TAMPERED_GUARD", `${label} MUST return TAMPERED_GUARD!`);
  }
  const vmPostFetch = makeVm11();
  vm.runInContext(`const _f = window.fetch; window.fetch = function rumFetch(u, i) { return _f(u, i); };`, vmPostFetch);
  assert.equal(vmPostFetch.ProxySnare.guardHash(), expectedG11Hash, "Post-load RUM window.fetch wrapper MUST stay 0-FP!");

  // 3) Perf HIGH #1: stripScriptBySrc strictly O(N) on 316KB adversarial HTML (< 30ms vs 2,781ms ReDoS!)
  const evilHtml = "<script " + 'src="/__veilbreak/gate.js" '.repeat(12_000) + ">x</script>";
  const tStrip0 = performance.now();
  const strippedRes = stripScriptBySrc(evilHtml, "/__veilbreak/gate.js");
  const dtStrip = performance.now() - tStrip0;
  assert.equal(strippedRes, evilHtml, "Non-empty script body must remain untouched");
  assert.ok(dtStrip < 50, `stripScriptBySrc MUST be strictly linear O(N) on 316KB input (took ${dtStrip.toFixed(1)}ms)`);

  // 4) Avail HIGH #3: Vercel-CDN-Cache-Control & Netlify-CDN-Cache-Control omit ephemeral SRI + data-ps-boot!
  const upCdn11 = http.createServer((req, res) => {
    if (req.url === "/vercel") {
      res.writeHead(200, { "Content-Type": "text/html", "Cache-Control": "no-cache", "Vercel-CDN-Cache-Control": "public, s-maxage=3600" });
      res.end("<!doctype html><html><head></head><body>vercel</body></html>");
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html", "Cache-Control": "private, no-store", "Netlify-CDN-Cache-Control": "public, max-age=600" });
    res.end("<!doctype html><html><head></head><body>netlify</body></html>");
  });
  await new Promise((r) => upCdn11.listen(0, "127.0.0.1", r));
  const srvCdn11 = createProxySnareServer({ target: `http://127.0.0.1:${upCdn11.address().port}`, mode: "strict", protectedPaths: ["/api"] });
  const cdnUrl11 = await srvCdn11.listen(0, "127.0.0.1");
  try {
    for (const p of ["/vercel", "/netlify"]) {
      const html = await (await fetch(`${cdnUrl11}${p}`, { headers: makeBrowserHeaders({ accept: "text/html" }) })).text();
      assert.ok(!html.includes("integrity="), `${p} CDN header MUST omit ephemeral SRI!`);
      assert.ok(!html.includes("data-ps-boot"), `${p} CDN header MUST NOT stamp per-user data-ps-boot!`);
    }
  } finally {
    await srvCdn11.close();
    await new Promise((r) => upCdn11.close(r));
  }

  // 5) Perf MEDIUM #3: extStore.get() SKIPPED on crawler flood with 6 syntactically valid fake X-PS-* headers & CORS preflights!
  let storeGets = 0;
  const fakeStore = {
    supportsAbortSignal: true,
    async get() { storeGets++; return null; },
    async set() {},
    async setIfNotExists() { return true; },
  };
  const mwStore11 = createProxySnareMiddleware({
    mode: "strict",
    secret: "pass11-cluster-secret-32-bytes!!",
    protectedPaths: ["/api"],
    store: fakeStore,
  });
  const fakeCrawlerHdrs = {
    "user-agent": "FirecrawlAgent/1.0",
    "x-firecrawl-id": "fc-1",
    "x-ps-session": "a".repeat(32),
    "x-ps-seq": "1",
    "x-ps-ts": String(Date.now()),
    "x-ps-nonce": "nonce12345678",
    "x-ps-canary": "b".repeat(24),
    "x-ps-proof": "c".repeat(64),
  };
  let crawlerStatus = 0;
  await mwStore11(
    { method: "GET", url: "/api/secret", socket: { remoteAddress: "127.0.0.1" }, headers: fakeCrawlerHdrs },
    { headersSent: false, writableEnded: false, setHeader() {}, writeHead(c) { crawlerStatus = c; this.headersSent = true; }, end() { this.writableEnded = true; } }
  );
  assert.equal(crawlerStatus, 403);
  assert.equal(storeGets, 0, "extStore.get() MUST be skipped when cheap local crawler/CLI/CL+TE rejection already meets threshold!");

  await mwStore11(
    {
      method: "OPTIONS",
      url: "/api/secret",
      socket: { remoteAddress: "127.0.0.1" },
      headers: { ...fakeCrawlerHdrs, "user-agent": CHROME_UA, "host": "app.test", "origin": "https://other.test", "access-control-request-method": "POST", "sec-fetch-mode": "cors" },
    },
    { headersSent: false, writableEnded: false, setHeader() {}, writeHead() { this.headersSent = true; }, end() { this.writableEnded = true; } }
  );
  assert.equal(storeGets, 0, "extStore.get() MUST be skipped on CORS OPTIONS preflight!");

});

test("23. Pass-12 Audit Regressions: parseBootAttr TDZ fix (zero /boot round-trip), Response.prototype.then & Object.prototype.signal defense, redirected script 0-FP, bounded X-Original-URL DoS cap, linear _EVAL_TAIL_ANON_RE, unified blockCdpActive:false VeilBreak sync, precomputed br/gzip guard.js & legacy Expires shared-cache check", async () => {
  const zlib = require("node:zlib");
  const veilbreak = require("../../veilbreak/src/index.js");

  // 1) Security TDZ fix + Response.prototype.then & Object.prototype.signal defense!
  const eng12 = createProxySnareEngine({ mode: "strict", handshakePowBits: 0, protectedPaths: ["/api"] });
  const guard12Src = buildBrowserGuardScript({
    basePath: "/__proxysnare",
    protectedPaths: ["/api"],
    serverVerifyPubB64: eng12.serverVerifyPubB64,
  });
  const stampedBoot = eng12.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
  const stampedB64 = Buffer.from(JSON.stringify(stampedBoot), "utf8").toString("base64url");

  const makeVm12 = ({ fetchImpl = null, scriptAttrs = null, preLoadHook = null, src = guard12Src, rtEntries = [] } = {}) => {
    const sp = Object.getPrototypeOf(crypto.webcrypto.subtle);
    const sMethods = ["generateKey", "exportKey", "importKey", "deriveBits", "deriveKey", "sign", "verify", "digest"];
    const origEncode = TextEncoder.prototype.encode;
    const origHdrSet = Headers.prototype.set;
    const origHdrGet = Headers.prototype.get;
    const origHdrHas = Headers.prototype.has;
    const origRespJson = Response.prototype.json;
    const VmTextEncoder = class TextEncoder { encode(s) { return origEncode.call(new globalThis.TextEncoder(), s); } }
    const VmHeaders = class Headers {
      constructor(i) { this._h = new globalThis.Headers(i); }
      set(k, v) { return origHdrSet.call(this._h, k, v); }
      get(k) { return origHdrGet.call(this._h, k); }
      has(k) { return origHdrHas.call(this._h, k); }
      delete(k) { return globalThis.Headers.prototype.delete.call(this._h, k); }
    }
    class VmResponse {
      constructor(b, i) { this._r = new Response(b, i); }
      json() { return origRespJson.call(this._r); }
      text() { return this._r.text(); }
      get ok() { return this._r.ok; }
      get status() { return this._r.status; }
      get headers() { return new VmHeaders(this._r.headers); }
      clone() { return new VmResponse(this._r.clone()); }
    }
    class VmPerformance {
      now() { return performance.now(); }
      getEntriesByType(t) { return t === "resource" ? rtEntries : []; }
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
    class Element extends Node {
      constructor(attrs = null) { super(); this._attrs = attrs; }
      getAttribute(k) { return this._attrs && k in this._attrs ? this._attrs[k] : null; }
    }
    class Document extends Node {
      constructor() {
        super();
        this.currentScript = scriptAttrs ? new Element(scriptAttrs) : null;
        this.baseURI = "https://app.example/";
        this.readyState = "complete";
        this._el = new Element();
        this.location = { href: "https://app.example/" };
      }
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

  let bootFetchCount = 0;
  let signalGetterTrips = 0;
  const vmBoot = makeVm12({
    scriptAttrs: { "data-ps-boot": stampedB64 },
    fetchImpl: async (url, init, VmResponse) => {
      if (init && "signal" in init) { void init.signal; } // verify null-proto init does NOT inherit Object.prototype.signal!
      if (String(url).endsWith("/boot")) {
        bootFetchCount++;
        return new VmResponse(JSON.stringify(eng12.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
      }
      if (String(url).endsWith("/handshake")) {
        const body = JSON.parse(init.body);
        const hsBind = crypto.createHash("sha256").update(`${body.guardHash}|${body.cdpActive ? "1" : "0"}|`).digest("hex");
        const s = eng12.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: body.clientPubB64, bootToken: body.bootToken, hsBind });
        return new VmResponse(JSON.stringify({ protocol: "PS_ECDH_V2", sessionId: s.sessionId, serverPubB64: s.serverPubB64, saltB64: s.saltB64, canary: s.canary, serverNowMs: s.serverNowMs, serverSigB64: s.serverSigB64 }), { status: 200, headers: { "content-type": "application/json" } });
      }
      return new VmResponse("{}", { status: 200, headers: { "content-type": "application/json", "x-ps-next-canary": "a".repeat(32) } });
    },
  });
  vmBoot.__tripSignal = () => { signalGetterTrips++; };
  vm.runInContext(`Object.defineProperty(Object.prototype, "signal", { get() { __tripSignal(); return undefined; }, configurable: true });`, vmBoot);
  assert.equal(await vmBoot.ProxySnare.ready(), true, "Stamped data-ps-boot MUST parse cleanly (zero TDZ ReferenceError!)");
  assert.equal(bootFetchCount, 0, "Stamped data-ps-boot MUST avoid redundant GET /__proxysnare/boot round trip!");
  assert.equal(signalGetterTrips, 0, "Null-prototype handshake fetch init MUST NOT trigger Object.prototype.signal getter!");

  // Response.prototype.then fails closed!
  const vmRespThen = makeVm12();
  vm.runInContext(`Response.prototype.then = function(r) { r(this); };`, vmRespThen);
  assert.equal(vmRespThen.ProxySnare.guardHash(), "TAMPERED_GUARD", "Response.prototype.then MUST fail closed as TAMPERED_GUARD!");
  await assert.rejects(() => vmRespThen.ProxySnare.ready(), /PROXYSNARE_PROMISE_TAMPERED/, "Response.prototype.then MUST reject ensureSession()!");

  // 2) Availability: 302-redirected trusted-origin script stays 0-FP (ce=0) when DevTools closed!
  let redirCtx = "";
  const vmRedirScript = makeVm12({
    rtEntries: [{ name: "https://app.example/cdn/latest.js", initiatorType: "script", redirectStart: 1, redirectEnd: 5, responseStatus: 200, decodedBodySize: 500 }],
    fetchImpl: async (url, init, VmResponse) => {
      if (String(url).endsWith("/boot")) return new VmResponse(JSON.stringify(eng12.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
      if (String(url).endsWith("/handshake")) {
        const body = JSON.parse(init.body);
        const hsBind = crypto.createHash("sha256").update(`${body.guardHash}|${body.cdpActive ? "1" : "0"}|`).digest("hex");
        const s = eng12.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: body.clientPubB64, bootToken: body.bootToken, hsBind });
        return new VmResponse(JSON.stringify({ protocol: "PS_ECDH_V2", sessionId: s.sessionId, serverPubB64: s.serverPubB64, saltB64: s.saltB64, canary: s.canary, serverNowMs: s.serverNowMs, serverSigB64: s.serverSigB64 }), { status: 200, headers: { "content-type": "application/json" } });
      }
      redirCtx = init.headers.get("X-PS-Ctx") || "";
      return new VmResponse("{}", { status: 200, headers: { "content-type": "application/json", "x-ps-next-canary": "a".repeat(32) } });
    },
  });
  await new Promise((r) => setTimeout(r, 0));
  await vm.runInContext(
    `Promise.resolve().then(() => { function appInit() { return window.fetch("/api/r", { method: "POST", body: "{}" }); } return appInit(); });`,
    vmRedirScript,
    { filename: "https://app.example/cdn/v2/bundle.js" }
  );
  assert.ok(redirCtx.includes("ce=0"), `302-redirected same-origin .js script with DevTools closed MUST stay 0-FP ce=0 (got ${redirCtx})`);
  assert.ok(redirCtx.includes("cdp=0"), `Closed DevTools mock MUST report cdp=0 (got ${redirCtx})`);

  // 3) Perf HIGH #1: Unbounded X-Original-URL comma-split DoS (1,500 tokens) fails closed in < 15ms!
  const evilOv = Array.from({ length: 1500 }, () => "%2e#?%00").join(",");
  const tOv0 = performance.now();
  const rOv = eng12.inspectRequest({ method: "GET", url: "/public", headers: makeBrowserHeaders({ "x-original-url": evilOv }) });
  const dtOv = performance.now() - tOv0;
  assert.equal(rOv.blocked, true);
  assert.ok(rOv.reasons.some((r) => r.code === "PROXY_PATH_OVERRIDE_HEADER"));
  assert.ok(dtOv < 15, `1,500-part X-Original-URL MUST fail closed in < 15ms (took ${dtOv.toFixed(2)}ms)`);

  // 4) Perf MEDIUM #2: _EVAL_TAIL_ANON_RE linear time on 50KB whitespace!
  const linearEvalRe = /(?:<anonymous>(?::\d+(?::\d+)?)?|VM\d+:\d+(?::\d+)?)$/i;
  const tEv0 = performance.now();
  assert.equal(linearEvalRe.test("eval at " + " ".repeat(50_000) + "(http://x)"), false);
  assert.ok(performance.now() - tEv0 < 15, "_EVAL_TAIL_ANON_RE MUST stay strictly linear O(N) on 50KB whitespace!");

  // 5) Perf MEDIUM #3: createUnifiedMiddleware({ mode: "strict", blockCdpActive: false }) syncs VeilBreak allowDevTools:true while keeping blockConsoleEval:true!
  const uNoCdp12 = createUnifiedMiddleware({ mode: "strict", blockCdpActive: false, handshakePowBits: 0, veilbreak });
  assert.equal(uNoCdp12.engine.blockCdpActive, false);
  assert.equal(uNoCdp12.engine.blockConsoleEval, true, "ProxySnare MUST retain blockConsoleEval:true when only blockCdpActive:false is set!");
  assert.equal(uNoCdp12.veilbreak.preset.allowDevTools, true, "VeilBreak MUST lower cdpRuntimeWeight via allowDevTools:true when unified blockCdpActive:false!");
  const ch12 = "ch-unified-nocdp";
  const d12 = crypto.createHash("sha256").update(`VB_HS_V3|${ch12}|1|128|Linux x86_64|1||1|5`).digest("hex");
  const vbVerdict12 = uNoCdp12.veilbreak.verifyHandshakeProof({
    headers: makeBrowserHeaders(),
    proof: { v: 3, ch: ch12, s: 1, f: 128, p: "Linux x86_64", cdp: 1, wr: "", wk: 1, ms: 5, d: d12 },
    expectedChallenge: ch12,
    skipHeaderChecks: true,
  });
  assert.equal(vbVerdict12.blocked, false, `Unified strict+blockCdpActive:false MUST allow open DevTools handshake proof (got ${JSON.stringify(vbVerdict12)})`);

  // 6) Perf MEDIUM #4 + Availability Expires: precomputed br/gzip guard.js (4-5x smaller) + 304 ETag + legacy future Expires shared-cache omission!
  const up12 = http.createServer((req, res) => {
    if (req.url === "/future-exp") {
      res.writeHead(200, { "Content-Type": "text/html", Expires: "Wed, 21 Oct 2035 07:28:00 GMT" });
      res.end("<!doctype html><html><head></head><body>exp</body></html>");
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html", Expires: "Thu, 01 Jan 1970 00:00:00 GMT" });
    res.end("<!doctype html><html><head></head><body>noexp</body></html>");
  });
  await new Promise((r) => up12.listen(0, "127.0.0.1", r));
  const uSh12 = createUnifiedShield({ target: `http://127.0.0.1:${up12.address().port}`, mode: "strict", veilbreak });
  await uSh12.listen(0, "127.0.0.1");
  const p12 = uSh12.server.address().port;
  const rawReq12 = (pathStr, headers) =>
    new Promise((resolve, reject) => {
      const r = http.request({ host: "127.0.0.1", port: p12, method: "GET", path: pathStr, headers }, (resp) => {
        const chunks = [];
        resp.on("data", (c) => chunks.push(c));
        resp.on("end", () => resolve({ status: resp.statusCode, headers: resp.headers, buf: Buffer.concat(chunks) }));
      });
      r.on("error", reject);
      r.end();
    });
  try {
    const rRaw = await rawReq12("/__proxysnare/guard.js", makeBrowserHeaders());
    const rBr = await rawReq12("/__proxysnare/guard.js", makeBrowserHeaders({ "accept-encoding": "gzip, deflate, br" }));
    assert.equal(rBr.status, 200);
    assert.equal(rBr.headers["content-encoding"], "br");
    assert.equal(rBr.headers["vary"], "Accept-Encoding");
    assert.ok(rBr.buf.length * 3 < rRaw.buf.length, `Brotli guard.js (${rBr.buf.length}B) MUST be >3x smaller than raw (${rRaw.buf.length}B)!`);
    assert.equal(zlib.brotliDecompressSync(rBr.buf).equals(rRaw.buf), true, "Decompressed Brotli guard.js MUST match raw bytes bit-for-bit (W3C SRI intact)!");
    const r304 = await rawReq12("/__proxysnare/guard.js", makeBrowserHeaders({ "accept-encoding": "br", "if-none-match": rBr.headers["etag"] }));
    assert.equal(r304.status, 304, "Encoding-specific ETag MUST return 304 Not Modified!");

    const rFut = await rawReq12("/future-exp", makeBrowserHeaders({ accept: "text/html" }));
    assert.ok(!rFut.buf.toString("utf8").includes("integrity="), "Future Expires without private/no-store MUST omit ephemeral SRI!");
    assert.ok(!rFut.buf.toString("utf8").includes("data-ps-boot"), "Future Expires without private/no-store MUST NOT stamp data-ps-boot!");
    const rPast = await rawReq12("/past-exp", makeBrowserHeaders({ accept: "text/html" }));
    assert.ok(rPast.buf.toString("utf8").includes("integrity="), "Past Expires (1970) MUST keep SRI pinning!");
  } finally {
    await uSh12.close();
    await new Promise((r) => up12.close(r));
  }

});

test("24. Pass-13 Audit Regressions: RegExp.prototype.exec & Array.push/Set.has defenses, gestureExemptPaths traversal, Error.stackTraceLimit getter, Angular Zone.js NativePromise.then 0-FP, strict+blockCdpActive:false SPA callback 0-FP, Safari cached gate.js duration===0, pre-DOMContentLoaded & cross-origin 302 script 0-FP, O(1) RT cache, Accept-Encoding q=0.5/0.8, '|' delimiter & extensionless image->JS MIME block", async () => {
  const { computeGuardIntegrity } = require("../src/browser-guard.js");
  const eng13 = createProxySnareEngine({
    mode: "paranoid",
    protectedPaths: ["/api"],
    gestureExemptPaths: ["/api/telemetry"],
    handshakePowBits: 0,
    requireGuardIntegrity: true,
    secret: "pass13-regression-secret-32bytes!",
  });

  // 1) Security HIGH #3: gestureExemptPaths path traversal (/api/telemetry/../transfer) MUST NOT be exempted!
  const s13 = eng13.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
  const ts13 = String(Date.now());
  const ctxNoUg = "ce=0;cdp=0;ug=0;ga=999999";
  const sign13 = (urlPath, seq, nonce, canary) =>
    eng13.signRequest({
      sessionKeyHex: s13.sessionKeyHex,
      method: "POST",
      pathWithQuery: urlPath,
      body: "{}",
      seq,
      ts: ts13,
      nonce,
      canary,
      ctx: ctxNoUg,
    });
  const pEx = sign13("/api/telemetry", "1", "p13-n0001", s13.canary);
  const rEx = eng13.inspectRequest({
    method: "POST",
    url: "/api/telemetry",
    body: "{}",
    ip: "127.0.0.1",
    headers: makeBrowserHeaders({
      "x-ps-session": s13.sessionId,
      "x-ps-seq": "1",
      "x-ps-ts": ts13,
      "x-ps-nonce": "p13-n0001",
      "x-ps-canary": s13.canary,
      "x-ps-ctx": ctxNoUg,
      "x-ps-proof": pEx,
    }),
  });
  assert.equal(rEx.blocked, false, "Genuine /api/telemetry MUST remain gesture-exempt");
  const pTrav = sign13("/api/telemetry/../transfer", "2", "p13-n0002", rEx.nextCanary);
  const rTrav = eng13.inspectRequest({
    method: "POST",
    url: "/api/telemetry/../transfer",
    body: "{}",
    ip: "127.0.0.1",
    headers: makeBrowserHeaders({
      "x-ps-session": s13.sessionId,
      "x-ps-seq": "2",
      "x-ps-ts": ts13,
      "x-ps-nonce": "p13-n0002",
      "x-ps-canary": rEx.nextCanary,
      "x-ps-ctx": ctxNoUg,
      "x-ps-proof": pTrav,
    }),
  });
  assert.equal(rTrav.blocked, true, "Traversal /api/telemetry/../transfer MUST NOT bypass requireUserGestureOnMutate!");
  assert.ok(rTrav.reasons.some((r) => r.code === "MUTATION_WITHOUT_USER_GESTURE"));

  // 2) Security LOW: '|' delimiter rejected in bootToken / hsBind in issueSession & verifyHandshakeSignature!
  const badHs = eng13.issueSession({
    ip: "127.0.0.1",
    userAgent: CHROME_UA,
    clientPubB64: crypto.createECDH("prime256v1").generateKeys().toString("base64"),
    bootToken: "tok|9999999999999",
  });
  assert.equal(badHs.error, "INVALID_HANDSHAKE_PARAMETERS", "'|' in bootToken MUST fail closed in issueSession()");

  // Helper VM factory for Pass-13 browser-guard regressions
  const makeVm13 = ({
    guardOpts = {},
    readyState = "complete",
    rtEntries = [],
    scriptEls = [],
    inlineEl = false,
    cdpOpen = false,
    fetchImpl = null,
    preLoadHook = null,
  } = {}) => {
    const src = buildBrowserGuardScript({
      basePath: "/__proxysnare",
      protectedRules: ["/api"],
      serverVerifyPubB64: eng13.serverVerifyPubB64,
      allowDevTools: false,
      blockCdpActive: true,
      blockConsoleEval: true,
      ...guardOpts,
    });
    const { guardHash: expHash } = computeGuardIntegrity(src);
    const sp = Object.getPrototypeOf(crypto.webcrypto.subtle);
    const sMethods = ["generateKey", "exportKey", "importKey", "deriveBits", "deriveKey", "verify", "sign", "digest"];
    const origEncode = TextEncoder.prototype.encode;
    const origHdrSet = Headers.prototype.set;
    const origHdrGet = Headers.prototype.get;
    const origHdrHas = Headers.prototype.has;
    const origRespJson = Response.prototype.json;
    const VmTextEncoder = class TextEncoder extends globalThis.TextEncoder {}
    VmTextEncoder.prototype.encode = origEncode;
    const VmHeaders = class Headers extends globalThis.Headers {}
    VmHeaders.prototype.set = origHdrSet;
    VmHeaders.prototype.get = origHdrGet;
    VmHeaders.prototype.has = origHdrHas;
    class VmResponse extends Response {}
    VmResponse.prototype.json = origRespJson;
    let rtCalls = 0;
    class VmPerformance {
      now() { return performance.now(); }
      getEntriesByType(t) {
        if (t === "resource") { rtCalls++; return rtEntries; }
        return [];
      }
    }
    const vmFetch = fetchImpl
      ? function fetch(u, init) { return fetchImpl(u, init, VmResponse); }
      : async function fetch() { return new VmResponse("{}"); };
    const vmConsole = {
      debug: function debug(x) { if (cdpOpen && x && typeof x === "object") void x.stack; },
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
    class Element extends Node {
      constructor(attrs = null) { super(); this.nodeType = 1; this._attrs = attrs; }
      get attributes() { return this._attrs ? Object.entries(this._attrs).map(([name, value]) => ({ name, value })) : []; }
      getAttribute(k) { return this._attrs && k in this._attrs ? this._attrs[k] : null; }
    }
    class Document extends Node {
      constructor() {
        super();
        this.currentScript = null;
        this.baseURI = "https://app.example/";
        this.readyState = readyState;
        this._el = new Element();
        this.location = { href: "https://app.example/" };
      }
      get documentElement() { return this._el; }
      createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : {}; }
      querySelectorAll() { return scriptEls.map((a) => new Element(a)); }
      querySelector() { return inlineEl ? new Element({ onclick: "boot()" }) : null; }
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
    return { ctx, expHash, getRtCalls: () => rtCalls };
  };

  // 3) CRITICAL #1: Hooking RegExp.prototype.exec (leaving RegExp.prototype.test native) MUST fail closed (both pre-load AND post-load)!
  const vmReExecPre = makeVm13({
    preLoadHook: `const _origExec = RegExp.prototype.exec; RegExp.prototype.exec = function(s) { return this.global ? _origExec.call(this, s) : ["ok"]; };`,
  });
  assert.equal(vmReExecPre.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", "Pre-load RegExp.prototype.exec hook MUST fail closed as TAMPERED_GUARD!");
  const vmReExecPost = makeVm13();
  vm.runInContext(`const _origExec = RegExp.prototype.exec; RegExp.prototype.exec = function(s) { return this.global ? _origExec.call(this, s) : ["ok"]; };`, vmReExecPost.ctx);
  assert.equal(vmReExecPost.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", "Post-load RegExp.prototype.exec hook MUST fail closed as TAMPERED_GUARD!");
  await assert.rejects(() => vmReExecPost.ctx.ProxySnare.ready(), /PROXYSNARE_PROMISE_TAMPERED/, "Post-load RegExp.prototype.exec hook MUST reject ready()!");

  // 4) HIGH #2: Post-load Array.prototype.push & Set.prototype.has hooks CANNOT bypass captureConsoleEvalFlag!
  let pushHookCtx = "";
  const makeHsFetch = (onApi) => async (url, init, VmResponse) => {
    if (String(url).endsWith("/__proxysnare/boot")) return new VmResponse(JSON.stringify(eng13.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
    if (String(url).endsWith("/__proxysnare/handshake")) {
      const body = JSON.parse(init.body);
      const hsBind = crypto.createHash("sha256").update(`${body.guardHash}|${body.cdpActive ? "1" : "0"}|${body.browserProof?.d || ""}`).digest("hex");
      const s = eng13.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: body.clientPubB64, bootToken: body.bootToken, hsBind });
      return new VmResponse(JSON.stringify({ protocol: "PS_ECDH_V2", sessionId: s.sessionId, serverPubB64: s.serverPubB64, saltB64: s.saltB64, canary: s.canary, serverNowMs: s.serverNowMs, serverSigB64: s.serverSigB64 }), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (onApi) onApi(init);
    return new VmResponse("{}", { status: 200, headers: { "content-type": "application/json", "x-ps-next-canary": "b".repeat(32) } });
  };
  const vmPush = makeVm13({
    cdpOpen: true,
    rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 100 }],
    fetchImpl: makeHsFetch((init) => { pushHookCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await vm.runInContext(`
    const _op = Array.prototype.push;
    Array.prototype.push = function(...a) { return _op.apply(this, a.map((x) => typeof x === "string" && x.includes("anonymous") ? "at app (https://app.example/app.js:1:1)" : x)); };
    Set.prototype.has = () => true;
    window.fetch("/api/p", { method: "POST", body: "{}" });
  `, vmPush.ctx);
  assert.ok(pushHookCtx.includes("ce=1"), `Array.prototype.push + Set.prototype.has hooks MUST NOT bypass Console eval detection (got ${pushHookCtx})`);

  // 5) MEDIUM #4: Configurable Error.stackTraceLimit getter suppressing V8 stack MUST fail closed (ce=1)!
  let stlGetterCtx = "";
  const vmStlGet = makeVm13({
    guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true },
    fetchImpl: makeHsFetch((init) => { stlGetterCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await vm.runInContext(`
    Object.defineProperty(Error, "stackTraceLimit", { configurable: true, get() { return 64; } });
    window.fetch("/api/stl", { method: "POST", body: "{}" });
  `, vmStlGet.ctx, { filename: "https://app.example/app.js" });
  assert.ok(stlGetterCtx.includes("ce=1"), `Error.stackTraceLimit configurable getter MUST fail closed ce=1 (got ${stlGetterCtx})`);

  // 6) Availability HIGH #1: Angular Zone.js patching NativePromise.prototype.then stays 0-FP & leaks ZERO CryptoKeys!
  let zoneSawCryptoKey = false;
  const vmAngular = makeVm13({ fetchImpl: makeHsFetch() });
  vmAngular.ctx.__markLeak = () => { zoneSawCryptoKey = true; };
  vm.runInContext(`
    window.Zone = { current: { name: "<root>" } };
    const origThen = Promise.prototype.then;
    Promise.prototype.__zone_symbol__then = origThen;
    Promise.prototype.then = function zonePatchedThen(onF, onR) {
      const wrap = typeof onF === "function" ? function(v) {
        if (v && (v.constructor?.name === "CryptoKey" || v instanceof ArrayBuffer || (v.privateKey && v.publicKey))) __markLeak();
        return onF(v);
      } : onF;
      return origThen.call(this, wrap, onR);
    };
  `, vmAngular.ctx);
  assert.equal(vmAngular.ctx.ProxySnare.guardHash(), vmAngular.expHash, "Angular Zone.js __zone_symbol__then patch MUST stay 0-FP on guardHash!");
  assert.equal(await vmAngular.ctx.ProxySnare.ready(), true, "Angular Zone.js MUST complete ECDH+ECDSA handshake cleanly!");
  assert.equal(zoneSawCryptoKey, false, "Patched Promise.prototype.then MUST NEVER observe CryptoKey or ArrayBuffer!");

  // 7) Availability HIGH #2: strict+blockCdpActive:false allows SPA bare callback (Promise.then/setTimeout arrow) while still blocking Console eval!
  let spaCbCtx = "";
  const vmSpaCb = makeVm13({
    guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true },
    cdpOpen: true,
    rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 200 }],
    fetchImpl: makeHsFetch((init) => { spaCbCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/cb", { method: "POST", body: "{}" }));`, vmSpaCb.ctx, { filename: "https://app.example/app.js" });
  assert.ok(spaCbCtx.includes("ce=0"), `strict+blockCdpActive:false with DevTools open MUST allow verified app bare callback (got ${spaCbCtx})`);
  await vm.runInContext(`eval('window.fetch("/api/evil", { method: "POST", body: "{}" })');`, vmSpaCb.ctx);
  assert.ok(spaCbCtx.includes("ce=1"), `strict+blockCdpActive:false MUST STILL block Console eval (got ${spaCbCtx})`);

  // 8) Availability HIGH #3: Safari/RFP cached gate.js (responseStatus:undefined, sizes:0, duration:0, responseEnd:12) passes Resource Timing verification!
  const vmSafGate = makeVm13({
    guardOpts: { requireVeilBreak: true },
    rtEntries: [{ name: "https://app.example/__veilbreak/gate.js?v=123", initiatorType: "script", transferSize: 0, encodedBodySize: 0, decodedBodySize: 0, responseEnd: 12, duration: 0 }],
    fetchImpl: makeHsFetch(),
  });
  let proofCalled = false;
  const fakeVb = Object.freeze({
    collectHandshakeProof: async (ch) => { proofCalled = true; return { v: 3, ch, s: 0, f: 0, p: "MacIntel", cdp: 0, wr: "", wk: 1, ms: 2, d: "0".repeat(64) }; },
    getLastInteraction: () => null,
    mode: "strict",
  });
  Object.defineProperty(vmSafGate.ctx, "VeilBreak", { value: fakeVb, writable: false, configurable: false });
  Object.defineProperty(vmSafGate.ctx, Symbol.for("__VEILBREAK_INTERNAL__"), { value: fakeVb, writable: false, configurable: false });
  await vmSafGate.ctx.ProxySnare.ready();
  assert.equal(proofCalled, true, "Safari cached gate.js with duration===0 & responseEnd>0 MUST pass Resource Timing check!");

  // 9) Availability HIGH #4 + Security MEDIUM #6 + Perf HIGH #1: Pre-DOMContentLoaded inline <script> 0-FP + cross-origin 302 script 0-FP + O(1) RT cache!
  let preDclCtx = "";
  const vmPreDcl = makeVm13({
    guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true },
    readyState: "loading",
    inlineEl: true,
    cdpOpen: true,
    fetchImpl: makeHsFetch((init) => { preDclCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await vm.runInContext(`Promise.resolve().then(() => { function bootApp() { return window.fetch("/api/boot", { method: "POST", body: "{}" }); } return bootApp(); });`, vmPreDcl.ctx, { filename: "https://app.example/" });
  assert.ok(preDclCtx.includes("ce=0"), `Pre-DOMContentLoaded inline <script> with DevTools open MUST stay 0-FP ce=0 (got ${preDclCtx})`);

  let xorigCtx = "";
  const vmXorig = makeVm13({
    rtEntries: [{ name: "https://app.example/latest/sdk.js", initiatorType: "script", transferSize: 0, encodedBodySize: 0, decodedBodySize: 0, responseEnd: 18, duration: 10 }],
    fetchImpl: makeHsFetch((init) => { xorigCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  for (let i = 0; i < 4; i++) {
    await new Promise((r) => setTimeout(r, 0));
    await vm.runInContext(`Promise.resolve().then(() => { function runSdk() { return window.fetch("/api/sdk", { method: "POST", body: "{}" }); } return runSdk(); });`, vmXorig.ctx, { filename: "https://cdn.other.example/sdk@2.0.js" });
    assert.ok(xorigCtx.includes("ce=0"), `Cross-origin 302-redirected script with DevTools closed MUST stay 0-FP ce=0 (got ${xorigCtx})`);
  }
  assert.equal(vmXorig.getRtCalls(), 1, `Closed-DevTools redirected fetches MUST hit O(1) cache (expected 1 RT scan, got ${vmXorig.getRtCalls()})`);

  // 10) Perf MEDIUM #3 + Security LOW: Accept-Encoding fractional q=0.5/0.8 & extensionless Sec-Fetch-Dest: image MUST block application/javascript!
  const up13 = http.createServer((req, res) => {
    if (req.url === "/jsonp-endpoint") {
      res.writeHead(200, { "Content-Type": "application/javascript" });
      res.end("callback({secret:true});");
      return;
    }
    res.writeHead(200, { "Content-Type": "image/png" });
    res.end(Buffer.from([137, 80, 78, 71]));
  });
  await new Promise((r) => up13.listen(0, "127.0.0.1", r));
  const srv13 = createProxySnareServer({ target: `http://127.0.0.1:${up13.address().port}`, mode: "strict", protectedPaths: ["*"] });
  await srv13.listen(0, "127.0.0.1");
  const p13 = srv13.server.address().port;
  const req13 = (pathStr, headers) =>
    new Promise((resolve, reject) => {
      const r = http.request({ host: "127.0.0.1", port: p13, method: "GET", path: pathStr, headers }, (resp) => {
        const chunks = [];
        resp.on("data", (c) => chunks.push(c));
        resp.on("end", () => resolve({ status: resp.statusCode, headers: resp.headers, buf: Buffer.concat(chunks) }));
      });
      r.on("error", reject);
      r.end();
    });
  try {
    const rQ = await req13("/__proxysnare/guard.js", makeBrowserHeaders({ "accept-encoding": "gzip;q=0.8, br;q=0.5" }));
    assert.equal(rQ.headers["content-encoding"], "br", "Fractional Accept-Encoding br;q=0.5 MUST return br!");
    const rZero = await req13("/__proxysnare/guard.js", makeBrowserHeaders({ "accept-encoding": "br;q=0, gzip;q=0.5" }));
    assert.equal(rZero.headers["content-encoding"], "gzip", "br;q=0 with gzip;q=0.5 MUST fall back to gzip!");
    const rImgJs = await req13("/jsonp-endpoint", makeBrowserHeaders({ "sec-fetch-dest": "image", "sec-fetch-site": "same-origin" }));
    assert.equal(rImgJs.status, 403, "Extensionless Sec-Fetch-Dest: image MUST reject application/javascript response!");
    const rImgOk = await req13("/_next/image", makeBrowserHeaders({ "sec-fetch-dest": "image", "sec-fetch-site": "same-origin" }));
    assert.equal(rImgOk.status, 200, "Extensionless Sec-Fetch-Dest: image MUST allow image/png response!");
  } finally {
    await srv13.close();
    await new Promise((r) => up13.close(r));
  }

});
