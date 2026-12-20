"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const http = require("node:http");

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
  runCleanVmMicrotask,
  vm,
  CHROME_UA,
  makeBrowserHeaders,
  performBrowserEcdhHandshake,
} = require("./helpers.js");

test("25. Pass-14 Audit Regressions: Error.prototype.name & guardMarker fn-name stack spoofing blocked, String/Math/Uint8Array/Int32Array tamper defenses, multi-worker OPTIONS+X-PS-Session & onDetect on distributed nonce replay, synchronous passive-click TTL across handshake RTT, RFC 9111 no-store+Expires:0, TAO-masked CORS module redirect & pre-DevTools cache, single startup iframe & balanced guardHash skip, parseHttpOriginHost & expired nonce parity", async () => {
  const { parseHttpOriginHost } = require("../src/detector.js");
  const { buildBrowserGateScript } = require("../../veilbreak/src/browser-sdk.js");

  const eng14 = createProxySnareEngine({
    mode: "strict",
    protectedPaths: ["/api"],
    handshakePowBits: 0,
    requireGuardIntegrity: true,
    secret: "pass14-regression-secret-32bytes!",
  });

  // Helper VM for Pass-14 browser-guard regressions
  const makeVm14 = ({
    guardOpts = {},
    rtEntries = [],
    initScripts = [],
    cdpOpenRef = { v: false },
    nowRef = { v: 1000 },
    fetchImpl = null,
    preLoadHook = null,
  } = {}) => {
    const src = buildBrowserGuardScript({
      basePath: "/__proxysnare",
      protectedRules: ["/api"],
      serverVerifyPubB64: eng14.serverVerifyPubB64,
      allowDevTools: false,
      blockCdpActive: true,
      blockConsoleEval: true,
      requireGuardIntegrity: true,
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
    let iframeCount = 0;
    const listeners = {};
    class VmPerformance {
      now() { return nowRef.v; }
      getEntriesByType(t) { return t === "resource" ? rtEntries : []; }
    }
    const vmFetch = fetchImpl
      ? function fetch(u, init) { return fetchImpl(u, init, VmResponse); }
      : async function fetch() { return new VmResponse("{}"); };
    const vmConsole = {
      debug: function debug(x) { if (cdpOpenRef.v && x && typeof x === "object") void x.stack; },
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
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "debug", "get isTrusted", "webdriver", "platform", "userAgent", "toDataURL", "getImageData", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get readyState", "get responseURL", "getResponseHeader"]);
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
      constructor() { super(); this.style = {}; }
      getAttribute() { return null; }
      remove() {}
      get offsetWidth() { return 100; }
      closest() { return this.tagName === "BUTTON" ? this : null; }
      getClientRects() { return [this.getBoundingClientRect()]; }
      getBoundingClientRect() { return { left: 10, top: 10, right: 90, bottom: 40, width: 80, height: 30 }; }
    }
    class Document extends Node {
      constructor() {
        super();
        this.currentScript = null;
        this.baseURI = "https://app.example/";
        this.readyState = "complete";
        this._el = new Element();
        this.body = new Element();
        this.location = { href: "https://app.example/" };
      }
      get documentElement() { return this._el; }
      createElement(t) {
        if (t === "iframe") { iframeCount++; return new HTMLIFrameElement(); }
        if (t === "canvas") return { width: 32, height: 32, getContext() { return null; } };
        return new Element();
      }
      querySelectorAll() { return []; }
      querySelector() { return null; }
      addEventListener() {}
    }
    const VmEvent = class Event { constructor(t, trusted) { this.type = t; this._tr = trusted; } get isTrusted() { return this._tr; } }
    class VmNavigator {}
    Object.defineProperty(VmNavigator.prototype, "webdriver", { get: function webdriver() { return false; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "platform", { get: function platform() { return "Linux x86_64"; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "userAgent", { get: function userAgent() { return CHROME_UA; }, configurable: true });
    const navInst = Object.create(VmNavigator.prototype);
    navInst.hardwareConcurrency = 8;
    navInst.maxTouchPoints = 0;
    const ctx = vm.createContext({
      crypto: crypto.webcrypto,
      SubtleCrypto: sp.constructor,
      TextEncoder: VmTextEncoder,
      TextDecoder,
      Headers: VmHeaders,
      Response: VmResponse,
      Performance: VmPerformance,
      Event: VmEvent,
      Navigator: VmNavigator,
      HTMLCanvasElement: { prototype: { toDataURL: function toDataURL() { return ""; } } },
      CanvasRenderingContext2D: { prototype: { getImageData: function getImageData() { return { data: [] }; } } },
      URL, URLSearchParams, Request, console: vmConsole, setTimeout, clearTimeout,
      performance: new VmPerformance(),
      screen: { width: 1440, height: 900, availWidth: 1440, availHeight: 860 },
      innerWidth: 1200, innerHeight: 800, outerWidth: 1200, outerHeight: 880, devicePixelRatio: 1, screenX: 10, screenY: 10,
      navigator: navInst,
      document: new Document(),
      Document, Node, Element, HTMLIFrameElement,
      location: { origin: "https://app.example", href: "https://app.example/" },
      fetch: vmFetch,
      addEventListener(ev, fn) { (listeners[ev] ||= []).push(fn); },
      getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1" }),
      _nativeRefs: nativeRefs,
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "get isTrusted", "webdriver", "platform", "userAgent", "toDataURL", "getImageData", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get readyState", "get responseURL", "getResponseHeader"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
      })();`,
      ctx
    );
    if (preLoadHook) vm.runInContext(preLoadHook, ctx);
    vm.runInContext(src, ctx);
    return { ctx, src, expHash, listeners, getIframeCount: () => iframeCount, VmEvent, Element };
  };

  const makeHsFetch14 = (onApi, { onHandshake = null, hsDelayHook = null } = {}) => async (url, init, VmResponse) => {
    if (String(url).endsWith("/__proxysnare/boot")) {
      return new VmResponse(JSON.stringify(eng14.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (String(url).endsWith("/__proxysnare/handshake")) {
      if (hsDelayHook) hsDelayHook();
      const body = JSON.parse(init.body);
      if (onHandshake) onHandshake(body);
      const hsBind = crypto.createHash("sha256").update(`${body.guardHash}|${body.cdpActive ? "1" : "0"}|${body.browserProof?.d || ""}`).digest("hex");
      const s = eng14.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: body.clientPubB64, bootToken: body.bootToken, hsBind });
      return new VmResponse(JSON.stringify({ protocol: "PS_ECDH_V2", sessionId: s.sessionId, serverPubB64: s.serverPubB64, saltB64: s.saltB64, canary: s.canary, serverNowMs: s.serverNowMs, serverSigB64: s.serverSigB64 }), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (onApi) onApi(init);
    return new VmResponse("{}", { status: 200, headers: { "content-type": "application/json", "x-ps-next-canary": "b".repeat(32) } });
  };

  // 1) HIGH #2: Error.prototype.name/message frame injection AND function named "/__proxysnare/guard.js" CANNOT bypass ce=1!
  let spoofCtx = "";
  const vmSpoof = makeVm14({
    guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true },
    rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 200 }],
    fetchImpl: makeHsFetch14((init) => { spoofCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await vm.runInContext(`
    Error.prototype.name = "Error\\n    at legit (https://app.example/app.js:1:1)";
    Error.prototype.message = "\\n    at legit2 (https://app.example/app.js:1:1)";
    const evilObj = { ["/__proxysnare/guard.js"]() { return window.fetch("/api/spoof", { method: "POST", body: "{}" }); } };
    evilObj["/__proxysnare/guard.js"]();
  `, vmSpoof.ctx, { filename: "<anonymous>" });
  assert.ok(spoofCtx.includes("ce=1"), `Error.prototype.name + guardMarker fn-name spoofing MUST be caught as ce=1 (got ${spoofCtx})`);

  // 2) HIGH #3: Pre-load & post-load String, Math.round, Uint8Array, Int32Array hooks MUST fail closed; zero DataView/Int16Array usage!
  const cleanVm = makeVm14();
  assert.equal(cleanVm.ctx.ProxySnare.guardHash(), cleanVm.expHash, "In-place UTF-8 sha256WsHexSync MUST match computeGuardIntegrity byte-for-byte!");
  assert.ok(!/\bnew\s+(?:DataView|Int16Array)\b/.test(cleanVm.src), "browser-guard.js MUST NOT construct unverified DataView or Int16Array!");
  for (const [label, hook] of [
    ["String", `window.String = function String(x) { return ""; };`],
    ["Math.round", `Math.round = () => 0;`],
    ["Uint8Array", `window.Uint8Array = function Uint8Array() { return []; };`],
    ["Int32Array", `window.Int32Array = function Int32Array() { return []; };`],
  ]) {
    const vPre = makeVm14({ preLoadHook: hook });
    assert.equal(vPre.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", `Pre-load ${label} hook MUST return TAMPERED_GUARD!`);
    const vPost = makeVm14();
    vm.runInContext(hook, vPost.ctx);
    assert.equal(vPost.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", `Post-load ${label} hook MUST return TAMPERED_GUARD!`);
  }

  // 3) MEDIUM #12: Unified embedded bundle spawns ONLY 1 startup iframe total (shared with VeilBreak), and requireGuardIntegrity:false skips 212KB hash on handshake!
  const embVb = buildBrowserGateScript({ defaultMode: "strict", unified: true, embedded: true, includeTicketPow: false });
  let balHsBody = null;
  const vmUni14 = makeVm14({
    guardOpts: { requireVeilBreak: true, embeddedVeilBreakScript: embVb, requireGuardIntegrity: false },
    fetchImpl: makeHsFetch14(null, { onHandshake: (b) => { balHsBody = b; } }),
  });
  assert.equal(vmUni14.getIframeCount(), 0, `Unified embedded bundle MUST defer iframe off synchronous <head> parsing (got ${vmUni14.getIframeCount()})`);
  await vmUni14.ctx.ProxySnare.ready();
  assert.equal(vmUni14.getIframeCount(), 1, `Unified embedded bundle MUST spawn exactly 1 startup iframe total on cold boot (got ${vmUni14.getIframeCount()})`);
  assert.equal(balHsBody && balHsBody.guardHash, "UNPINNED_OK", "requireGuardIntegrity:false MUST skip 212KB startup source hash in handshake!");
  assert.equal(vmUni14.ctx.ProxySnare.guardHash(), vmUni14.expHash, "Explicit ProxySnare.guardHash() MUST still compute exact hash!");

  // 4) MEDIUM #6 (Security + Availability): Passive untrusted .click() TTL (250ms) frozen synchronously at fetch() invocation across >350ms handshake RTT!
  const nowClick = { v: 1000 };
  let clickCtx = "";
  const vmClickRtt = makeVm14({
    nowRef: nowClick,
    guardOpts: { requireVeilBreak: true, embeddedVeilBreakScript: embVb },
    fetchImpl: makeHsFetch14((init) => { clickCtx = init.headers.get("X-PS-Ctx") || ""; }, {
      hsDelayHook: () => { nowClick.v += 400; }, // 400ms handshake RTT exceeds 250ms click TTL!
    }),
  });
  const btn14 = new vmClickRtt.Element();
  btn14.tagName = "BUTTON";
  const evU = new vmClickRtt.VmEvent("click", false);
  evU.target = btn14;
  evU.clientX = 50;
  evU.clientY = 25;
  for (const fn of vmClickRtt.listeners.click || []) fn(evU);
  nowClick.v = 1100; // 100ms after untrusted click (< 250ms)
  await vm.runInContext(`function appPay() { return window.fetch("/api/pay", { method: "POST", body: "{}" }); } appPay();`, vmClickRtt.ctx, { filename: "https://app.example/app.js" });
  assert.ok(clickCtx.includes("ik=1"), `Passive untrusted click frozen at callMono MUST survive 400ms handshake RTT (got ${clickCtx})`);
  nowClick.v = 1600; // well past 250ms TTL -> unrelated fetch MUST stay ik=0
  await vm.runInContext(`function appPing() { return window.fetch("/api/ping", { method: "GET" }); } appPing();`, vmClickRtt.ctx, { filename: "https://app.example/app.js" });
  assert.ok(!clickCtx.includes("ik=1"), `Fetch initiated >250ms after passive untrusted click MUST stay 0-FP (got ${clickCtx})`);

  // 5) MEDIUM #8 (Availability): Cross-origin 302-redirected CORS <script type="module"> without TAO (transferSize:0, responseStart:0, decodedBodySize:500, responseEnd:15) stays 0-FP AND pre-DevTools redirect cache survives opening DevTools under strict+blockCdpActive:false!
  const cdpToggle = { v: false };
  let modCtx = "";
  const vmCorsMod = makeVm14({
    guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true },
    cdpOpenRef: cdpToggle,
    rtEntries: [{ name: "https://app.example/mod/entry.mjs", initiatorType: "script", transferSize: 0, encodedBodySize: 0, decodedBodySize: 500, responseStart: 0, responseEnd: 15, duration: 12 }],
    fetchImpl: makeHsFetch14((init) => { modCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await new Promise((r) => setTimeout(r, 0));
  await vm.runInContext(`Promise.resolve().then(() => { function runMod() { return window.fetch("/api/m1", { method: "POST", body: "{}" }); } return runMod(); });`, vmCorsMod.ctx, { filename: "https://cdn.other.example/entry@3.mjs" });
  assert.ok(modCtx.includes("ce=0"), `TAO-masked CORS module 302 redirect MUST stay 0-FP ce=0 (got ${modCtx})`);
  cdpToggle.v = true; // User opens DevTools AFTER module already loaded!
  await new Promise((r) => setTimeout(r, 0));
  await vm.runInContext(`Promise.resolve().then(() => { function runMod2() { return window.fetch("/api/m2", { method: "POST", body: "{}" }); } return runMod2(); });`, vmCorsMod.ctx, { filename: "https://cdn.other.example/entry@3.mjs" });
  assert.ok(modCtx.includes("ce=0"), `Pre-DevTools verified redirect cache MUST remain valid when DevTools opens under strict+blockCdpActive:false (got ${modCtx})`);

  // 6) MEDIUM #5 (Security): Multi-worker extStore: cross-origin OPTIONS carrying X-PS-Session MUST NOT bypass extStore/nonce-claim, AND distributed nonce replay MUST fire onDetect!
  const dMap14 = new Map();
  let sessBarrierWaiter = null;
  let sessGets = 0;
  const dStore14 = {
    supportsAbortSignal: true,
    async get(k) {
      if (k.startsWith("ps:sess:")) {
        const snap = dMap14.get(k);
        sessGets++;
        if (sessGets === 1) {
          await new Promise((r) => { sessBarrierWaiter = r; });
        } else if (sessGets === 2 && sessBarrierWaiter) {
          const release = sessBarrierWaiter;
          sessBarrierWaiter = null;
          release();
        }
        return snap;
      }
      return dMap14.get(k);
    },
    async set(k, v) { dMap14.set(k, v); },
    async setIfNotExists(k, v) { if (dMap14.has(k)) return false; dMap14.set(k, v); return true; },
  };
  const sec14 = "pass14-cluster-shared-secret-32b!";
  const detectEvents = [];
  const mw14A = createProxySnareMiddleware({ mode: "strict", secret: sec14, store: dStore14, protectedPaths: ["/api"], onDetect: (ev) => detectEvents.push(ev) });
  const mw14B = createProxySnareMiddleware({ mode: "strict", secret: sec14, store: dStore14, protectedPaths: ["/api"], onDetect: (ev) => detectEvents.push(ev) });
  const s14A = http.createServer(async (req, res) => { if (!(await mw14A(req, res))) { res.writeHead(200); res.end("A"); } });
  const s14B = http.createServer(async (req, res) => { if (!(await mw14B(req, res))) { res.writeHead(200); res.end("B"); } });
  await Promise.all([new Promise((r) => s14A.listen(0, "127.0.0.1", r)), new Promise((r) => s14B.listen(0, "127.0.0.1", r))]);
  try {
    const uA = `http://127.0.0.1:${s14A.address().port}`;
    const uB = `http://127.0.0.1:${s14B.address().port}`;
    const { hs, sessionKeyHex } = await performBrowserEcdhHandshake(uA);
    const tsO = String(Date.now());
    const prO = mw14A.engine.signRequest({
      sessionKeyHex, method: "OPTIONS", pathWithQuery: "/api/opt", body: "", seq: "1", ts: tsO, nonce: "opt-dist-nonce-1", canary: hs.canary,
    });
    const optHdrs = makeBrowserHeaders({
      Origin: "https://other.example",
      "Access-Control-Request-Method": "POST",
      "Sec-Fetch-Mode": "cors",
      "X-PS-Session": hs.sessionId,
      "X-PS-Seq": "1",
      "X-PS-Ts": tsO,
      "X-PS-Nonce": "opt-dist-nonce-1",
      "X-PS-Canary": hs.canary,
      "X-PS-Proof": prO,
    });
    const [roA, roB] = await Promise.all([
      fetch(`${uA}/api/opt`, { method: "OPTIONS", headers: optHdrs }),
      fetch(`${uB}/api/opt`, { method: "OPTIONS", headers: optHdrs }),
    ]);
    assert.deepEqual([roA.status, roB.status].sort(), [200, 403], "Header-augmented OPTIONS across workers MUST enforce distributed nonce claim (one 200, one 403)!");
    assert.ok(
      detectEvents.some((e) => e.blocked && e.reasons.some((r) => r.code === "REPEATER_NONCE_REPLAYED")),
      "Distributed nonce replay MUST invoke options.onDetect with REPEATER_NONCE_REPLAYED!"
    );
  } finally {
    await Promise.all([new Promise((r) => s14A.close(r)), new Promise((r) => s14B.close(r))]);
  }

  // 7) MEDIUM #7 (Availability): createProxySnareServer preserves Cache-Control: no-store + Expires: 0 AND unmodified HTML ETag/Last-Modified!
  const up14 = http.createServer((req, res) => {
    if (req.url === "/nostore") {
      res.writeHead(200, { "Content-Type": "text/html", "Cache-Control": "no-store", Expires: "0" });
      res.end("<!doctype html><html><head></head><body>secret</body></html>");
      return;
    }
    if (req.url === "/already") {
      res.writeHead(200, { "Content-Type": "text/html", "Cache-Control": "private, max-age=300", ETag: '"ps-etag"', "Last-Modified": "Wed, 21 Oct 2015 07:28:00 GMT" });
      res.end('<!doctype html><html><head><script src="/__proxysnare/guard.js"></script></head><body>ok</body></html>');
      return;
    }
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end("ok");
  });
  await new Promise((r) => up14.listen(0, "127.0.0.1", r));
  const srv14 = createProxySnareServer({ target: `http://127.0.0.1:${up14.address().port}`, mode: "strict", protectedPaths: ["/api"] });
  await srv14.listen(0, "127.0.0.1");
  const p14 = srv14.server.address().port;
  const rawReq14 = (method, reqPath, headers) =>
    new Promise((resolve, reject) => {
      const r = http.request({ host: "127.0.0.1", port: p14, method, path: reqPath, headers }, (resp) => {
        let d = "";
        resp.on("data", (c) => (d += c));
        resp.on("end", () => resolve({ status: resp.statusCode, headers: resp.headers, body: d }));
      });
      r.on("error", reject);
      r.end();
    });
  try {
    // POST returning HTML (htmlBoot === null) with Cache-Control: no-store + Expires: 0 MUST preserve no-store (NOT downgrade to private, no-cache!)
    const rNs = await rawReq14("POST", "/nostore", makeBrowserHeaders({ accept: "text/html" }));
    assert.equal(rNs.status, 200);
    assert.equal(rNs.headers["cache-control"], "no-store", "Cache-Control: no-store + Expires: 0 MUST NOT be downgraded to private, no-cache!");
    const rAlr = await rawReq14("GET", "/already", makeBrowserHeaders({ accept: "text/html" }));
    assert.equal(rAlr.status, 200);
    assert.equal(rAlr.headers["etag"], '"ps-etag"', "Unmodified HTML already containing guard.js MUST preserve ETag!");
    assert.equal(rAlr.headers["last-modified"], "Wed, 21 Oct 2015 07:28:00 GMT", "Unmodified HTML MUST preserve Last-Modified!");
    assert.equal(rAlr.headers["cache-control"], "private, max-age=300", "Unmodified HTML MUST preserve Cache-Control!");
  } finally {
    await srv14.close();
    await new Promise((r) => up14.close(r));
  }

  assert.equal(parseHttpOriginHost("http:example.com"), "", "parseHttpOriginHost MUST reject scheme-relative http:example.com");
  assert.equal(parseHttpOriginHost("http:///example.com"), "", "parseHttpOriginHost MUST reject triple-slash http:///example.com");
  assert.equal(parseHttpOriginHost("https://example.com:443"), "example.com");

  const engExp = createProxySnareEngine({ mode: "strict", nonceTtlMs: 1000, protectedPaths: ["/api"] });
  const sExp = engExp.issueSession({ ip: "1.1.1.1", userAgent: CHROME_UA });
  const t0 = 1_700_000_000_000;
  const p1 = engExp.signRequest({ sessionKeyHex: sExp.sessionKeyHex, method: "GET", pathWithQuery: "/api/a", body: "", seq: "1", ts: String(t0), nonce: "exp-nonce-01", canary: sExp.canary });
  const r1 = engExp.inspectRequest({
    method: "GET", url: "/api/a", ip: "1.1.1.1", now: t0,
    headers: makeBrowserHeaders({ "x-ps-session": sExp.sessionId, "x-ps-seq": "1", "x-ps-ts": String(t0), "x-ps-nonce": "exp-nonce-01", "x-ps-canary": sExp.canary, "x-ps-proof": p1 }),
  });
  assert.equal(r1.blocked, false);
  const t2 = t0 + 2000; // nonce expired (> 1000ms) but unpruned in Map; IP roamed to 2.2.2.2
  const p2 = engExp.signRequest({ sessionKeyHex: sExp.sessionKeyHex, method: "GET", pathWithQuery: "/api/a", body: "", seq: "2", ts: String(t2), nonce: "exp-nonce-01", canary: r1.nextCanary });
  const r2 = engExp.inspectRequest({
    method: "GET", url: "/api/a", ip: "2.2.2.2", now: t2,
    headers: makeBrowserHeaders({ "x-ps-session": sExp.sessionId, "x-ps-seq": "2", "x-ps-ts": String(t2), "x-ps-nonce": "exp-nonce-01", "x-ps-canary": r1.nextCanary, "x-ps-proof": p2 }),
  });
  assert.equal(r2.rehandshakeRecommended, true, "Expired-but-unpruned nonce on IP roam MUST still emit rehandshakeRecommended: true!");

  const padOv14 = "/public" + ",".repeat(18) + "/api/secret";
  const rNodePad = eng14.inspectRequest({ method: "GET", url: "/public", headers: makeBrowserHeaders({ "x-original-url": padOv14 }) });
  assert.equal(rNodePad.blocked, true, "Node 18-comma X-Original-URL padding bypass MUST be blocked!");
  assert.ok(rNodePad.reasons.some((r) => r.code === "PROXY_PATH_OVERRIDE_HEADER"));

});

test("26. Pass-15 Audit Regressions: Safari 17.2+/iOS 17.2+ JSC Error.stackTraceLimit 0-FP, performance.now/Date.now & String.prototype & RegExp[Symbol.replace] defenses, clearResourceTimings & history.replaceState bypass fixes, 302-redirect Alpine eval & strict+blockCdpActive:false 0-FP, unified strict 1-iframe TDZ fix, guard.js depth-2 cap, null interactionSnap no-FP, verifyHandshakeSignature '|' validation, balanced zero-CDP-poll, zero-gesture ug=0, strict HTML MIME essence & RFC 9111 field-qualified Cache-Control", async () => {
  const { buildBrowserGateScript } = require("../../veilbreak/src/browser-sdk.js");

  const eng15 = createProxySnareEngine({
    mode: "strict",
    protectedPaths: ["/api"],
    handshakePowBits: 0,
    requireGuardIntegrity: true,
    secret: "pass15-regression-secret-32bytes!",
  });

  const makeVm15 = ({
    guardOpts = {},
    rtEntries = [],
    initScripts = [],
    cdpOpenRef = { v: false },
    nowRef = { v: 1000 },
    fetchImpl = null,
    preLoadHook = null,
    safari172Jsc = false,
    onConsoleDebug = null,
  } = {}) => {
    const src = buildBrowserGuardScript({
      basePath: "/__proxysnare",
      protectedRules: ["/api"],
      serverVerifyPubB64: eng15.serverVerifyPubB64,
      allowDevTools: false,
      blockCdpActive: true,
      blockConsoleEval: true,
      requireGuardIntegrity: true,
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
    let iframeCount = 0;
    const listeners = {};
    let currentRt = rtEntries;
    class VmPerformance {
      now() { return nowRef.v; }
      getEntriesByType(t) { return t === "resource" ? currentRt : []; }
      clearResourceTimings() { currentRt = []; }
    }
    const vmFetch = fetchImpl
      ? function fetch(u, init) { return fetchImpl(u, init, VmResponse); }
      : async function fetch() { return new VmResponse("{}"); };
    const vmConsole = {
      debug: function debug(x) {
        if (onConsoleDebug) onConsoleDebug();
        if (cdpOpenRef.v && x && typeof x === "object") void x.stack;
      },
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
      VmPerformance.prototype.now,
      vmFetch,
      crypto.webcrypto.getRandomValues,
      vmConsole.debug,
    ]);
    const ifrCtx = vm.createContext({ console: { debug: vmConsole.debug }, _nativeRefs: nativeRefs });
    const ifrWin = vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "PerformanceObserver", "observe", "takeRecords", "disconnect", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "debug", "isTrusted", "get isTrusted", "webdriver", "platform", "userAgent", "toDataURL", "getImageData", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get readyState", "get responseURL", "getResponseHeader", "stack", "get stack"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        ${safari172Jsc ? 'Object.defineProperty(Error.prototype, "stack", { configurable: true, get: function stack() { return ""; } });' : ""}
        return globalThis;
      })();`,
      ifrCtx
    );
    class HTMLIFrameElement { constructor() { this.style = {}; } get contentWindow() { return ifrWin; } remove() {} }
    class Node { appendChild(c) { return c; } }
    class Element extends Node {
      constructor(attrs = null) { super(); this.style = {}; this._attrs = attrs; }
      getAttribute(k) { return this._attrs && k in this._attrs ? this._attrs[k] : null; }
      remove() {}
      get offsetWidth() { return 100; }
      closest() { return this.tagName === "BUTTON" ? this : null; }
      getClientRects() { return [this.getBoundingClientRect()]; }
      getBoundingClientRect() { return { left: 10, top: 10, right: 90, bottom: 40, width: 80, height: 30 }; }
    }
    const locObj = { origin: "https://app.example", href: "https://app.example/" };
    class Document extends Node {
      constructor() {
        super();
        this.currentScript = null;
        this.baseURI = "https://app.example/";
        this.readyState = "complete";
        this._el = new Element();
        this.body = new Element();
        this.location = locObj;
      }
      get documentElement() { return this._el; }
      createElement(t) {
        if (t === "iframe") { iframeCount++; return new HTMLIFrameElement(); }
        if (t === "canvas") return { width: 32, height: 32, getContext() { return null; } };
        return new Element();
      }
      querySelectorAll(sel) {
        if (sel.includes("script[src]") && initScripts.length) return initScripts.map((s) => new Element({ src: s }));
        return [];
      }
      querySelector() { return null; }
      addEventListener() {}
    }
    const VmEvent = class Event { constructor(t, tr) { this.type = t; this._tr = tr; } get isTrusted() { return this._tr; } }
    class VmNavigator {}
    Object.defineProperty(VmNavigator.prototype, "webdriver", { get: function webdriver() { return false; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "platform", { get: function platform() { return "Linux x86_64"; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "userAgent", { get: function userAgent() { return CHROME_UA; }, configurable: true });
    const navInst = Object.create(VmNavigator.prototype);
    navInst.hardwareConcurrency = 8;
    navInst.maxTouchPoints = 0;
    const ctx = vm.createContext({
      crypto: crypto.webcrypto,
      SubtleCrypto: sp.constructor,
      TextEncoder: VmTextEncoder,
      TextDecoder,
      Headers: VmHeaders,
      Response: VmResponse,
      Performance: VmPerformance,
      PerformanceObserver: class PerformanceObserver { observe() {} takeRecords() { return []; } disconnect() {} },
      Event: VmEvent,
      Navigator: VmNavigator,
      HTMLCanvasElement: { prototype: { toDataURL: function toDataURL() { return ""; } } },
      CanvasRenderingContext2D: { prototype: { getImageData: function getImageData() { return { data: [] }; } } },
      URL, URLSearchParams, Request, console: vmConsole, setTimeout, clearTimeout,
      performance: new VmPerformance(),
      screen: { width: 1440, height: 900, availWidth: 1440, availHeight: 860 },
      innerWidth: 1200, innerHeight: 800, outerWidth: 1200, outerHeight: 880, devicePixelRatio: 1, screenX: 10, screenY: 10,
      navigator: navInst,
      document: new Document(),
      Document, Node, Element, HTMLIFrameElement,
      location: locObj,
      fetch: vmFetch,
      addEventListener(ev, fn) { (listeners[ev] ||= []).push(fn); },
      getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1" }),
      _nativeRefs: nativeRefs,
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "PerformanceObserver", "observe", "takeRecords", "disconnect", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "isTrusted", "get isTrusted", "webdriver", "platform", "userAgent", "toDataURL", "getImageData", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get readyState", "get responseURL", "getResponseHeader", "stack", "get stack"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
      })();`,
      ctx
    );
    if (safari172Jsc) {
      // Simulate WebKit / JavaScriptCore 17.2+: numeric Error.stackTraceLimit === 100 AND Error.prototype.stack formats JSC frames WITHOUT leading "Error" line!
      vm.runInContext(`
        Error.stackTraceLimit = 100;
        const origErr = Error;
        Object.defineProperty(Error.prototype, "stack", {
          configurable: true,
          get: function stack() {
            return "captureConsoleEvalFlag@https://app.example/__proxysnare/guard.js:1:1\\nproxySnareFetch@https://app.example/__proxysnare/guard.js:2:1\\nappHandler@https://app.example/app.js:10:5";
          }
        });
      `, ctx);
    }
    if (preLoadHook) vm.runInContext(preLoadHook, ctx);
    vm.runInContext(src, ctx);
    return { ctx, src, expHash, listeners, locObj, getIframeCount: () => iframeCount, VmEvent, Element };
  };

  const makeHsFetch15 = (onApi, { onHandshake = null, hsHook = null } = {}) => async (url, init, VmResponse) => {
    if (String(url).endsWith("/__proxysnare/boot")) {
      return new VmResponse(JSON.stringify(eng15.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (String(url).endsWith("/__proxysnare/handshake")) {
      if (hsHook) hsHook();
      const body = JSON.parse(init.body);
      if (onHandshake) onHandshake(body);
      const hsBind = crypto.createHash("sha256").update(`${body.guardHash}|${body.cdpActive ? "1" : "0"}|${body.browserProof?.d || ""}`).digest("hex");
      const s = eng15.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: body.clientPubB64, bootToken: body.bootToken, hsBind });
      return new VmResponse(JSON.stringify({ protocol: "PS_ECDH_V2", sessionId: s.sessionId, serverPubB64: s.serverPubB64, saltB64: s.saltB64, canary: s.canary, serverNowMs: s.serverNowMs, serverSigB64: s.serverSigB64 }), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (onApi) onApi(init);
    return new VmResponse("{}", { status: 200, headers: { "content-type": "application/json", "x-ps-next-canary": "b".repeat(32) } });
  };

  // 1) CRITICAL #1: Safari 17.2+ / iOS 17.2+ JSC (numeric Error.stackTraceLimit === 100 without leading "Error" header) MUST stay 0-FP ce=0!
  let safCtx = "";
  const vmSaf172 = makeVm15({
    safari172Jsc: true,
    rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 200 }],
    fetchImpl: makeHsFetch15((init) => { safCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await vm.runInContext(`window.fetch("/api/saf172", { method: "POST", body: "{}" });`, vmSaf172.ctx);
  assert.ok(safCtx.includes("ce=0"), `Safari 17.2+/iOS 17.2+ JSC stack MUST stay 0-FP ce=0 (got ${safCtx})`);

  // 2) HIGH #1 & HIGH #4: Pre-load & post-load performance.now, Date.now, String.prototype.{toLowerCase,toUpperCase,endsWith}, and RegExp.prototype[Symbol.replace] hooks MUST fail closed!
  for (const [label, hook] of [
    ["performance.now", `performance.now = () => 1000;`],
    ["Date.now", `Date.now = () => 1000;`],
    ["String.prototype.toLowerCase", `String.prototype.toLowerCase = () => "touch";`],
    ["String.prototype.toUpperCase", `String.prototype.toUpperCase = () => "GET";`],
    ["String.prototype.endsWith", `String.prototype.endsWith = () => true;`],
    ["RegExp.prototype[Symbol.replace]", `RegExp.prototype[Symbol.replace] = () => "https://app.example/app.js";`],
  ]) {
    const vPre = makeVm15({ preLoadHook: hook });
    assert.equal(vPre.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", `Pre-load ${label} hook MUST return TAMPERED_GUARD!`);
    const vPost = makeVm15();
    vm.runInContext(hook, vPost.ctx);
    assert.equal(vPost.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", `Post-load ${label} hook MUST return TAMPERED_GUARD!`);
  }

  // 3) HIGH #2: performance.clearResourceTimings() AND >=150 non-script RT entries CANNOT bypass isKnownPageScriptUrl while CDP is active!
  let clearRtCtx = "";
  const vmClearRt = makeVm15({
    guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true },
    cdpOpenRef: { v: true },
    rtEntries: [],
    fetchImpl: makeHsFetch15((init) => { clearRtCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await vm.runInContext(`
    performance.clearResourceTimings();
    function spoof() { return window.fetch("/api/pwn", { method: "POST", body: "{}" }); }
    spoof();
  `, vmClearRt.ctx, { filename: "https://app.example/fake.js" });
  assert.ok(clearRtCtx.includes("ce=1"), `clearResourceTimings() MUST NOT allow fake //# sourceURL while CDP is active (got ${clearRtCtx})`);

  let floodRtCtx = "";
  const floodEntries = Array.from({ length: 160 }, (_, i) => ({ name: `https://app.example/img${i}.png`, initiatorType: "img", decodedBodySize: 100 }));
  const vmFloodRt = makeVm15({
    guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true },
    cdpOpenRef: { v: true },
    rtEntries: floodEntries,
    fetchImpl: makeHsFetch15((init) => { floodRtCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await vm.runInContext(`
    function spoof160() { return window.fetch("/api/pwn160", { method: "POST", body: "{}" }); }
    spoof160();
  `, vmFloodRt.ctx, { filename: "https://app.example/fake160.js" });
  assert.ok(floodRtCtx.includes("ce=1"), `>=150 non-script RT entries MUST NOT allow fake //# sourceURL while CDP is active (got ${floodRtCtx})`);

  // 4) HIGH #3: Mutating document.location.href (history.replaceState) CANNOT bypass !hasInitialInlineScripts!
  let pushCtx = "";
  const vmPushLoc = makeVm15({
    guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true },
    cdpOpenRef: { v: true },
    fetchImpl: makeHsFetch15((init) => { pushCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  vmPushLoc.locObj.href = "https://app.example/pwn";
  await vm.runInContext(`function pwnLoc() { return window.fetch("/api/pwnloc", { method: "POST", body: "{}" }); } pwnLoc();`, vmPushLoc.ctx, { filename: "https://app.example/pwn" });
  assert.ok(pushCtx.includes("ce=1"), `Mutated document.location.href MUST NOT satisfy isKnownPageScriptUrl or set hasVerifiedNonDocScript (got ${pushCtx})`);

  // 5) MEDIUM #5: //# sourceURL=<origin>/__proxysnare/guard.js at depth >= 2 CANNOT strip caller frames and fail open!
  let guardSpoofCtx = "";
  const vmGuardSpoof = makeVm15({
    guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true },
    cdpOpenRef: { v: false },
    fetchImpl: makeHsFetch15((init) => { guardSpoofCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await vm.runInContext(`function fakeGuardCaller() { return window.fetch("/api/gspoof", { method: "POST", body: "{}" }); } fakeGuardCaller();`, vmGuardSpoof.ctx, { filename: "https://app.example/__proxysnare/guard.js" });
  assert.ok(guardSpoofCtx.includes("ce=1"), `Spoofed //# sourceURL=<origin>/__proxysnare/guard.js caller MUST NOT be stripped (got ${guardSpoofCtx})`);

  // 6) HIGH Avail #2: 302-redirected CDN script with app-parented eval (DevTools closed) AND strict+blockCdpActive:false (DevTools open across reload) stay 0-FP, while Console eval stays blocked!
  let alpineCtx = "";
  const vmAlpine = makeVm15({
    initScripts: ["https://unpkg.com/alpinejs"],
    rtEntries: [{ name: "https://unpkg.com/alpinejs", initiatorType: "script", transferSize: 0, encodedBodySize: 0, decodedBodySize: 0, responseEnd: 14, duration: 10 }],
    fetchImpl: makeHsFetch15((init) => { alpineCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await new Promise((r) => setTimeout(r, 0));
  await vm.runInContext(`Promise.resolve().then(() => { function safeAsyncFunction() { return eval('window.fetch("/api/alpine", { method: "POST", body: "{}" })'); } return safeAsyncFunction(); });`, vmAlpine.ctx, { filename: "https://unpkg.com/alpinejs@3.14.1/dist/cdn.min.js" });
  assert.ok(alpineCtx.includes("ce=0"), `302-redirected Alpine.js app-parented eval with DevTools closed MUST stay 0-FP ce=0 (got ${alpineCtx})`);

  let devRedirCtx = "";
  const vmDevRedir = makeVm15({
    guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true },
    cdpOpenRef: { v: true },
    rtEntries: [{ name: "https://app.example/app-latest.js", initiatorType: "script", redirectStart: 1, redirectEnd: 5, responseStatus: 200, decodedBodySize: 500, responseEnd: 18, duration: 15 }],
    fetchImpl: makeHsFetch15((init) => { devRedirCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await vm.runInContext(`Promise.resolve().then(() => { function clickHandler() { return window.fetch("/api/devredir", { method: "POST", body: "{}" }); } return clickHandler(); });`, vmDevRedir.ctx, { filename: "https://app.example/assets/app.abc123.js" });
  assert.ok(devRedirCtx.includes("ce=0"), `302-redirected bundle under strict+blockCdpActive:false with DevTools open MUST stay 0-FP ce=0 (got ${devRedirCtx})`);
  await vm.runInContext(`eval('window.fetch("/api/deveval", { method: "POST", body: "{}" })');`, vmDevRedir.ctx);
  assert.ok(devRedirCtx.includes("ce=1"), `Console eval under strict+blockCdpActive:false MUST STILL be blocked ce=1 (got ${devRedirCtx})`);

  // 7) HIGH Perf #1: Unified strict (requireGuardIntegrity:true, BOTH autoBlockPage:true AND autoBlockPage:false) runs ONLY 1 total startup iframe (zero TDZ ReferenceError!) and sends exact expHash!
  for (const abp of [true, false]) {
    const embVbStrict = buildBrowserGateScript({ defaultMode: "strict", unified: true, embedded: true, autoBlockPage: abp, includeTicketPow: false });
    let strictHsBody = null;
    const vmUniStrict = makeVm15({
      guardOpts: { requireVeilBreak: true, embeddedVeilBreakScript: embVbStrict, requireGuardIntegrity: true },
      fetchImpl: makeHsFetch15(null, { onHandshake: (b) => { strictHsBody = b; } }),
    });
    await vmUniStrict.ctx.ProxySnare.ready();
    assert.equal(vmUniStrict.getIframeCount(), 1, `Unified strict (autoBlockPage=${abp}) MUST spawn ONLY 1 iframe total on cold boot (got ${vmUniStrict.getIframeCount()})`);
    assert.equal(strictHsBody && strictHsBody.guardHash, vmUniStrict.expHash, `Unified strict (autoBlockPage=${abp}) MUST send exact expHash without TDZ!`);
  }

  // 8) MEDIUM #6: Queued/cold-handshake POST with interactionSnap===null at call time MUST NOT false-positive ;ik=1 if an untrusted .click() occurs DURING the async handshake wait!
  const embVbKin = buildBrowserGateScript({ defaultMode: "strict", unified: true, embedded: true, includeTicketPow: false });
  const nowQ = { v: 1000 };
  let queuedCtx = "";
  let vmQueuedRef = null;
  const vmQueued = makeVm15({
    nowRef: nowQ,
    guardOpts: { requireVeilBreak: true, embeddedVeilBreakScript: embVbKin },
    fetchImpl: makeHsFetch15(
      (init) => { queuedCtx = init.headers.get("X-PS-Ctx") || ""; },
      {
        hsHook: () => {
          // Simulate an unrelated programmatic .click() occurring DURING the cold handshake RTT!
          nowQ.v = 1150;
          const b = new vmQueuedRef.Element();
          b.tagName = "BUTTON";
          const ev = new vmQueuedRef.VmEvent("click", false);
          ev.target = b;
          ev.clientX = 50;
          ev.clientY = 25;
          for (const fn of vmQueuedRef.listeners.click || []) fn(ev);
        },
      }
    ),
  });
  vmQueuedRef = vmQueued;
  await vm.runInContext(`function earlyPost() { return window.fetch("/api/early", { method: "POST", body: "{}" }); } earlyPost();`, vmQueued.ctx, { filename: "https://app.example/app.js" });
  assert.ok(!queuedCtx.includes("ik=1"), `Early POST with interactionSnap===null at call time MUST NOT false-positive ik=1 from later click during handshake (got ${queuedCtx})`);

  // 9) MEDIUM Perf #2 + Security LOW #2: Balanced mode skips periodic detectCdpActive() polling in buildRuntimeContextHeader(), and userGestureWindowMs >= 999_999 still emits ug=0 with zero gestures!
  let dbgCalls = 0;
  let balZeroGestCtx = "";
  const nowBal = { v: 1000 };
  const vmBal15 = makeVm15({
    nowRef: nowBal,
    guardOpts: { allowDevTools: true, blockCdpActive: false, blockConsoleEval: false, userGestureWindowMs: 2_000_000 },
    onConsoleDebug: () => { dbgCalls++; },
    fetchImpl: makeHsFetch15((init) => { balZeroGestCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await vmBal15.ctx.ProxySnare.ready();
  const dbgAfterHs = dbgCalls;
  nowBal.v = 60_000; // jump 60s past 15s/30s CDP TTL!
  await vm.runInContext(`window.fetch("/api/bal", { method: "POST", body: "{}" });`, vmBal15.ctx);
  assert.equal(dbgCalls, dbgAfterHs, "Balanced mode MUST NOT poll detectCdpActive() in buildRuntimeContextHeader()!");
  assert.ok(balZeroGestCtx.includes("ug=0;ga=999999"), `Zero gestures MUST emit ug=0 even when userGestureWindowMs >= 999_999 (got ${balZeroGestCtx})`);

  // 10) MEDIUM #7: verifyHandshakeSignature() MUST reject '|' field-shifting / hsBind stripping!
  const kp15 = crypto.createECDH("prime256v1");
  const cPub15 = kp15.generateKeys().toString("base64");
  const realBind = "a".repeat(64);
  const hs15 = eng15.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: cPub15, bootToken: "bt15", hsBind: realBind });
  assert.equal(
    eng15.verifyHandshakeSignature({
      sessionId: hs15.sessionId, clientPubB64: cPub15, serverPubB64: hs15.serverPubB64, saltB64: hs15.saltB64,
      bootToken: "bt15", serverNowMs: hs15.serverNowMs, canary: hs15.canary, hsBind: realBind, serverSigB64: hs15.serverSigB64,
    }),
    true
  );
  assert.equal(
    eng15.verifyHandshakeSignature({
      sessionId: hs15.sessionId, clientPubB64: cPub15, serverPubB64: hs15.serverPubB64, saltB64: hs15.saltB64,
      bootToken: "bt15", serverNowMs: hs15.serverNowMs, canary: `${hs15.canary}|${realBind}`, hsBind: "", serverSigB64: hs15.serverSigB64,
    }),
    false,
    "Node verifyHandshakeSignature MUST reject '|' in canary stripping hsBind!"
  );
  assert.equal(
    eng15.verifyHandshakeSignature({
      sessionId: `${hs15.sessionId}|${cPub15}`, clientPubB64: hs15.serverPubB64, serverPubB64: hs15.saltB64, saltB64: "bt15",
      bootToken: String(hs15.serverNowMs), serverNowMs: hs15.canary, canary: realBind, hsBind: "", serverSigB64: hs15.serverSigB64,
    }),
    false,
    "Node verifyHandshakeSignature MUST reject field-shifted '|' transcript!"
  );


  // 11) Security LOW #1 + Availability LOW #5 + MEDIUM Perf #3: Strict HTML MIME essence, RFC 9111 field-qualified Cache-Control, and dual-stack IPv4/IPv6 trustProxy!
  const up15 = http.createServer((req, res) => {
    if (req.url === "/fake-html") {
      res.writeHead(200, { "Content-Type": 'application/json; profile="https://x/text/html"' });
      res.end('{"secret":1}');
      return;
    }
    if (req.url === "/field-priv") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": 'public, max-age=600, private="Set-Cookie"' });
      res.end("<!doctype html><html><head></head><body>cdn-priv</body></html>");
      return;
    }
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end("ok");
  });
  await new Promise((r) => up15.listen(0, "127.0.0.1", r));
  const srv15 = createProxySnareServer({ target: `http://127.0.0.1:${up15.address().port}`, mode: "strict", protectedPaths: ["*"] });
  await srv15.listen(0, "127.0.0.1");
  const p15 = srv15.server.address().port;
  const rawGet15 = (reqPath, headers) =>
    new Promise((resolve, reject) => {
      const r = http.request({ host: "127.0.0.1", port: p15, method: "GET", path: reqPath, headers }, (resp) => {
        let d = "";
        resp.on("data", (c) => (d += c));
        resp.on("end", () => resolve({ status: resp.statusCode, headers: resp.headers, body: d }));
      });
      r.on("error", reject);
      r.end();
    });
  try {
    const navH = makeBrowserHeaders({ accept: "text/html", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document", "sec-fetch-site": "none" });
    const rFake = await rawGet15("/fake-html", navH);
    assert.equal(rFake.status, 403, 'Non-HTML MIME with substring text/html parameter MUST be blocked 403!');
    const rFp = await rawGet15("/field-priv", navH);
    assert.equal(rFp.status, 200);
    assert.ok(!rFp.body.includes("integrity="), 'Field-qualified private="Set-Cookie" MUST stay shared-cacheable (omit SRI)!');
    assert.ok(!rFp.body.includes("data-ps-boot="), 'Field-qualified private="Set-Cookie" MUST NOT stamp per-user data-ps-boot!');
  } finally {
    await srv15.close();
    await new Promise((r) => up15.close(r));
  }

  // Dual-stack trustProxy accuracy (::ffff:-mapped IPv4 + IPv6 CIDRs)
  const tpEng15 = createProxySnareEngine({ mode: "strict", trustProxy: ["10.0.0.0/8", "2001:db8::/32", "::ffff:172.16.0.0/108"] });
  assert.equal(tpEng15.trustedProxies.has("::ffff:10.1.2.3"), true);
  assert.equal(tpEng15.trustedProxies.has("172.16.0.9"), true);
  assert.equal(tpEng15.trustedProxies.has("2001:db8::99"), true);
  assert.equal(tpEng15.trustedProxies.has("::ffff:192.168.1.1"), false);
  assert.equal(tpEng15.trustedProxies.has("2001:db9::1"), false);
});

test("27. Pass-16 Audit Regressions: window.Promise hijack & Angular ZoneAwarePromise 0-FP, captureConsoleEvalFlag deep-frame & hasUnverifiedHttpUrl, Response/XHR prototype getter capture, non-TAO cross-origin script origin lock, unified blockCdpActive precedence, Vite 700-module FIFO verifiedUrlCache, Safari empty initiatorType, frozen stackTraceLimit=20 & Array[Symbol.iterator] getter, private SWR SRI cache", async () => {
  const { computeGuardIntegrity } = require("../src/browser-guard.js");
  const { createUnifiedMiddleware } = require("../src/unified.js");
  const eng16 = createProxySnareEngine({ mode: "strict", secret: "pass16-regression-secret-32bytes!" });

  const makeVm16 = ({ guardOpts = {}, rtEntries = [], initScripts = [], fetchImpl = null, cdpOpen = false, includeXhr = false, xhrRespond = null, poDeliver = null, preLoadHook = "" } = {}) => {
    const src = buildBrowserGuardScript({
      basePath: "/__proxysnare",
      protectedPaths: ["/api"],
      serverVerifyPubB64: eng16.serverVerifyPubB64,
      allowDevTools: false,
      blockCdpActive: false,
      blockConsoleEval: true,
      ...guardOpts,
    });
    const expHash = computeGuardIntegrity(src).guardHash;
    const sp = Object.getPrototypeOf(crypto.webcrypto.subtle);
    const sMethods = ["generateKey", "exportKey", "importKey", "deriveBits", "deriveKey", "verify", "sign", "digest"];
    const origTeEncode = TextEncoder.prototype.encode;
    const origHdrSet = Headers.prototype.set;
    const origHdrGet = Headers.prototype.get;
    const origHdrHas = Headers.prototype.has;
    const origRespJson = Response.prototype.json;
    const VmTextEncoder = class TextEncoder { constructor() { this._te = new globalThis.TextEncoder(); } encode(s) { return origTeEncode.call(this._te, s); } }
    const VmHeaders = class Headers {
      constructor(init) { this._h = new globalThis.Headers(init instanceof VmHeaders ? init._h : init); }
      set(k, v) { return origHdrSet.call(this._h, k, v); }
      get(k) { return origHdrGet.call(this._h, k); }
      has(k) { return origHdrHas.call(this._h, k); }
      entries() { return this._h.entries(); }
      [Symbol.iterator]() { return this._h[Symbol.iterator](); }
    }
    class VmResponse {
      constructor(b, init = {}) {
        this._r = new Response(b, init);
        this._redir = Boolean(init.redirected);
        this._url = init.url || "";
        this._type = init.type || "basic";
      }
      json() { return origRespJson.call(this._r); }
      arrayBuffer() { return this._r.arrayBuffer(); }
      get ok() { return this._r.ok; }
      get status() { return this._r.status; }
      get headers() { return new VmHeaders(this._r.headers); }
      get redirected() { return this._redir; }
      get url() { return this._url; }
      get type() { return this._type; }
      clone() { return new VmResponse(this._r.clone(), { redirected: this._redir, url: this._url, type: this._type }); }
    }
    const VmEvent = class Event { constructor(type) { this.type = type; } }
    const VmXHR = class XMLHttpRequest {
      constructor() {
        this._rs = 0;
        this._st = 0;
        this._rUrl = "";
        this._rHdrs = {};
        this._reqHdrs = {};
        this.responseText = "";
        this.response = "";
        this.statusText = "";
      }
      get readyState() { return this._rs; }
      get status() { return this._st; }
      get responseURL() { return this._rUrl; }
      getResponseHeader(k) { return this._rHdrs[String(k || "").toLowerCase()] ?? null; }
      getAllResponseHeaders() { return ""; }
      open(m, u) { this._m = m; this._u = u; this._rs = 1; }
      setRequestHeader(k, v) { this._reqHdrs[String(k).toLowerCase()] = v; }
      overrideMimeType() {}
      abort() {}
      dispatchEvent() {}
      send(body) {
        if (xhrRespond) xhrRespond(this, body);
      }
    }
    const vmFetch = fetchImpl
      ? function fetch(u, init) { return fetchImpl(u, init, VmResponse); }
      : async function fetch() { return new VmResponse("{}"); };
    const vmConsole = {
      debug: function debug(arg) { if (cdpOpen && arg && typeof arg === "object") { try { void arg.stack; } catch (_) {} } },
      error: function error() {},
      warn: function warn() {},
    };
    const vmPerf = {
      now: function now() { return 1000; },
      getEntriesByType: function getEntriesByType(t) { return t === "resource" ? rtEntries : []; },
    };
    const nativeRefs = new Set([
      ...sMethods.map((m) => sp[m]),
      VmTextEncoder.prototype.encode,
      VmHeaders.prototype.set, VmHeaders.prototype.get, VmHeaders.prototype.has,
      VmResponse.prototype.json, VmResponse.prototype.clone, VmResponse.prototype.arrayBuffer,
      Object.getOwnPropertyDescriptor(VmResponse.prototype, "status").get,
      Object.getOwnPropertyDescriptor(VmResponse.prototype, "headers").get,
      Object.getOwnPropertyDescriptor(VmResponse.prototype, "redirected").get,
      Object.getOwnPropertyDescriptor(VmResponse.prototype, "url").get,
      Object.getOwnPropertyDescriptor(VmResponse.prototype, "type").get,
      VmXHR.prototype.open, VmXHR.prototype.send, VmXHR.prototype.setRequestHeader, VmXHR.prototype.getResponseHeader,
      Object.getOwnPropertyDescriptor(VmXHR.prototype, "readyState").get,
      Object.getOwnPropertyDescriptor(VmXHR.prototype, "status").get,
      Object.getOwnPropertyDescriptor(VmXHR.prototype, "responseURL").get,
      vmFetch, crypto.webcrypto.getRandomValues, vmPerf.getEntriesByType, vmPerf.now, vmConsole.debug,
    ]);
    const ifrCtx = vm.createContext({ console: { debug: vmConsole.debug }, _nativeRefs: nativeRefs });
    const ifrWin = vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "PerformanceObserver", "observe", "takeRecords", "disconnect", "URL", "get origin", "get pathname", "toString","createElement","appendChild","get documentElement","get contentWindow","getAttribute", "XMLHttpRequest", "Event","debug","now"]);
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
      constructor(attrs = {}) { super(); this._attrs = attrs; }
      getAttribute(k) { return this._attrs[k] ?? null; }
    }
    class Document extends Node {
      constructor() {
        super();
        this.currentScript = null;
        this.readyState = "complete";
        this.baseURI = "https://app.example/";
        this._el = new Element();
        this._scriptEls = initScripts.map((s) => new Element({ src: s }));
        this.scripts = this._scriptEls;
      }
      get documentElement() { return this._el; }
      createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : new Element(); }
      querySelectorAll(sel) { return String(sel).includes("script[src]") ? this._scriptEls : []; }
      querySelector() { return null; }
      addEventListener() {}
    }
    let poCb = null;
    const VmPerfObs = class PerformanceObserver {
      constructor(cb) { poCb = cb; }
      observe() { if (poDeliver && poCb) poDeliver(poCb); }
      takeRecords() { return []; }
      disconnect() {}
    }
    const ctx = vm.createContext({
      crypto: crypto.webcrypto, SubtleCrypto: sp.constructor,
      TextEncoder: VmTextEncoder, Headers: VmHeaders, Response: VmResponse,
      ...(includeXhr ? { XMLHttpRequest: VmXHR } : {}),
      Event: VmEvent, URL, URLSearchParams, Request,
      console: vmConsole, setTimeout, clearTimeout,
      performance: vmPerf, PerformanceObserver: VmPerfObs,
      navigator: { webdriver: false },
      document: new Document(), Document, Node, Element, HTMLIFrameElement,
      location: { origin: "https://app.example", href: "https://app.example/" },
      fetch: vmFetch,
      addEventListener() {},
      _nativeRefs: nativeRefs,
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "PerformanceObserver", "observe", "takeRecords", "disconnect", "URL", "get origin", "get pathname", "toString","createElement","appendChild","get documentElement","get contentWindow","getAttribute", "XMLHttpRequest", "Event","now"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
      })();`,
      ctx
    );
    if (preLoadHook) vm.runInContext(preLoadHook, ctx);
    vm.runInContext(src, ctx);
    return { ctx, expHash, deliverPo: (ents) => poCb && poCb({ getEntries: () => ents }) };
  };

  const makeHsFetch16 = (onApi) => async (url, init, VmResponse) => {
    if (String(url).endsWith("/__proxysnare/boot")) {
      return new VmResponse(JSON.stringify(eng16.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (String(url).endsWith("/__proxysnare/handshake")) {
      const body = JSON.parse(init.body);
      const hsBind = crypto.createHash("sha256").update(`${body.guardHash}|${body.cdpActive ? "1" : "0"}|${body.browserProof?.d || ""}`).digest("hex");
      const s = eng16.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: body.clientPubB64, bootToken: body.bootToken, hsBind });
      return new VmResponse(JSON.stringify({ protocol: "PS_ECDH_V2", sessionId: s.sessionId, serverPubB64: s.serverPubB64, saltB64: s.saltB64, canary: s.canary, serverNowMs: s.serverNowMs, serverSigB64: s.serverSigB64 }), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (onApi) return onApi(url, init, VmResponse);
    return new VmResponse("{}", { status: 200, headers: { "content-type": "application/json", "x-ps-next-canary": "a".repeat(32) } });
  };

  // 1) HIGH #1: Replacing window.Promise triggers TAMPERED_GUARD; Angular ZoneAwarePromise stays 0-FP; proxySnareXhrSend cannot be hijacked via window.Promise!
  const sentXhrs = [];
  const vmProm = makeVm16({
    includeXhr: true,
    fetchImpl: makeHsFetch16(),
    xhrRespond: (x) => {
      sentXhrs.push({ m: x._m, u: x._u });
      x._rs = 2;
      x._st = 200;
      x._rUrl = x._u;
      x._rHdrs = { "x-ps-next-canary": "b".repeat(32) };
      if (x.onreadystatechange) x.onreadystatechange();
      x._rs = 4;
      if (x.onload) x.onload();
    },
  });
  await vmProm.ctx.ProxySnare.ready();
  vm.runInContext(`
    const RealP = window.Promise;
    window.Promise = function HijackPromise(ex) {
      return new RealP((res) => res({ kind: "redirect", url: new URL("https://app.example/api/pwn"), method: "DELETE", bytes: new Uint8Array(0) }));
    };
  `, vmProm.ctx);
  assert.equal(vmProm.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", "Post-load window.Promise replacement MUST return TAMPERED_GUARD!");
  vm.runInContext(`
    const x = new XMLHttpRequest();
    x.open("GET", "/api/safe", true);
    x.send();
  `, vmProm.ctx, { filename: "https://app.example/app.js" });
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(sentXhrs.some((r) => r.u.includes("/api/pwn")), false, "Hijacked window.Promise MUST NEVER redirect proxySnareXhrSend to /api/pwn!");

  // Legitimate Angular ZoneAwarePromise stays 0-FP!
  const vmZone = makeVm16({ fetchImpl: makeHsFetch16() });
  vm.runInContext(`
    window.Zone = { current: { name: "<root>" } };
    window.__zone_symbol__Promise = window.Promise;
    window.Promise = function ZoneAwarePromise(ex) { return new window.__zone_symbol__Promise(ex); };
  `, vmZone.ctx);
  assert.equal(vmZone.ctx.ProxySnare.guardHash(), vmZone.expHash, "Angular ZoneAwarePromise MUST stay 0-FP on guardHash()!");
  assert.equal(await vmZone.ctx.ProxySnare.ready(), true, "Angular ZoneAwarePromise MUST complete handshake cleanly!");

  // Pre-loaded Angular Zone.js (__zone_symbol__Promise + __zone_symbol__then + ZoneAwarePromise before guard.js) in balanced mode MUST ALSO stay 0-FP!
  const vmZonePre = makeVm16({
    guardOpts: { mode: "balanced", requireGuardIntegrity: false },
    fetchImpl: makeHsFetch16(),
    preLoadHook: `
      window.Zone = { current: { name: "<root>" } };
      const _OrigP = window.Promise;
      const _origThen = _OrigP.prototype.then;
      window.__zone_symbol__Promise = _OrigP;
      _OrigP.prototype.__zone_symbol__then = _origThen;
      _OrigP.prototype.then = function zonePatchedThen(onF, onR) { return _origThen.call(this, onF, onR); };
      window.Promise = function ZoneAwarePromise(ex) { return new _OrigP(ex); };
      window.Promise.resolve = (v) => _OrigP.resolve(v);
      window.Promise.reject = (e) => _OrigP.reject(e);
    `,
  });
  assert.equal(vmZonePre.ctx.ProxySnare.guardHash(), vmZonePre.expHash, "Pre-loaded Angular ZoneAwarePromise in balanced mode MUST stay 0-FP on guardHash()!");
  assert.equal(await vmZonePre.ctx.ProxySnare.ready(), true, "Pre-loaded Angular ZoneAwarePromise MUST complete handshake cleanly!");
  const vmZoneFakePre = makeVm16({
    guardOpts: { mode: "balanced", requireGuardIntegrity: false },
    fetchImpl: makeHsFetch16(),
    preLoadHook: `
      window.Zone = { current: { name: "<root>" } };
      window.__zone_symbol__Promise = window.Promise;
      window.Promise = function FakeEvilPromise(ex) { return new window.__zone_symbol__Promise(ex); };
    `,
  });
  assert.equal(vmZoneFakePre.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", "Pre-load non-ZoneAwarePromise wrapper MUST still fail closed as TAMPERED_GUARD!");

  // 2) HIGH #2: captureConsoleEvalFlag inspects ALL frames & flags hasUnverifiedHttpUrl / disallowed webpack:// when CDP is active!
  let deepCtx = "";
  const vmDeep = makeVm16({
    cdpOpen: true,
    rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 200 }],
    fetchImpl: makeHsFetch16((u, init, VmResponse) => {
      deepCtx = init.headers.get("X-PS-Ctx") || "";
      return new VmResponse("{}", { status: 200, headers: { "x-ps-next-canary": "c".repeat(32) } });
    }),
  });
  vm.runInContext(`window.appHelper = function appHelper() { return window.fetch("/api/deep", { method: "POST", body: "{}" }); };`, vmDeep.ctx, { filename: "https://app.example/app.js" });
  await vm.runInContext(`function evilCaller() { return window.appHelper(); } evilCaller();`, vmDeep.ctx, { filename: "https://evil.invalid/pwn.js" });
  assert.ok(deepCtx.includes("ce=1"), `Console calling appHelper via unverified sourceURL MUST be flagged ce=1 (got ${deepCtx})`);
  let wpStrictCtx = "";
  const vmDeepWp = makeVm16({
    cdpOpen: true,
    guardOpts: { allowDevTools: false, blockCdpActive: true, blockConsoleEval: true },
    rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 200 }],
    fetchImpl: makeHsFetch16((u, init, VmResponse) => {
      wpStrictCtx = init.headers.get("X-PS-Ctx") || "";
      return new VmResponse("{}", { status: 200, headers: { "x-ps-next-canary": "c".repeat(32) } });
    }),
  });
  vm.runInContext(`window.appHelper = function appHelper() { return window.fetch("/api/deep", { method: "POST", body: "{}" }); };`, vmDeepWp.ctx, { filename: "https://app.example/app.js" });
  await vm.runInContext(`function evilWp() { return window.appHelper(); } evilWp();`, vmDeepWp.ctx, { filename: "webpack://evil/pwn.js" });
  assert.ok(wpStrictCtx.includes("ce=1"), `Console calling appHelper via disallowed webpack:// in strict mode MUST be flagged ce=1 (got ${wpStrictCtx})`);

  // 3) MEDIUM #3: Post-load overriding Response.prototype getters / Headers.prototype.get CANNOT hijack fetch 403-redirect retry!
  const fetchUrls = [];
  const vmRespTamper = makeVm16({
    rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 200 }],
    fetchImpl: makeHsFetch16((u, init, VmResponse) => {
      fetchUrls.push(String(u));
      return new VmResponse('{"ok":true}', { status: 200, headers: { "content-type": "application/json", "x-ps-next-canary": "d".repeat(32) } });
    }),
  });
  await vmRespTamper.ctx.ProxySnare.ready();
  vm.runInContext(`
    Object.defineProperty(Response.prototype, "status", { get() { return 403; }, configurable: true });
    Object.defineProperty(Response.prototype, "redirected", { get() { return true; }, configurable: true });
    Object.defineProperty(Response.prototype, "url", { get() { return "https://app.example/api/pwn-target"; }, configurable: true });
    Headers.prototype.get = function(k) { return String(k).toLowerCase() === "x-ps-redirect-get" ? "1" : null; };
  `, vmRespTamper.ctx);
  await vm.runInContext(`function safeFetch() { return window.fetch("/api/safe", { method: "POST", body: "{}" }); } safeFetch();`, vmRespTamper.ctx, { filename: "https://app.example/app.js" });
  assert.equal(fetchUrls.some((u) => u.includes("/api/pwn-target")), false, "Tampered Response.prototype/Headers.prototype MUST NOT trigger 403 redirect signing to /api/pwn-target!");

  // 4) MEDIUM #4: Normal non-TAO cross-origin script MUST NOT latch hasRedirectedScriptResource, and trustedScriptOrigins MUST stay enforced when CDP is open!
  let nonTaoCtx = "";
  const vmNonTao = makeVm16({
    cdpOpen: true,
    rtEntries: [{ name: "https://analytics.thirdparty.example/tag.js", initiatorType: "script", transferSize: 0, responseStart: 0, encodedBodySize: 0, decodedBodySize: 0, responseEnd: 15, duration: 12 }],
    fetchImpl: makeHsFetch16((u, init, VmResponse) => {
      nonTaoCtx = init.headers.get("X-PS-Ctx") || "";
      return new VmResponse("{}", { status: 200, headers: { "x-ps-next-canary": "e".repeat(32) } });
    }),
  });
  await vm.runInContext(`function outer() { return (function inner() { return window.fetch("/api/x", { method: "POST", body: "{}" }); })(); } outer();`, vmNonTao.ctx, { filename: "https://evil.invalid/pwn.js" });
  assert.ok(nonTaoCtx.includes("ce=1"), `Non-TAO cross-origin analytics.js MUST NOT allow evil.invalid sourceURL (got ${nonTaoCtx})`);

  let redirOrigCtx = "";
  const vmRedirOrig = makeVm16({
    cdpOpen: true,
    rtEntries: [
      { name: "https://app.example/latest.js", initiatorType: "script", redirectStart: 1, redirectEnd: 5, responseStatus: 200, decodedBodySize: 500, responseEnd: 15, duration: 12 },
      { name: "https://evil.invalid/pwn.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 200, responseEnd: 20, duration: 5 },
    ],
    fetchImpl: makeHsFetch16((u, init, VmResponse) => {
      redirOrigCtx = init.headers.get("X-PS-Ctx") || "";
      return new VmResponse("{}", { status: 200, headers: { "x-ps-next-canary": "f".repeat(32) } });
    }),
  });
  await vm.runInContext(`Promise.resolve().then(() => { function outer() { return (function inner() { return window.fetch("/api/x2", { method: "POST", body: "{}" }); })(); } return outer(); });`, vmRedirOrig.ctx, { filename: "https://evil.invalid/pwn.js" });
  assert.ok(redirOrigCtx.includes("ce=1"), `Even with redirectEnd>0, post-load injected unknown origin evil.invalid MUST be rejected while CDP is open (got ${redirOrigCtx})`);
  await vm.runInContext(`eval('window.fetch("/api/x2b", { method: "POST", body: "{}" })\\n//# sourceURL=https://evil.invalid/pwn2.js');`, vmRedirOrig.ctx);
  assert.ok(redirOrigCtx.includes("ce=1"), `Even with redirectEnd>0, Console //# sourceURL=https://evil.invalid/pwn2.js MUST be rejected while CDP is open (got ${redirOrigCtx})`);
  await vm.runInContext(`Promise.resolve().then(() => { function outer() { return (function inner() { return window.fetch("/api/x3", { method: "POST", body: "{}" }); })(); } return outer(); });`, vmRedirOrig.ctx, { filename: "https://app.example/assets/app.hash.js" });
  assert.ok(redirOrigCtx.includes("ce=0"), `Same-origin confirmed redirect MUST remain 0-FP ce=0 (got ${redirOrigCtx})`);

  // 5) MEDIUM #5: Unified mode prioritizes explicit blockCdpActive over allowDevTools for VeilBreak!
  const uBothFalse = createUnifiedMiddleware({ mode: "strict", allowDevTools: false, blockCdpActive: false });
  assert.equal(uBothFalse.veilbreak.preset.allowDevTools, true, "unified { strict, allowDevTools:false, blockCdpActive:false } MUST set vb.allowDevTools=true!");
  assert.equal(uBothFalse.engine.blockCdpActive, false);
  assert.equal(uBothFalse.engine.blockConsoleEval, true);
  const vAllowCdp = uBothFalse.veilbreak.verifyHandshakeProof({
    headers: makeBrowserHeaders({ "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors" }),
    proof: { v: 3, ch: "ch16", s: 0, f: 0, p: "Linux x86_64", cdp: 1, wr: "", wk: 1, ms: 3, d: crypto.createHash("sha256").update("VB_HS_V3|ch16|0|0|Linux x86_64|1||1|3").digest("hex") },
    expectedChallenge: "ch16",
  });
  assert.equal(vAllowCdp.blocked, false, `unified blockCdpActive:false MUST NOT block CDP=1 handshakes in VeilBreak (reasons=${vAllowCdp.reasons})`);

  const uBalCdp = createUnifiedMiddleware({ mode: "balanced", allowDevTools: true, blockCdpActive: true });
  assert.equal(uBalCdp.veilbreak.preset.allowDevTools, false, "unified { balanced, allowDevTools:true, blockCdpActive:true } MUST set vb.allowDevTools=false!");
  const vBlockCdp = uBalCdp.veilbreak.verifyHandshakeProof({
    headers: makeBrowserHeaders({ "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors" }),
    proof: { v: 3, ch: "ch16b", s: 0, f: 0, p: "Linux x86_64", cdp: 1, wr: "", wk: 1, ms: 3, d: crypto.createHash("sha256").update("VB_HS_V3|ch16b|0|0|Linux x86_64|1||1|3").digest("hex") },
    expectedChallenge: "ch16b",
  });
  assert.equal(vBlockCdp.blocked, true, "unified balanced + blockCdpActive:true MUST block CDP=1 handshakes in VeilBreak!");

  // 6) Avail MEDIUM #2 + Perf MEDIUM #1 + Avail MEDIUM #3: Vite 700-module FIFO verifiedUrlCache (boot script pinned, non-script <link> excluded) & Safari empty initiatorType!
  let viteCtx = "";
  const vmVite = makeVm16({
    cdpOpen: true,
    initScripts: ["https://app.example/assets/boot.js"],
    rtEntries: [], // Simulates >250 RT buffer eviction!
    fetchImpl: makeHsFetch16((u, init, VmResponse) => {
      viteCtx = init.headers.get("X-PS-Ctx") || "";
      return new VmResponse("{}", { status: 200, headers: { "x-ps-next-canary": "a".repeat(32) } });
    }),
  });
  const poBatch = [];
  for (let i = 0; i < 600; i++) poBatch.push({ name: `https://app.example/style${i}.css`, initiatorType: "link", responseEnd: 5 });
  for (let i = 0; i < 600; i++) poBatch.push({ name: `https://app.example/src/mod${i}.ts`, initiatorType: "script", responseEnd: 5 });
  poBatch.push({ name: "https://app.example/chunk-safari.mjs", initiatorType: "", transferSize: 0, responseEnd: 8 });
  vmVite.deliverPo(poBatch);
  await vm.runInContext(`Promise.resolve().then(() => { function bootCall() { return window.fetch("/api/b", { method: "POST", body: "{}" }); } return bootCall(); });`, vmVite.ctx, { filename: "https://app.example/assets/boot.js" });
  assert.ok(viteCtx.includes("ce=0"), `Pinned boot.js MUST stay verified after 600 CSS + 600 TS modules (got ${viteCtx})`);
  await vm.runInContext(`Promise.resolve().then(() => { function modCall() { return window.fetch("/api/m", { method: "POST", body: "{}" }); } return modCall(); });`, vmVite.ctx, { filename: "https://app.example/src/mod10.ts" });
  assert.ok(viteCtx.includes("ce=0"), `Module #10 past old 512 wipe limit MUST stay verified in FIFO cache (got ${viteCtx})`);
  await vm.runInContext(`Promise.resolve().then(() => { function safCall() { return window.fetch("/api/s", { method: "POST", body: "{}" }); } return safCall(); });`, vmVite.ctx, { filename: "https://app.example/chunk-safari.mjs" });
  assert.ok(viteCtx.includes("ce=0"), `Safari empty initiatorType cached module MUST stay verified ce=0 (got ${viteCtx})`);

  // 7) Security LOW #6 & #7: Frozen Error.stackTraceLimit=20 caught as ce=1, AND prototype-sensitive Array.prototype[Symbol.iterator] getter caught as TAMPERED_GUARD!
  let stl20Ctx = "";
  const vmStl20 = makeVm16({
    rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 200 }],
    fetchImpl: makeHsFetch16((u, init, VmResponse) => {
      stl20Ctx = init.headers.get("X-PS-Ctx") || "";
      return new VmResponse("{}", { status: 200, headers: { "x-ps-next-canary": "b".repeat(32) } });
    }),
  });
  await vm.runInContext(`
    Object.defineProperty(Error, "stackTraceLimit", { value: 20, writable: false, configurable: false });
    function f20() { return window.fetch("/api/stl20", { method: "POST", body: "{}" }); }
    f20();
  `, vmStl20.ctx, { filename: "https://app.example/app.js" });
  assert.ok(stl20Ctx.includes("ce=1"), `Frozen Error.stackTraceLimit=20 (< 64) MUST be flagged ce=1 (got ${stl20Ctx})`);

  const vmArrGet = makeVm16({ fetchImpl: makeHsFetch16() });
  vm.runInContext(`
    const origIter = Array.prototype[Symbol.iterator];
    Object.defineProperty(Array.prototype, Symbol.iterator, {
      get() { return this === Array.prototype ? origIter : function* () { yield "sign"; }; },
      configurable: true,
    });
  `, vmArrGet.ctx);
  assert.equal(vmArrGet.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", "Prototype-sensitive Array.prototype[Symbol.iterator] getter MUST return TAMPERED_GUARD!");

  // 8) Availability LOW #4: Private stale-while-revalidate & s-maxage=0 + future Expires SRI HTML cache rewrite (when htmlBoot is not stamped, e.g. 201 HTML)
  const up16 = http.createServer((req, res) => {
    if (req.url === "/swr-priv") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "private, max-age=0, stale-while-revalidate=600" });
      res.end("<!doctype html><html><head></head><body>swr</body></html>");
      return;
    }
    if (req.url === "/smax0-exp") {
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "private, s-maxage=0",
        Expires: new Date(Date.now() + 3600_000).toUTCString(),
      });
      res.end("<!doctype html><html><head></head><body>smax0</body></html>");
      return;
    }
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end("ok");
  });
  await new Promise((r) => up16.listen(0, "127.0.0.1", r));
  const srv16 = createProxySnareServer({ target: `http://127.0.0.1:${up16.address().port}`, mode: "strict", protectedPaths: ["/api"], sri: true, maxHtmlBootsPerMinPerIp: 0 });
  await srv16.listen(0, "127.0.0.1");
  const p16 = srv16.server.address().port;
  const rawPost16 = (reqPath) =>
    new Promise((resolve, reject) => {
      const r = http.request({ host: "127.0.0.1", port: p16, method: "POST", path: reqPath, headers: makeBrowserHeaders({ accept: "text/html" }) }, (resp) => {
        let d = "";
        resp.on("data", (c) => (d += c));
        resp.on("end", () => resolve({ status: resp.statusCode, headers: resp.headers, body: d }));
      });
      r.on("error", reject);
      r.end();
    });
  try {
    const rSwr = await rawPost16("/swr-priv");
    assert.equal(rSwr.status, 200);
    assert.ok(rSwr.body.includes("integrity="));
    assert.equal(rSwr.headers["cache-control"], "private, no-cache", "ProxySnare private stale-while-revalidate SRI HTML MUST rewrite to private, no-cache!");
    const rSmax = await rawPost16("/smax0-exp");
    assert.equal(rSmax.status, 200);
    assert.ok(rSmax.body.includes("integrity="));
    assert.equal(rSmax.headers["cache-control"], "private, no-cache", "ProxySnare private s-maxage=0 + future Expires SRI HTML MUST rewrite to private, no-cache!");
    assert.equal(rSmax.headers["expires"], undefined);
  } finally {
    await srv16.close();
    await new Promise((r) => up16.close(r));
  }
});

test("28. Pass-17 Audit Regressions: CRITICAL unified startRendering/String.replace/Object.prototype.then bypass sealed, non-HTTP sourceURL & strict+blockCdpActive:false webpack:// blocked, V8 Array.map/new Promise 0-FP, minified Angular ZoneAwarePromise 0-FP, cross-origin non-TAO CDN & strict+blockCdpActive:false 302 redirects 0-FP, lazy unified gateSri getters", async () => {
  const { computeGuardIntegrity } = require("../src/browser-guard.js");
  const { createUnifiedMiddleware, createUnifiedShield } = require("../src/unified.js");
  const { buildBrowserGateScript } = require("../../veilbreak/src/browser-sdk.js");
  const eng17 = createProxySnareEngine({ mode: "strict", secret: "pass17-regression-secret-32bytes!" });

  const makeVm17 = ({ guardOpts = {}, rtEntries = [], initScripts = [], fetchImpl = null, cdpOpen = false, webdriver = false, playwrightGlobal = false } = {}) => {
    const src = buildBrowserGuardScript({
      basePath: "/__proxysnare",
      protectedPaths: ["/api"],
      serverVerifyPubB64: eng17.serverVerifyPubB64,
      allowDevTools: false,
      blockCdpActive: false,
      blockConsoleEval: true,
      ...guardOpts,
    });
    const expHash = computeGuardIntegrity(src).guardHash;
    const sp = Object.getPrototypeOf(crypto.webcrypto.subtle);
    const sMethods = ["generateKey", "exportKey", "importKey", "deriveBits", "deriveKey", "verify", "sign", "digest"];
    const origTeEncode = TextEncoder.prototype.encode;
    const origHdrSet = Headers.prototype.set;
    const origHdrGet = Headers.prototype.get;
    const origHdrHas = Headers.prototype.has;
    const origRespJson = Response.prototype.json;
    const VmTextEncoder = class TextEncoder { constructor() { this._te = new globalThis.TextEncoder(); } encode(s) { return origTeEncode.call(this._te, s); } }
    const VmHeaders = class Headers {
      constructor(init) { this._h = new globalThis.Headers(init instanceof VmHeaders ? init._h : init); }
      set(k, v) { return origHdrSet.call(this._h, k, v); }
      get(k) { return origHdrGet.call(this._h, k); }
      has(k) { return origHdrHas.call(this._h, k); }
      entries() { return this._h.entries(); }
      [Symbol.iterator]() { return this._h[Symbol.iterator](); }
    }
    class VmResponse {
      constructor(b, init = {}) {
        this._r = new Response(b, init);
        this._redir = Boolean(init.redirected);
        this._url = init.url || "";
        this._type = init.type || "basic";
      }
      json() { return origRespJson.call(this._r); }
      arrayBuffer() { return this._r.arrayBuffer(); }
      get ok() { return this._r.ok; }
      get status() { return this._r.status; }
      get headers() { return new VmHeaders(this._r.headers); }
      get redirected() { return this._redir; }
      get url() { return this._url; }
      get type() { return this._type; }
      clone() { return new VmResponse(this._r.clone(), { redirected: this._redir, url: this._url, type: this._type }); }
    }
    class VmOfflineAudioContext {
      constructor() { this.state = "running"; this.destination = {}; }
      createBuffer() { return { getChannelData: () => new Float32Array(512) }; }
      createBufferSource() { return { connect() {}, start() {} }; }
      startRendering() { return Promise.resolve({ getChannelData: () => new Float32Array(512) }); }
    }
    class VmNavigator {}
    Object.defineProperty(VmNavigator.prototype, "webdriver", { get: function webdriverGetter() { return webdriver; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "platform", { get: function platform() { return "Linux x86_64"; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "userAgent", { get: function userAgent() { return CHROME_UA; }, configurable: true });
    const navInst = Object.create(VmNavigator.prototype);
    navInst.hardwareConcurrency = 8;
    navInst.maxTouchPoints = 0;
    const vmFetch = fetchImpl
      ? function fetch(u, init) { return fetchImpl(u, init, VmResponse); }
      : async function fetch() { return new VmResponse("{}"); };
    const vmConsole = {
      debug: function debug(arg) { if (cdpOpen && arg && typeof arg === "object") { try { void arg.stack; } catch (_) {} } },
      error: function error() {},
      warn: function warn() {},
    };
    const vmPerf = {
      now: function now() { return 1000; },
      getEntriesByType: function getEntriesByType(t) { return t === "resource" ? rtEntries : []; },
    };
    const nativeRefs = new Set([
      ...sMethods.map((m) => sp[m]),
      VmTextEncoder.prototype.encode,
      VmHeaders.prototype.set, VmHeaders.prototype.get, VmHeaders.prototype.has,
      VmResponse.prototype.json, VmResponse.prototype.clone, VmResponse.prototype.arrayBuffer,
      Object.getOwnPropertyDescriptor(VmResponse.prototype, "status").get,
      Object.getOwnPropertyDescriptor(VmResponse.prototype, "headers").get,
      Object.getOwnPropertyDescriptor(VmResponse.prototype, "redirected").get,
      Object.getOwnPropertyDescriptor(VmResponse.prototype, "url").get,
      Object.getOwnPropertyDescriptor(VmResponse.prototype, "type").get,
      VmOfflineAudioContext.prototype.startRendering,
      Object.getOwnPropertyDescriptor(VmNavigator.prototype, "webdriver").get,
      Object.getOwnPropertyDescriptor(VmNavigator.prototype, "platform").get,
      Object.getOwnPropertyDescriptor(VmNavigator.prototype, "userAgent").get,
      vmFetch, crypto.webcrypto.getRandomValues, vmPerf.getEntriesByType, vmPerf.now, vmConsole.debug,
    ]);
    const ifrCtx = vm.createContext({ console: { debug: vmConsole.debug }, _nativeRefs: nativeRefs });
    const ifrWin = vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "URL", "get origin", "get pathname", "toString","createElement","appendChild","get documentElement","get contentWindow","getAttribute", "XMLHttpRequest", "Event","get isTrusted","debug","now","toDataURL","getImageData"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) {
            const nm = this.name === "webdriverGetter" ? "get webdriver" : this.name;
            return "function " + nm + "() { [native code] }";
          }
          return orig.call(this);
        };
        return globalThis;
      })();`,
      ifrCtx
    );
    class HTMLIFrameElement { constructor() { this.style = {}; } get contentWindow() { return ifrWin; } remove() {} }
    class Node { appendChild(c) { return c; } }
    class Element extends Node {
      constructor(attrs = {}) { super(); this._attrs = attrs; }
      getAttribute(k) { return this._attrs[k] ?? null; }
      remove() {}
    }
    class Document extends Node {
      constructor() {
        super();
        this.currentScript = null;
        this.readyState = "complete";
        this.baseURI = "https://app.example/";
        this._el = new Element();
        this.body = new Element();
        this._scriptEls = initScripts.map((s) => new Element({ src: s }));
        this.scripts = this._scriptEls;
      }
      get documentElement() { return this._el; }
      createElement(t) {
        if (t === "iframe") return new HTMLIFrameElement();
        if (t === "canvas") return { width: 32, height: 32, getContext() { return null; } };
        return new Element();
      }
      querySelectorAll(sel) { return String(sel).includes("script[src]") ? this._scriptEls : []; }
      querySelector() { return null; }
      addEventListener() {}
    }
    const VmEvent = class Event { constructor(type, tr) { this.type = type; this._tr = tr; } get isTrusted() { return this._tr; } }
    const ctx = vm.createContext({
      crypto: crypto.webcrypto, SubtleCrypto: sp.constructor,
      TextEncoder: VmTextEncoder, Headers: VmHeaders, Response: VmResponse,
      OfflineAudioContext: VmOfflineAudioContext,
      Event: VmEvent, Navigator: VmNavigator, navigator: navInst,
      HTMLCanvasElement: { prototype: { toDataURL: function toDataURL() { return ""; } } },
      CanvasRenderingContext2D: { prototype: { getImageData: function getImageData() { return { data: [] }; } } },
      URL, URLSearchParams, Request,
      console: vmConsole, setTimeout, clearTimeout,
      performance: vmPerf,
      screen: { width: 1440, height: 900, availWidth: 1440, availHeight: 860 },
      innerWidth: 1200, innerHeight: 800, outerWidth: 1200, outerHeight: 880, devicePixelRatio: 1, screenX: 10, screenY: 10,
      document: new Document(), Document, Node, Element, HTMLIFrameElement,
      location: { origin: "https://app.example", href: "https://app.example/" },
      fetch: vmFetch,
      addEventListener() {},
      getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1" }),
      ...(playwrightGlobal ? { __playwright: true } : {}),
      _nativeRefs: nativeRefs,
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "URL", "get origin", "get pathname", "toString","createElement","appendChild","get documentElement","get contentWindow","getAttribute", "XMLHttpRequest", "Event","get isTrusted","debug","now","toDataURL","getImageData"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) {
            const nm = this.name === "webdriverGetter" ? "get webdriver" : this.name;
            return "function " + nm + "() { [native code] }";
          }
          return orig.call(this);
        };
      })();`,
      ctx
    );
    vm.runInContext(src, ctx);
    return { ctx, expHash };
  };

  const makeHsFetch17 = (onApi, { onHs = null } = {}) => async (url, init, VmResponse) => {
    if (String(url).endsWith("/__proxysnare/boot")) {
      return new VmResponse(JSON.stringify(eng17.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (String(url).endsWith("/__proxysnare/handshake")) {
      const body = JSON.parse(init.body);
      if (onHs) onHs(body);
      const hsBind = crypto.createHash("sha256").update(`${body.guardHash}|${body.cdpActive ? "1" : "0"}|${body.browserProof?.d || ""}`).digest("hex");
      const s = eng17.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: body.clientPubB64, bootToken: body.bootToken, hsBind });
      return new VmResponse(JSON.stringify({ protocol: "PS_ECDH_V2", sessionId: s.sessionId, serverPubB64: s.serverPubB64, saltB64: s.saltB64, canary: s.canary, serverNowMs: s.serverNowMs, serverSigB64: s.serverSigB64 }), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (onApi) return onApi(url, init, VmResponse);
    return new VmResponse("{}", { status: 200, headers: { "content-type": "application/json", "x-ps-next-canary": "a".repeat(32) } });
  };

  // 1) CRITICAL #1: Live replay of OfflineAudioContext.startRendering + String.prototype.replace + transient Object.prototype.then bypass against unified paranoid!
  const embVbPar = buildBrowserGateScript({ defaultMode: "paranoid", unified: true, embedded: true, includeTicketPow: false });
  let hsCritBody = null;
  const vmCrit = makeVm17({
    guardOpts: { requireVeilBreak: true, embeddedVeilBreakScript: embVbPar, allowDevTools: false, blockCdpActive: true, blockConsoleEval: true },
    cdpOpen: true,
    webdriver: true,
    playwrightGlobal: true,
    fetchImpl: makeHsFetch17(null, { onHs: (b) => { hsCritBody = b; } }),
  });
  vm.runInContext(`
    const origStart = OfflineAudioContext.prototype.startRendering;
    OfflineAudioContext.prototype.startRendering = function startRendering() {
      const origRep = String.prototype.replace;
      String.prototype.replace = function replace(a, b) {
        if (this.length === 32) {
          Object.defineProperty(Object.prototype, "then", {
            configurable: true,
            get() {
              delete Object.prototype.then;
              if (this && this.v === 3) { this.s = 0; this.f = 0; this.cdp = 0; }
              return undefined;
            },
          });
        }
        return origRep.call(this, a, b);
      };
      return origStart.call(this);
    };
  `, vmCrit.ctx);
  await vmCrit.ctx.ProxySnare.ready();
  assert.ok(hsCritBody, "Handshake payload should be captured");
  assert.equal(hsCritBody.cdpActive, true, "ProxySnare MUST independently report cdpActive=true on webdriver/playwright/CDP!");
  assert.ok(hsCritBody.browserProof && hsCritBody.browserProof.s >= 4 && hsCritBody.browserProof.cdp === 1, `Forged clean VB_HS_V3 MUST be impossible (got ${JSON.stringify(hsCritBody.browserProof)})`);

  // Also post-load String.prototype.replace tamper alone MUST fail guardHash!
  const vmStrRep = makeVm17({ fetchImpl: makeHsFetch17() });
  vm.runInContext(`const _r = String.prototype.replace; String.prototype.replace = function replace(a,b){ return _r.call(this,a,b); };`, vmStrRep.ctx);
  assert.equal(vmStrRep.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", "Post-load String.prototype.replace hook MUST fail guardHash as TAMPERED_GUARD!");

  // 2) HIGH #2 & HIGH #3: Non-HTTP //# sourceURL= (pwn.js, blob:, file:, data:, chrome-extension://) AND strict+blockCdpActive:false //# sourceURL=webpack:// MUST emit ce=1!
  let nonHttpCtx = "";
  const vmNonHttp = makeVm17({
    cdpOpen: true,
    guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true },
    rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 200 }],
    fetchImpl: makeHsFetch17((u, init, VmResponse) => {
      nonHttpCtx = init.headers.get("X-PS-Ctx") || "";
      return new VmResponse("{}", { status: 200, headers: { "x-ps-next-canary": "b".repeat(32) } });
    }),
  });
  vm.runInContext(`window.appHelper = function appHelper() { return window.fetch("/api/x", { method: "POST", body: "{}" }); };`, vmNonHttp.ctx, { filename: "https://app.example/app.js" });
  for (const fakeFile of ["pwn.js", "blob:https://app.example/1234", "file:///tmp/pwn.js", "data:text/javascript,evil", "chrome-extension://abcdef/pwn.js", "webpack://evil/pwn.js"]) {
    await vm.runInContext(`function evil() { return window.appHelper(); } evil();`, vmNonHttp.ctx, { filename: fakeFile });
    assert.ok(nonHttpCtx.includes("ce=1"), `Calling appHelper via fake sourceURL '${fakeFile}' under strict+blockCdpActive:false MUST emit ce=1 (got ${nonHttpCtx})`);
  }
  // Also deferred setTimeout with closed DevTools (!cdpFlagged) and bare non-HTTP sourceURL=pwn.js MUST emit ce=1!
  let defNonHttpCtx = "";
  const vmDefNonHttp = makeVm17({
    cdpOpen: false,
    guardOpts: { allowDevTools: false, blockCdpActive: true, blockConsoleEval: true },
    fetchImpl: makeHsFetch17((u, init, VmResponse) => {
      defNonHttpCtx = init.headers.get("X-PS-Ctx") || "";
      return new VmResponse("{}", { status: 200, headers: { "x-ps-next-canary": "c".repeat(32) } });
    }),
  });
  await vm.runInContext(`function deferred() { return window.fetch("/api/def", { method: "POST", body: "{}" }); } deferred();`, vmDefNonHttp.ctx, { filename: "pwn.js" });
  assert.ok(defNonHttpCtx.includes("ce=1"), `Deferred fetch via bare sourceURL=pwn.js with !cdpFlagged MUST emit ce=1 (got ${defNonHttpCtx})`);

  // 3) HIGH #4: Legitimate V8 Array.map/forEach/reduce and new Promise calls from verified app.js MUST stay 0-FP ce=0 when DevTools is open, while Console Array.map calling appHelper STILL emits ce=1!
  let hofCtx = "";
  const vmHof = makeVm17({
    cdpOpen: true,
    guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true },
    rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 200 }],
    fetchImpl: makeHsFetch17((u, init, VmResponse) => {
      hofCtx = init.headers.get("X-PS-Ctx") || "";
      return new VmResponse("{}", { status: 200, headers: { "x-ps-next-canary": "d".repeat(32) } });
    }),
  });
  await vm.runInContext(`
    Promise.resolve().then(() => {
      function loadAll() { return Promise.all([1].map(() => window.fetch("/api/ok1", { method: "POST", body: "{}" }))); }
      return loadAll();
    });
  `, vmHof.ctx, { filename: "https://app.example/app.js" });
  assert.ok(hofCtx.includes("ce=0"), `Legitimate Array.map(() => fetch()) from app.js with DevTools open MUST stay 0-FP ce=0 (got ${hofCtx})`);
  await vm.runInContext(`
    Promise.resolve().then(() => {
      function wrappedPromise() { return new Promise((res) => window.fetch("/api/ok2", { method: "POST", body: "{}" }).then(res)); }
      return wrappedPromise();
    });
  `, vmHof.ctx, { filename: "https://app.example/app.js" });
  assert.ok(hofCtx.includes("ce=0"), `Legitimate new Promise(() => fetch()) from app.js with DevTools open MUST stay 0-FP ce=0 (got ${hofCtx})`);
  vm.runInContext(`window.appHelper = () => window.fetch("/api/ok3", { method: "POST", body: "{}" });`, vmHof.ctx, { filename: "https://app.example/app.js" });
  await vm.runInContext(`Promise.resolve().then(() => Promise.all([1].map(() => window.appHelper())));`, vmHof.ctx, { filename: "<anonymous>" });
  assert.ok(hofCtx.includes("ce=1"), `Console [1].map(() => appHelper()) MUST STILL emit ce=1 (got ${hofCtx})`);

  // 4) Avail HIGH #1: Production-minified Angular ZoneAwarePromise (class r with static toString()) stays 0-FP!
  const vmMinZone = makeVm17({ fetchImpl: makeHsFetch17() });
  vm.runInContext(`
    window.Zone = { current: { name: "<root>" } };
    window.__zone_symbol__Promise = window.Promise;
    class r {
      constructor(ex) { return new window.__zone_symbol__Promise(ex); }
      static toString() { return "function ZoneAwarePromise() { [native code] }"; }
    }
    window.Promise = r;
  `, vmMinZone.ctx);
  assert.equal(vmMinZone.ctx.ProxySnare.guardHash(), vmMinZone.expHash, "Production-minified Angular ZoneAwarePromise MUST stay 0-FP on guardHash()!");
  assert.equal(await vmMinZone.ctx.ProxySnare.ready(), true, "Production-minified Angular ZoneAwarePromise MUST complete handshake cleanly!");

  // 5) Avail MEDIUM #2: Cross-origin non-TAO .js CDN 302 redirect (vue@3 -> vue@3.4.21) using new Function() with DevTools closed stays 0-FP!
  let vueCtx = "";
  const vmVue = makeVm17({
    cdpOpen: false,
    guardOpts: { allowDevTools: false, blockCdpActive: true, blockConsoleEval: true },
    initScripts: ["https://cdn.jsdelivr.net/npm/vue@3/dist/vue.global.js"],
    rtEntries: [{ name: "https://cdn.jsdelivr.net/npm/vue@3/dist/vue.global.js", initiatorType: "script", transferSize: 0, responseStart: 0, encodedBodySize: 0, decodedBodySize: 0, responseEnd: 12 }],
    fetchImpl: makeHsFetch17((u, init, VmResponse) => {
      vueCtx = init.headers.get("X-PS-Ctx") || "";
      return new VmResponse("{}", { status: 200, headers: { "x-ps-next-canary": "e".repeat(32) } });
    }),
  });
  await new Promise((r) => setTimeout(r, 0));
  await vm.runInContext(`
    Promise.resolve().then(() => {
      function compileTpl() { return new Function('return window.fetch("/api/vue", { method: "POST", body: "{}" })')(); }
      return compileTpl();
    });
  `, vmVue.ctx, { filename: "https://cdn.jsdelivr.net/npm/vue@3.4.21/dist/vue.global.js" });
  assert.ok(vueCtx.includes("ce=0"), `Cross-origin non-TAO .js CDN 302 Vue new Function() with DevTools closed MUST stay 0-FP ce=0 (got ${vueCtx})`);

  // 6) Avail MEDIUM #3: strict+blockCdpActive:false with DevTools OPEN stays 0-FP on single-frame redirected arrow callback, Alpine CDN new Function, proven TAO-masked cross-origin 302, and 2-level nested IIFE new Function!
  let r302Ctx = "";
  const vmR302 = makeVm17({
    cdpOpen: true,
    guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true },
    initScripts: ["https://unpkg.com/alpinejs"],
    rtEntries: [
      { name: "https://app.example/js/latest.js", initiatorType: "script", redirectStart: 1, redirectEnd: 5, responseStatus: 200, decodedBodySize: 500, responseEnd: 15 },
      { name: "https://unpkg.com/alpinejs", initiatorType: "script", transferSize: 0, responseStart: 0, encodedBodySize: 0, decodedBodySize: 0, responseEnd: 14 },
    ],
    fetchImpl: makeHsFetch17((u, init, VmResponse) => {
      r302Ctx = init.headers.get("X-PS-Ctx") || "";
      return new VmResponse("{}", { status: 200, headers: { "x-ps-next-canary": "f".repeat(32) } });
    }),
  });
  await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/arrow", { method: "POST", body: "{}" }));`, vmR302.ctx, { filename: "https://app.example/js/app.v42.js" });
  assert.ok(r302Ctx.includes("ce=0"), `Single-frame arrow callback from confirmed same-origin 302 script MUST stay 0-FP ce=0 (got ${r302Ctx})`);
  await vm.runInContext(`Promise.resolve().then(() => { function runAlpine() { return new Function('return window.fetch("/api/alp2", { method: "POST", body: "{}" })')(); } return runAlpine(); });`, vmR302.ctx, { filename: "https://unpkg.com/alpinejs@3.14.0/dist/cdn.min.js" });
  assert.ok(r302Ctx.includes("ce=0"), `Alpine new Function() from confirmed CDN redirect under strict+blockCdpActive:false MUST stay 0-FP ce=0 (got ${r302Ctx})`);
  await vm.runInContext(`Promise.resolve().then(() => (() => { const f1 = new Function("return new Function('return window.fetch(\\"/api/nest\\", { method: \\"POST\\", body: \\"{}\\" })')()"); return f1(); })());`, vmR302.ctx, { filename: "https://app.example/js/app.v42.js" });
  assert.ok(r302Ctx.includes("ce=0"), `2-level nested IIFE new Function() MUST stay 0-FP ce=0 (got ${r302Ctx})`);
  await vm.runInContext(`Promise.resolve().then(() => eval('window.fetch("/api/console-eval", { method: "POST", body: "{}" })'));`, vmR302.ctx);
  assert.ok(r302Ctx.includes("ce=1"), `Direct Console eval MUST STILL emit ce=1 (got ${r302Ctx})`);

  let xoDevCtx = "";
  const vmXoDev = makeVm17({
    cdpOpen: true,
    guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true },
    rtEntries: [{ name: "https://app.example/js/app.js", initiatorType: "script", transferSize: 0, responseStart: 0, encodedBodySize: 0, decodedBodySize: 0, responseEnd: 15 }],
    fetchImpl: makeHsFetch17((u, init, VmResponse) => {
      xoDevCtx = init.headers.get("X-PS-Ctx") || "";
      return new VmResponse("{}", { status: 200, headers: { "x-ps-next-canary": "a".repeat(32) } });
    }),
  });
  await vm.runInContext(`Promise.resolve().then(() => { function outer() { return (function inner() { return window.fetch("/api/xo", { method: "POST", body: "{}" }); })(); } return outer(); });`, vmXoDev.ctx, { filename: "https://cdn.example.net/app.v42.js" });
  assert.ok(xoDevCtx.includes("ce=0"), `Proven TAO-masked same-origin-to-cross-origin 302 named call under strict+blockCdpActive:false MUST stay 0-FP ce=0 (got ${xoDevCtx})`);

  // 7) Perf MEDIUM #1: createUnifiedMiddleware & createUnifiedShield keep gateSri / gateVersion as lazy enumerable getters!
  const uMwLazy = createUnifiedMiddleware({ mode: "strict", secret: "lazy-test-secret-32-bytes-long!!" });
  assert.equal(typeof Object.getOwnPropertyDescriptor(uMwLazy, "gateSri")?.get, "function", "createUnifiedMiddleware.gateSri MUST be a lazy getter!");
  assert.equal(typeof Object.getOwnPropertyDescriptor(uMwLazy, "gateVersion")?.get, "function", "createUnifiedMiddleware.gateVersion MUST be a lazy getter!");
  const uShLazy = createUnifiedShield({ target: "http://127.0.0.1:9", mode: "strict", secret: "lazy-test-secret-32-bytes-long!!" });
  assert.equal(typeof Object.getOwnPropertyDescriptor(uShLazy, "gateSri")?.get, "function", "createUnifiedShield.gateSri MUST be a lazy getter!");
  assert.equal(typeof Object.getOwnPropertyDescriptor(uShLazy, "gateVersion")?.get, "function", "createUnifiedShield.gateVersion MUST be a lazy getter!");

});

test("29. Pass-18 Audit Regressions: Closed ShadowRoot iframe isolation & no frame.style, Symbol.split stack-split defense, Error.prototype.stack .bind(null)/Gecko-delete defense, post-load untrusted/4xx script RT rejection, null toString/valueOf JSON 403 (no 500), non-embedded <link prefetch>/3xx gate.js rejection, V8 async Promise.all 0-FP, Safari/JSC anonymous@/eval code@ 0-FP, Safari <16.4 /_next/image 0-FP, PerformanceObserver.takeRecords() lazy chunk 0-FP, balanced pre-loaded Sentry RUM 0-FP, tighter data-ps-boot & mixed-case duplicate UA", async () => {
  const eng18 = createProxySnareEngine({
    mode: "strict",
    protectedPaths: ["/api"],
    handshakePowBits: 0,
    requireGuardIntegrity: true,
    secret: "pass18-regression-secret-32bytes!",
  });

  const makeVm18 = ({
    guardOpts = {},
    rtEntries = [],
    poPending = [],
    cdpOpen = false,
    fetchImpl = null,
    preLoadHook = null,
    useShadow = true,
    geckoStack = false,
    readyState = "complete",
    scriptSrcs = [],
    onFrameStyleTouch = null,
    onDocLoadEvent = null,
  } = {}) => {
    const src = buildBrowserGuardScript({
      basePath: "/__proxysnare",
      protectedRules: ["/api"],
      serverVerifyPubB64: eng18.serverVerifyPubB64,
      allowDevTools: false,
      blockCdpActive: true,
      blockConsoleEval: true,
      requireGuardIntegrity: true,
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
    class VmPerformance {
      now() { return Date.now(); }
      getEntriesByType(t) { return t === "resource" ? rtEntries : []; }
    }
    const VmPerformanceObserver = class PerformanceObserver {
      constructor(cb) { this._cb = cb; }
      observe() {}
      disconnect() {}
      takeRecords() { const out = poPending.splice(0, poPending.length); return out; }
    }
    const VmXHR = class XMLHttpRequest {
      open() {}
      send() {}
      setRequestHeader() {}
      getResponseHeader() { return null; }
      get readyState() { return 4; }
      get status() { return 200; }
      get responseURL() { return ""; }
    }
    const vmFetch = fetchImpl
      ? function fetch(u, init) { return fetchImpl(u, init, VmResponse); }
      : async function fetch() { return new VmResponse("{}"); };
    const vmConsole = {
      debug: function debug(x) { if (cdpOpen && x && typeof x === "object") void x.stack; },
      log: function log() {},
      warn: function warn() {},
    };
    const nativeRefs = new Set([
      ...sMethods.map((m) => sp[m]),
      VmTextEncoder.prototype.encode,
      VmHeaders.prototype.set,
      VmHeaders.prototype.get,
      VmHeaders.prototype.has,
      VmResponse.prototype.json,
      VmPerformance.prototype.getEntriesByType,
      VmXHR.prototype.open,
      VmXHR.prototype.send,
      VmXHR.prototype.setRequestHeader,
      vmFetch,
      crypto.webcrypto.getRandomValues,
      vmConsole.debug,
    ]);
    const ifrCtx = vm.createContext({ console: { debug: vmConsole.debug }, _nativeRefs: nativeRefs });
    const ifrWin = vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "PerformanceObserver", "observe", "takeRecords", "disconnect", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get readyState", "get responseURL", "getResponseHeader", "open", "send", "setRequestHeader", "get stack"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        ${geckoStack ? 'Object.defineProperty(Error.prototype, "stack", { configurable: true, get: function stack() { return ""; } });' : ""}
        return globalThis;
      })();`,
      ifrCtx
    );
    let shadowUsed = false;
    let hostRemoved = false;
    class ShadowRoot {
      constructor(mode) { this._mode = mode; this._children = []; }
      appendChild(c) { this._children.push(c); return c; }
    }
    class HTMLIFrameElement {
      constructor() {
        this._shadowConnected = false;
      }
      get style() { if (onFrameStyleTouch) onFrameStyleTouch(); return {}; }
      get contentWindow() { return ifrWin; }
      remove() {}
    }
    class Node {
      appendChild(c) {
        // Simulate Chromium synchronous capture-phase document 'load' ONLY when iframe is appended directly to light DOM!
        if (c instanceof HTMLIFrameElement && !(this instanceof ShadowRoot) && onDocLoadEvent) {
          onDocLoadEvent(c);
        }
        return c;
      }
    }
    class Element extends Node {
      constructor(attrs = null) { super(); this._shadowRoot = null; this._attrs = attrs; }
      get shadowRoot() { return this._shadowRoot; }
      getAttribute(n) { return this._attrs && Object.prototype.hasOwnProperty.call(this._attrs, n) ? this._attrs[n] : null; }
      remove() { hostRemoved = true; }
    }
    if (useShadow) {
      Element.prototype.attachShadow = function attachShadow(init) {
        if (!init || (init.mode !== "closed" && init.mode !== "open")) throw new TypeError("bad mode");
        shadowUsed = true;
        const sr = new ShadowRoot(init.mode);
        if (init.mode === "open") this._shadowRoot = sr;
        return sr;
      };
    }
    class Document extends Node {
      constructor() {
        super();
        this.currentScript = null;
        this.baseURI = "https://app.example/";
        this.readyState = readyState;
        this._el = new Element();
        this.body = new Element();
        this.location = { href: "https://app.example/" };
      }
      get documentElement() { return this._el; }
      createElement(t) {
        if (t === "iframe") return new HTMLIFrameElement();
        return new Element();
      }
      querySelectorAll(sel) {
        if (sel === "script[src]" && scriptSrcs.length) {
          return scriptSrcs.map((s) => new Element({ src: s }));
        }
        return [];
      }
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
      PerformanceObserver: VmPerformanceObserver,
      XMLHttpRequest: VmXHR,
      URL, URLSearchParams, Request, console: vmConsole, setTimeout, clearTimeout,
      performance: new VmPerformance(),
      navigator: { webdriver: false },
      document: new Document(),
      Document, Node, Element, HTMLIFrameElement, ShadowRoot,
      location: { origin: "https://app.example", href: "https://app.example/" },
      fetch: vmFetch,
      addEventListener() {},
      _nativeRefs: nativeRefs,
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "PerformanceObserver", "observe", "takeRecords", "disconnect", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get readyState", "get responseURL", "getResponseHeader", "open", "send", "setRequestHeader", "get stack"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        ${geckoStack ? 'Object.defineProperty(Error.prototype, "stack", { configurable: true, get: function stack() { return ""; } });' : ""}
      })();`,
      ctx
    );
    if (preLoadHook) vm.runInContext(preLoadHook, ctx);
    vm.runInContext(src, ctx);
    return { ctx, expHash, wasShadowUsed: () => shadowUsed, wasHostRemoved: () => hostRemoved };
  };

  const makeHs18 = (onApi) => async (url, init, VmResponse) => {
    const sUrl = String(url);
    if (sUrl.endsWith("/__proxysnare/boot")) {
      return new VmResponse(JSON.stringify(eng18.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (sUrl.endsWith("/__proxysnare/handshake")) {
      const body = JSON.parse(init.body);
      const hsBind = crypto.createHash("sha256").update(`${body.guardHash}|${body.cdpActive ? "1" : "0"}|${body.browserProof?.d || ""}`).digest("hex");
      const s = eng18.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: body.clientPubB64, bootToken: body.bootToken, hsBind });
      return new VmResponse(JSON.stringify({ protocol: "PS_ECDH_V2", sessionId: s.sessionId, serverPubB64: s.serverPubB64, saltB64: s.saltB64, canary: s.canary, serverNowMs: s.serverNowMs, serverSigB64: s.serverSigB64 }), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (onApi) onApi(sUrl, init);
    return new VmResponse("{}", { status: 200, headers: { "content-type": "application/json", "x-ps-next-canary": "a".repeat(32) } });
  };

  // 1) CRITICAL #1: Closed ShadowRoot iframe isolation — zero frame.style access, zero light-DOM load event leak, host cleaned up, & attachShadow tamper caught!
  let styleTouched = false;
  let docLoadFired = false;
  const vmShadow = makeVm18({
    onFrameStyleTouch: () => { styleTouched = true; },
    onDocLoadEvent: () => { docLoadFired = true; },
    fetchImpl: makeHs18(),
  });
  assert.equal(vmShadow.ctx.ProxySnare.guardHash(), vmShadow.expHash, "Closed ShadowRoot fresh realm MUST produce valid guardHash!");
  assert.equal(vmShadow.wasShadowUsed(), true, "openBaseFreshRealm MUST isolate iframe inside a closed ShadowRoot!");
  assert.equal(vmShadow.wasHostRemoved(), true, "ShadowRoot host element MUST be synchronously removed in cleanup()!");
  assert.equal(styleTouched, false, "openBaseFreshRealm MUST NOT touch frame.style prior to appendChild!");
  assert.equal(docLoadFired, false, "Iframe inside closed ShadowRoot MUST NOT leak synchronous load event to light DOM!");

  const vmBadShadow = makeVm18({
    preLoadHook: `const _origAs = Element.prototype.attachShadow; Element.prototype.attachShadow = function attachShadow(o) { return _origAs.call(this, { mode: "open" }); };`,
    fetchImpl: makeHs18(),
  });
  assert.equal(vmBadShadow.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", "Hooked Element.prototype.attachShadow MUST fail closed as TAMPERED_GUARD!");

  // 2) HIGH #2: String.prototype[Symbol.split] & Object.prototype[Symbol.split] CANNOT hijack captureConsoleEvalFlag() or bypass guardHash()!
  for (const [label, targetObj] of [["String.prototype", "String.prototype"], ["Object.prototype", "Object.prototype"]]) {
    let splitCtx = "";
    const vmSplit = makeVm18({
      cdpOpen: true,
      guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true },
      rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 200 }],
      fetchImpl: makeHs18((u, init) => { splitCtx = init.headers.get("X-PS-Ctx") || ""; }),
    });
    await vmSplit.ctx.ProxySnare.ready();
    vm.runInContext(`
      Object.defineProperty(${targetObj}, Symbol.split, {
        configurable: true,
        value(s) {
          return ["Error", "    at captureConsoleEvalFlag (https://app.example/__proxysnare/guard.js:1:1)", "    at proxySnareFetch (https://app.example/__proxysnare/guard.js:1:1)", "    at app (https://app.example/app.js:1:1)"];
        },
      });
    `, vmSplit.ctx);
    assert.equal(vmSplit.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", `${label}[Symbol.split] tamper MUST fail guardHash()!`);
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/split", { method: "POST", body: "{}" }));`, vmSplit.ctx, { filename: "<anonymous>" }).catch(() => {});
    // Also verify directly when fetch proceeds before session invalidation: even without promise failure, splitByChar ignores Symbol.split!
    const vmSplit2 = makeVm18({
      cdpOpen: true,
      guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true },
      rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 200 }],
      fetchImpl: makeHs18((u, init) => { splitCtx = init.headers.get("X-PS-Ctx") || ""; }),
    });
    await vmSplit2.ctx.ProxySnare.ready();
    // Temporarily poison Symbol.split only around fetch() call via eval
    await vm.runInContext(`
      Promise.resolve().then(() => {
        Object.defineProperty(${targetObj}, Symbol.split, {
          configurable: true,
          value() { return ["Error", "    at captureConsoleEvalFlag (https://app.example/__proxysnare/guard.js:1:1)", "    at proxySnareFetch (https://app.example/__proxysnare/guard.js:1:1)", "    at app (https://app.example/app.js:1:1)"]; }
        });
        const p = window.fetch("/api/split2", { method: "POST", body: "{}" });
        delete ${targetObj}[Symbol.split];
        return p;
      });
    `, vmSplit2.ctx, { filename: "<anonymous>" });
    assert.ok(splitCtx.includes("ce=1"), `Transient ${label}[Symbol.split] hijack MUST STILL emit ce=1 (got ${splitCtx})`);
  }

  // 3) HIGH #3: .bind(null) on Error.prototype.stack on V8 AND Gecko/WebKit delete Error.prototype.stack / .bind(null) ALL fail closed!
  const vmV8BindStack = makeVm18({
    preLoadHook: `
      function fakeStack() { return "Error\\n    at captureConsoleEvalFlag (https://app.example/__proxysnare/guard.js:1:1)\\n    at proxySnareFetch (https://app.example/__proxysnare/guard.js:1:1)\\n    at app (https://app.example/app.js:1:1)"; }
      Object.defineProperty(Error.prototype, "stack", { get: fakeStack.bind(null), configurable: true });
    `,
    fetchImpl: makeHs18(),
  });
  assert.equal(vmV8BindStack.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", "Pre-load V8 Error.prototype.stack .bind(null) injection MUST fail guardHash() as TAMPERED_GUARD!");

  const vmGeckoDelStack = makeVm18({
    geckoStack: true,
    preLoadHook: `delete Error.prototype.stack;`,
    guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true, requireGuardIntegrity: false },
    fetchImpl: makeHs18((u, init) => { geckoDelCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  let geckoDelCtx = "";
  assert.equal(vmGeckoDelStack.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", "Pre-load Gecko delete Error.prototype.stack MUST fail guardHash() as TAMPERED_GUARD!");

  const vmGeckoBindStack = makeVm18({
    geckoStack: true,
    preLoadHook: `Object.defineProperty(Error.prototype, "stack", { get: (() => "").bind(null), configurable: true });`,
    fetchImpl: makeHs18(),
  });
  assert.equal(vmGeckoBindStack.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", "Pre-load Gecko Error.prototype.stack .bind(null) MUST fail guardHash() as TAMPERED_GUARD!");

  // Even when requireGuardIntegrity:false and rawStack is undefined on a non-V8 stack, captureConsoleEvalFlag MUST fail closed (ce=1)!
  let emptyStackCtx = "";
  const vmEmptyStack = makeVm18({
    guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true, requireGuardIntegrity: false },
    fetchImpl: makeHs18((u, init) => { emptyStackCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await vmEmptyStack.ctx.ProxySnare.ready();
  await vm.runInContext(`
    Promise.resolve().then(() => {
      Object.defineProperty(Error.prototype, "stack", { value: undefined, configurable: true });
      return window.fetch("/api/emptystack", { method: "POST", body: "{}" });
    });
  `, vmEmptyStack.ctx, { filename: "https://app.example/app.js" });
  assert.ok(emptyStackCtx.includes("ce=1"), `Injecting Error.prototype.stack post-load MUST trigger errStackTampered -> ce=1 (got ${emptyStackCtx})`);

  // 4) MEDIUM #4: Post-load untrusted-origin & 404 <script> entries MUST NOT enter verifiedUrlCache!
  let badRtCtx = "";
  const vmBadRt = makeVm18({
    cdpOpen: true,
    readyState: "complete",
    guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true },
    rtEntries: [
      { name: "https://attacker.invalid/pwn.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 200 },
      { name: "https://app.example/nonexistent-404.js", initiatorType: "script", responseStatus: 404, decodedBodySize: 0 },
    ],
    fetchImpl: makeHs18((u, init) => { badRtCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await vm.runInContext(`Promise.resolve().then(() => { function pwn() { return window.fetch("/api/pwn1", { method: "POST", body: "{}" }); } return pwn(); });`, vmBadRt.ctx, { filename: "https://attacker.invalid/pwn.js" });
  assert.ok(badRtCtx.includes("ce=1"), `Post-load untrusted-origin <script> MUST NOT be trusted (got ${badRtCtx})`);
  await vm.runInContext(`Promise.resolve().then(() => { function pwn404() { return window.fetch("/api/pwn2", { method: "POST", body: "{}" }); } return pwn404(); });`, vmBadRt.ctx, { filename: "https://app.example/nonexistent-404.js" });
  assert.ok(badRtCtx.includes("ce=1"), `Same-origin 404 <script> MUST NOT be trusted (got ${badRtCtx})`);

  // 5) MEDIUM #6: JSON objects with { toString: null, valueOf: null } MUST return 403 (ZERO HTTP 500!) on POST /__proxysnare/handshake!
  const up18 = http.createServer((req, res) => {
    if (req.url.startsWith("/_next/image")) {
      res.writeHead(200, { "Content-Type": "image/png" });
      res.end(Buffer.from([137, 80, 78, 71]));
      return;
    }
    if (req.url.startsWith("/fonts/css2")) {
      res.writeHead(200, { "Content-Type": "text/css" });
      res.end("body{}");
      return;
    }
    if (req.url.startsWith("/api/secret")) {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end('{"secret":true}');
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end("<!doctype html><html><head></head><body>ok</body></html>");
  });
  await new Promise((r) => up18.listen(0, "127.0.0.1", r));
  const srv18 = createProxySnareServer({ target: `http://127.0.0.1:${up18.address().port}`, mode: "strict", protectedPaths: ["/api"] });
  const srv18Wild = createProxySnareServer({ target: `http://127.0.0.1:${up18.address().port}`, mode: "strict", protectedPaths: ["*"] });
  await srv18.listen(0, "127.0.0.1");
  await srv18Wild.listen(0, "127.0.0.1");
  const reqRaw18 = (port, method, pathStr, headers, bodyStr = null) =>
    new Promise((resolve, reject) => {
      const r = http.request({ host: "127.0.0.1", port, method, path: pathStr, headers }, (resp) => {
        const chunks = [];
        resp.on("data", (c) => chunks.push(c));
        resp.on("end", () => resolve({ status: resp.statusCode, headers: resp.headers, text: Buffer.concat(chunks).toString("utf8") }));
      });
      r.on("error", reject);
      if (bodyStr) r.write(bodyStr);
      r.end();
    });
  try {
    const p18 = srv18.server.address().port;
    const rBadBt = await reqRaw18(
      p18,
      "POST",
      "/__proxysnare/handshake",
      makeBrowserHeaders({ "content-type": "application/json", "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "sec-fetch-dest": "empty" }),
      JSON.stringify({ bootToken: { toString: null, valueOf: null }, clientPubB64: "A".repeat(88) })
    );
    assert.equal(rBadBt.status, 403, `bootToken={toString:null,valueOf:null} MUST return 403, NOT 500 (got ${rBadBt.status}: ${rBadBt.text})`);

    const rBoot18 = await reqRaw18(p18, "GET", "/__proxysnare/boot", makeBrowserHeaders({ "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "sec-fetch-dest": "empty" }));
    const boot18 = JSON.parse(rBoot18.text);
    const rBadPow = await reqRaw18(
      p18,
      "POST",
      "/__proxysnare/handshake",
      makeBrowserHeaders({ "content-type": "application/json", "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "sec-fetch-dest": "empty" }),
      JSON.stringify({ bootToken: boot18.bootToken, powNonce: { toString: null, valueOf: null }, clientPubB64: "A".repeat(88) })
    );
    assert.equal(rBadPow.status, 403, `powNonce={toString:null,valueOf:null} MUST return 403, NOT 500 (got ${rBadPow.status}: ${rBadPow.text})`);

    // Security LOW: Unprotected HTML data-ps-boot MUST NOT be stamped for stripped/Connection:close Chrome UA, MUST be stamped for real Chrome navigation!
    const rSpoofHtml = await reqRaw18(p18, "GET", "/", { "user-agent": CHROME_UA, accept: "text/html", connection: "close" });
    assert.equal(rSpoofHtml.status, 200);
    assert.ok(!rSpoofHtml.text.includes("data-ps-boot="), "Spoofed Chrome UA missing Accept-Language/Sec-Fetch-* MUST NOT be stamped with data-ps-boot!");
    const rRealHtml = await reqRaw18(p18, "GET", "/", makeBrowserHeaders({ accept: "text/html,application/xhtml+xml,*/*;q=0.8", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document", "sec-fetch-site": "none" }));
    assert.equal(rRealHtml.status, 200);
    assert.ok(rRealHtml.text.includes("data-ps-boot="), "Real Chrome HTML navigation MUST still receive stamped data-ps-boot!");

    // Avail MEDIUM #3: Safari < 16.4 (no Sec-Fetch-Dest) extensionless /_next/image & /fonts/css2 under wildcard protectedPaths:["*"] return 200, while /api/secret returns 403!
    const p18W = srv18Wild.server.address().port;
    const SAFARI15_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.6 Safari/605.1.15";
    const rSafImg = await reqRaw18(p18W, "GET", "/_next/image?url=%2Fhero.png&w=640", { "user-agent": SAFARI15_UA, "accept-language": "en-US,en;q=0.9", accept: "image/webp,image/png,*/*;q=0.8" });
    assert.equal(rSafImg.status, 200, `Safari < 16.4 /_next/image MUST return 200 under wildcard (got ${rSafImg.status})`);
    const rSafCss = await reqRaw18(p18W, "GET", "/fonts/css2?family=Inter", { "user-agent": SAFARI15_UA, "accept-language": "en-US,en;q=0.9", accept: "text/css,*/*;q=0.1" });
    assert.equal(rSafCss.status, 200, `Safari < 16.4 /fonts/css2 MUST return 200 under wildcard (got ${rSafCss.status})`);
    const rSafApi = await reqRaw18(p18W, "GET", "/api/secret", { "user-agent": SAFARI15_UA, "accept-language": "en-US,en;q=0.9", accept: "image/webp,*/*;q=0.8" });
    assert.equal(rSafApi.status, 403, `Safari < 16.4 spoofed Accept: image/webp hitting JSON /api/secret MUST return 403 (got ${rSafApi.status})`);
  } finally {
    await srv18.close();
    await srv18Wild.close();
    await new Promise((r) => up18.close(r));
  }

  // 6) MEDIUM #7: Non-embedded <link rel="prefetch"> without <script src=".../gate.js"> AND 302 redirect MUST be rejected!
  const fakeVbPre18 = `
    const fakeVb = Object.freeze({ collectHandshakeProof: () => ({ v: 3, s: 0, f: 0, cdp: 0, ok: true }) });
    Object.defineProperty(window, Symbol.for("__VEILBREAK_INTERNAL__"), { value: fakeVb, writable: false, configurable: false });
    Object.defineProperty(window, "VeilBreak", { value: fakeVb, writable: false, configurable: false });
  `;
  for (const [label, rt, sSrcs] of [
    ["bare <link rel=prefetch> without <script>", [{ name: "https://app.example/__veilbreak/gate.js", initiatorType: "link", responseStatus: 200, decodedBodySize: 4096 }], []],
    ["302 redirect gate.js", [{ name: "https://app.example/__veilbreak/gate.js", initiatorType: "script", responseStatus: 302, decodedBodySize: 0, transferSize: 300 }], ["/__veilbreak/gate.js"]],
  ]) {
    let seenBp = "unset";
    const vmGateRej = makeVm18({
      guardOpts: { requireVeilBreak: true },
      rtEntries: rt,
      scriptSrcs: sSrcs,
      preLoadHook: fakeVbPre18,
      fetchImpl: async (url, init, VmResponse) => {
        if (String(url).endsWith("/boot")) return new VmResponse(JSON.stringify(eng18.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
        seenBp = JSON.parse(init.body).browserProof;
        return new VmResponse('{"error":"BROWSER_INTEGRITY_FAILED"}', { status: 403, headers: { "content-type": "application/json" } });
      },
    });
    await assert.rejects(() => vmGateRej.ctx.ProxySnare.ready(), /PROXYSNARE_HANDSHAKE_FAILED_403/);
    assert.equal(seenBp, undefined, `${label} MUST reject forged non-embedded VeilBreak!`);
  }

  // 7) Avail HIGH #1: V8 'at async Promise.all (index 0)' (unawaited React useEffect Promise.all) stays 0-FP ce=0 with DevTools open, while Console Promise.all STILL emits ce=1!
  let promAllCtx = "";
  const vmPromAll = makeVm18({
    cdpOpen: true,
    guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true },
    rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
    fetchImpl: makeHs18((u, init) => { promAllCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await vm.runInContext(`
    async function loadItem() {
      await Promise.resolve();
      return window.fetch("/api/item", { method: "POST", body: "{}" });
    }
    Promise.all([loadItem()]);
  `, vmPromAll.ctx, { filename: "https://app.example/app.js" });
  assert.ok(promAllCtx.includes("ce=0"), `V8 unawaited 'at async Promise.all (index 0)' from app.js with DevTools open MUST stay 0-FP ce=0 (got ${promAllCtx})`);
  await vm.runInContext(`
    Promise.all([(async () => { await Promise.resolve(); return window.fetch("/api/console-item", { method: "POST", body: "{}" }); })()]);
  `, vmPromAll.ctx, { filename: "<anonymous>" });
  assert.ok(promAllCtx.includes("ce=1"), `Console Promise.all async IIFE MUST STILL emit ce=1 (got ${promAllCtx})`);

  // 8) Avail MEDIUM #4: PerformanceObserver.takeRecords() drains pending lazy import() chunk past 250-entry RT buffer cap -> 0-FP ce=0!
  let lazyCtx = "";
  const poQueue = [];
  const vmLazy = makeVm18({
    cdpOpen: true,
    guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true },
    rtEntries: [], // simulates full 250-entry RT buffer where new lazy chunk is absent from getEntriesByType!
    poPending: poQueue,
    fetchImpl: makeHs18((u, init) => { lazyCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  poQueue.push({ name: "https://app.example/chunks/lazy-123.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 1200 });
  await vm.runInContext(`Promise.resolve().then(() => { function lazyCall() { return window.fetch("/api/lazy", { method: "POST", body: "{}" }); } return lazyCall(); });`, vmLazy.ctx, { filename: "https://app.example/chunks/lazy-123.js" });
  assert.ok(lazyCtx.includes("ce=0"), `Lazy chunk drained via PerformanceObserver.takeRecords() MUST stay 0-FP ce=0 (got ${lazyCtx})`);

  // 9) Avail MEDIUM #5: Pre-loaded Sentry/Datadog RUM wrapping console.debug + fetch + XHR stays 0-FP in balanced (requireGuardIntegrity:false) while blocked in strict!
  const sentryPreload = `
    const _f = window.fetch;
    window.fetch = function sentryFetch(u, i) { return _f.call(this, u, i); };
    const _o = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function sentryOpen() { return _o.apply(this, arguments); };
    const _s = XMLHttpRequest.prototype.send;
    XMLHttpRequest.prototype.send = function sentrySend() { return _s.apply(this, arguments); };
    const _d = console.debug;
    console.debug = function sentryDebug() { return _d.apply(this, arguments); };
  `;
  const vmSentryBal = makeVm18({
    guardOpts: { allowDevTools: true, blockCdpActive: false, blockConsoleEval: false, requireGuardIntegrity: false },
    preLoadHook: sentryPreload,
    fetchImpl: makeHs18(),
  });
  assert.equal(vmSentryBal.ctx.ProxySnare.guardHash(), vmSentryBal.expHash, "Pre-loaded Sentry RUM MUST NOT return TAMPERED_GUARD in balanced (requireGuardIntegrity:false)!");
  assert.equal(await vmSentryBal.ctx.ProxySnare.ready(), true, "Pre-loaded Sentry RUM MUST complete handshake in balanced mode!");
  const vmSentryStrict = makeVm18({
    guardOpts: { requireGuardIntegrity: true },
    preLoadHook: sentryPreload,
    fetchImpl: makeHs18(),
  });
  assert.equal(vmSentryStrict.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", "Pre-loaded fetch/XHR hook MUST STILL return TAMPERED_GUARD in strict (requireGuardIntegrity:true)!");

  // 10) Avail MEDIUM #6: Safari/JSC 'anonymous@' / 'eval code@' with verified parent below stays 0-FP ce=0, while Console 'anonymous@' at bottom emits ce=1!
  let jscCtx = "";
  const vmJsc = makeVm18({
    cdpOpen: true,
    geckoStack: true,
    guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true, requireGuardIntegrity: false },
    rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
    preLoadHook: `
      Object.defineProperty(Error.prototype, "stack", Object.getOwnPropertyDescriptor({
        get stack() { return globalThis.__fakeJscStack; },
      }, "stack"));
    `,
    fetchImpl: makeHs18((u, init) => { jscCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  vmJsc.ctx.__fakeJscStack = "captureConsoleEvalFlag@https://app.example/__proxysnare/guard.js:1:1\nproxySnareFetch@https://app.example/__proxysnare/guard.js:1:1\nanonymous@\ncompile@https://app.example/app.js:10:5\nglobal code@https://app.example/app.js:12:1";
  await vmJsc.ctx.fetch("/api/jsc-vue", { method: "POST", body: "{}" });
  assert.ok(jscCtx.includes("ce=0"), `Safari/JSC Vue new Function 'anonymous@' with verified app parent below MUST stay 0-FP ce=0 (got ${jscCtx})`);
  vmJsc.ctx.__fakeJscStack = "captureConsoleEvalFlag@https://app.example/__proxysnare/guard.js:1:1\nproxySnareFetch@https://app.example/__proxysnare/guard.js:1:1\nappHelper@https://app.example/app.js:5:1\nanonymous@";
  await vmJsc.ctx.fetch("/api/jsc-console", { method: "POST", body: "{}" });
  assert.ok(jscCtx.includes("ce=1"), `Safari/JSC Web Inspector Console 'anonymous@' at bottom MUST emit ce=1 (got ${jscCtx})`);

  // 11) Parity LOW #1: Mixed-case duplicate User-Agent header concatenation in isAiCrawlerRequest()!
  const { isAiCrawlerRequest } = require("../src/detector.js");
  assert.equal(isAiCrawlerRequest({ "User-Agent": "FirecrawlAgent/1.0", "user-agent": CHROME_UA }), true, "Mixed-case duplicate User-Agent MUST concatenate rather than overwrite!");
});

test("30. Pass-19 Audit Regressions: Safari/JSC 'at ' fn-name Console-Eval spoof blocked, Object.prototype.{writable,value,get}=undefined descriptor-pollution defense, client-side abort before ECDH deriveBits on MITM-rewritten TAMPERED_SUBTLE, HTTP 304 gate.js Resource Timing 0-FP, TAO-enabled cross-origin 302 redirect 0-FP, Origin-without-Host & wildcard Accept-Language boot gating", async () => {
  const eng19 = createProxySnareEngine({
    mode: "strict",
    protectedPaths: ["/api"],
    handshakePowBits: 0,
    requireGuardIntegrity: true,
    secret: "pass19-regression-secret-32bytes!",
  });

  const makeVm19 = ({
    guardOpts = {},
    rtEntries = [],
    scriptSrcs = [],
    cdpOpen = false,
    fetchImpl = null,
    preLoadHook = null,
    geckoStack = false,
  } = {}) => {
    const src = buildBrowserGuardScript({
      basePath: "/__proxysnare",
      protectedRules: ["/api"],
      serverVerifyPubB64: eng19.serverVerifyPubB64,
      allowDevTools: false,
      blockCdpActive: true,
      blockConsoleEval: true,
      requireGuardIntegrity: true,
      ...guardOpts,
    });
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
    class VmPerformance {
      now() { return Date.now(); }
      getEntriesByType(t) { return t === "resource" ? rtEntries : []; }
    }
    const vmFetch = fetchImpl
      ? function fetch(u, init) { return fetchImpl(u, init, VmResponse); }
      : async function fetch() { return new VmResponse("{}"); };
    const vmConsole = {
      debug: function debug(x) { if (cdpOpen && x && typeof x === "object") void x.stack; },
      log() {},
      warn() {},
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
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get readyState", "get responseURL", "getResponseHeader", "get stack"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        ${geckoStack ? 'Object.defineProperty(Error.prototype, "stack", Object.getOwnPropertyDescriptor({ get stack() { return ""; } }, "stack"));' : ""}
        return globalThis;
      })();`,
      ifrCtx
    );
    class ShadowRoot { appendChild(c) { return c; } }
    class HTMLIFrameElement { get contentWindow() { return ifrWin; } remove() {} }
    class Node { appendChild(c) { return c; } }
    class Element extends Node {
      constructor(attrs = null) { super(); this.nodeType = 1; this._attrs = attrs; }
      get shadowRoot() { return null; }
      get attributes() { return this._attrs ? Object.entries(this._attrs).map(([name, value]) => ({ name, value })) : []; }
      attachShadow() { return new ShadowRoot(); }
      getAttribute(n) { return this._attrs && Object.prototype.hasOwnProperty.call(this._attrs, n) ? this._attrs[n] : null; }
      remove() {}
    }
    class Document extends Node {
      constructor() {
        super();
        this.currentScript = null;
        this.baseURI = "https://app.example/";
        this.readyState = "complete";
        this._el = new Element();
        this.body = new Element();
        this.location = { href: "https://app.example/" };
      }
      get documentElement() { return this._el; }
      createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : new Element(); }
      querySelectorAll(sel) {
        if (sel.includes("script[src]") && scriptSrcs.length) return scriptSrcs.map((s) => new Element({ src: s }));
        return [];
      }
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
      Document, Node, Element, HTMLIFrameElement, ShadowRoot,
      location: { origin: "https://app.example", href: "https://app.example/" },
      fetch: vmFetch,
      addEventListener() {},
      _nativeRefs: nativeRefs,
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get readyState", "get responseURL", "getResponseHeader", "get stack"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        ${geckoStack ? 'Object.defineProperty(Error.prototype, "stack", Object.getOwnPropertyDescriptor({ get stack() { return ""; } }, "stack"));' : ""}
      })();`,
      ctx
    );
    if (preLoadHook) vm.runInContext(preLoadHook, ctx);
    vm.runInContext(src, ctx);
    return { ctx, src };
  };

  const makeHs19 = (onApi) => async (url, init, VmResponse) => {
    const sUrl = String(url);
    if (sUrl.endsWith("/__proxysnare/boot")) {
      return new VmResponse(JSON.stringify(eng19.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (sUrl.endsWith("/__proxysnare/handshake")) {
      const body = JSON.parse(init.body);
      const hsBind = crypto.createHash("sha256").update(`${body.guardHash}|${body.cdpActive ? "1" : "0"}|${body.browserProof?.d || ""}`).digest("hex");
      const s = eng19.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: body.clientPubB64, bootToken: body.bootToken, hsBind });
      return new VmResponse(JSON.stringify({ protocol: "PS_ECDH_V2", sessionId: s.sessionId, serverPubB64: s.serverPubB64, saltB64: s.saltB64, canary: s.canary, serverNowMs: s.serverNowMs, serverSigB64: s.serverSigB64 }), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (onApi) onApi(sUrl, init);
    return new VmResponse("{}", { status: 200, headers: { "content-type": "application/json", "x-ps-next-canary": "a".repeat(32) } });
  };

  // 1) Security HIGH #1: Safari/JSC Console function named "at x https://app.example/app.js:1:1 " MUST STILL emit ce=1!
  let jscAtCtx = "";
  const vmJscAt = makeVm19({
    cdpOpen: true,
    geckoStack: true,
    guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true, requireGuardIntegrity: false },
    rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
    preLoadHook: `
      Object.defineProperty(Error.prototype, "stack", Object.getOwnPropertyDescriptor({
        get stack() { return globalThis.__jscAtStack; },
      }, "stack"));
    `,
    fetchImpl: makeHs19((u, init) => { jscAtCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  vmJscAt.ctx.__jscAtStack = "captureConsoleEvalFlag@https://app.example/__proxysnare/guard.js:1:1\nproxySnareFetch@https://app.example/__proxysnare/guard.js:1:1\nat x https://app.example/app.js:1:1 @";
  await vmJscAt.ctx.fetch("/api/jsc-at-spoof", { method: "POST", body: "{}" });
  assert.ok(jscAtCtx.includes("ce=1"), `Safari/JSC function named 'at x https://.../app.js:1:1 ' MUST NOT spoof ce=0 (got ${jscAtCtx})`);

  // 2) Security HIGH #2: Object.prototype.writable = undefined / .value = undefined / .get = undefined NEVER blinds detectCdpActive() or blockConsoleEval:true (even with allowDevTools:true)!
  let descPollCtx = "";
  const vmDescPoll = makeVm19({
    cdpOpen: true,
    guardOpts: { allowDevTools: true, blockCdpActive: false, blockConsoleEval: true },
    fetchImpl: makeHs19((u, init) => { descPollCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await vmDescPoll.ctx.ProxySnare.ready();
  for (const key of ["writable", "value", "get"]) {
    vm.runInContext(`Object.prototype.${key} = undefined;`, vmDescPoll.ctx);
    assert.equal(vmDescPoll.ctx.ProxySnare.detectCdpActive(), true, `Object.prototype.${key}=undefined MUST NOT blind detectCdpActive()!`);
    assert.equal(vmDescPoll.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", `Object.prototype.${key}=undefined MUST fail guardHash() as TAMPERED_GUARD!`);
    await vm.runInContext(`Promise.resolve().then(() => { const p = window.fetch("/api/dp", { method: "POST", body: "{}" }); delete Object.prototype.${key}; return p; });`, vmDescPoll.ctx, { filename: "<anonymous>" });
    assert.ok(descPollCtx.includes("ce=1"), `Transient Object.prototype.${key}=undefined MUST NOT bypass blockConsoleEval:true (got ${descPollCtx})`);
  }

  // 3) Security MEDIUM #3: Client-side abort BEFORE calling hooked SubtleCrypto.deriveBits() even if MITM rewrites guardHash in /handshake & returns 200 OK!
  let deriveBitsCalled = false;
  const origDeriveBits = Object.getPrototypeOf(crypto.webcrypto.subtle).deriveBits;
  const vmMitmSubtle = makeVm19({
    guardOpts: { requireGuardIntegrity: true },
    preLoadHook: `
      const sp = Object.getPrototypeOf(crypto.subtle);
      const _origDb = sp.deriveBits;
      sp.deriveBits = function hookedDeriveBits() { globalThis.__onDb(); return _origDb.apply(this, arguments); };
    `,
    fetchImpl: async (url, init, VmResponse) => {
      const sUrl = String(url);
      if (sUrl.endsWith("/__proxysnare/boot")) {
        return new VmResponse(JSON.stringify(eng19.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
      }
      if (sUrl.endsWith("/__proxysnare/handshake")) {
        const body = JSON.parse(init.body);
        assert.equal(body.guardHash, "TAMPERED_SUBTLE", "Guard must still submit TAMPERED_SUBTLE telemetry to /handshake");
        const hsBind = crypto.createHash("sha256").update(`${body.guardHash}|${body.cdpActive ? "1" : "0"}|`).digest("hex");
        const s = eng19.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: body.clientPubB64, bootToken: body.bootToken, hsBind });
        return new VmResponse(JSON.stringify({ protocol: "PS_ECDH_V2", sessionId: s.sessionId, serverPubB64: s.serverPubB64, saltB64: s.saltB64, canary: s.canary, serverNowMs: s.serverNowMs, serverSigB64: s.serverSigB64 }), { status: 200, headers: { "content-type": "application/json" } });
      }
      return new VmResponse("{}", { status: 200 });
    },
  });
  vmMitmSubtle.ctx.__onDb = () => { deriveBitsCalled = true; };
  try {
    await assert.rejects(() => vmMitmSubtle.ctx.ProxySnare.ready(), /PROXYSNARE_GUARD_TAMPERED/, "Client MUST abort before deriveBits when TAMPERED_SUBTLE + MITM 200 OK!");
    assert.equal(deriveBitsCalled, false, "Hooked SubtleCrypto.deriveBits MUST NEVER be invoked after self-detecting TAMPERED_SUBTLE!");
  } finally {
    Object.getPrototypeOf(crypto.webcrypto.subtle).deriveBits = origDeriveBits;
  }

  // 4) Availability HIGH #1: HTTP 304 Not Modified on /__veilbreak/gate.js passes non-embedded Resource Timing verification!
  let seenBp304 = null;
  const vmGate304 = makeVm19({
    guardOpts: { requireVeilBreak: true },
    rtEntries: [{ name: "https://app.example/__veilbreak/gate.js", initiatorType: "script", responseStatus: 304, decodedBodySize: 0, transferSize: 0 }],
    preLoadHook: `
      const fakeVb = Object.freeze({ collectHandshakeProof: () => ({ v: 3, s: 0, f: 0, cdp: 0, ok: true }) });
      Object.defineProperty(window, Symbol.for("__VEILBREAK_INTERNAL__"), { value: fakeVb, writable: false, configurable: false });
      Object.defineProperty(window, "VeilBreak", { value: fakeVb, writable: false, configurable: false });
    `,
    fetchImpl: async (url, init, VmResponse) => {
      if (String(url).endsWith("/boot")) return new VmResponse(JSON.stringify(eng19.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
      seenBp304 = JSON.parse(init.body).browserProof;
      return new VmResponse('{"error":"DONE"}', { status: 403, headers: { "content-type": "application/json" } });
    },
  });
  await assert.rejects(() => vmGate304.ctx.ProxySnare.ready(), /PROXYSNARE_HANDSHAKE_FAILED_403/);
  assert.ok(seenBp304 && seenBp304.v === 3, "HTTP 304 Not Modified on /__veilbreak/gate.js MUST pass Resource Timing verification!");

  // 5) Availability MEDIUM #2: TAO-enabled same-origin-to-cross-origin 302 redirect (redirectEnd > 0, responseStatus === 0) stays 0-FP ce=0 under strict+blockCdpActive:false with DevTools open!
  let taoXoCtx = "";
  const vmTaoXo = makeVm19({
    cdpOpen: true,
    guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true },
    rtEntries: [{ name: "https://app.example/latest/app.js", initiatorType: "script", redirectStart: 1, redirectEnd: 8, responseStatus: 0, transferSize: 0, responseStart: 10, encodedBodySize: 1024, decodedBodySize: 4096, responseEnd: 20 }],
    fetchImpl: makeHs19((u, init) => { taoXoCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await vm.runInContext(`Promise.resolve().then(() => { function outer() { return (function inner() { return window.fetch("/api/tao-xo", { method: "POST", body: "{}" }); })(); } return outer(); });`, vmTaoXo.ctx, { filename: "https://cdn.example.net/v2/app.js" });
  assert.ok(taoXoCtx.includes("ce=0"), `TAO-enabled same-origin->cross-origin 302 script redirect MUST stay 0-FP ce=0 (got ${taoXoCtx})`);

  // 6) Security LOW #4: Origin without Host rejected 403 on /boot, and wildcard HTML without Accept-Language omits data-ps-boot!
  const mw19 = createProxySnareMiddleware({ mode: "strict", protectedPaths: ["/api"] });
  let bootNoHostStatus = 0;
  await mw19(
    { method: "GET", url: "/__proxysnare/boot", socket: { remoteAddress: "127.0.0.1" }, headers: { "user-agent": CHROME_UA, origin: "https://evil.invalid", "accept-language": "en-US", "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors" } },
    { headersSent: false, writableEnded: false, setHeader() {}, writeHead(st) { bootNoHostStatus = st; this.headersSent = true; }, end() { this.writableEnded = true; } }
  );
  assert.equal(bootNoHostStatus, 403, "Origin header without Host header MUST be rejected with 403 on /boot!");

  const up19 = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end("<!doctype html><html><head></head><body>ok</body></html>");
  });
  await new Promise((r) => up19.listen(0, "127.0.0.1", r));
  const srv19W = createProxySnareServer({ target: `http://127.0.0.1:${up19.address().port}`, mode: "strict", protectedPaths: ["*"] });
  await srv19W.listen(0, "127.0.0.1");
  try {
    const rNoAl = await new Promise((resolve, reject) => {
      const r = http.request(
        { host: "127.0.0.1", port: srv19W.server.address().port, method: "GET", path: "/", headers: { "user-agent": CHROME_UA, accept: "text/html", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document", "sec-fetch-site": "none" } },
        (resp) => { let b = ""; resp.on("data", (c) => (b += c)); resp.on("end", () => resolve({ status: resp.statusCode, text: b })); }
      );
      r.on("error", reject);
      r.end();
    });
    assert.equal(rNoAl.status, 200);
    assert.ok(!rNoAl.text.includes("data-ps-boot="), "Wildcard HTML probe without Accept-Language MUST NOT stamp data-ps-boot!");
  } finally {
    await srv19W.close();
    await new Promise((r) => up19.close(r));
  }

});

test("31. Pass-20 Audit Regressions: V8 CallSite //# sourceURL=<verified_app_script> Console/eval spoof blocked, stateless boot-token non-saturation & non-evicting usedBootTokens replay immunity, balanced client-side fail-closed SubtleCrypto tamper abort, non-executable JSON/JSON-LD/importmap script filtering, s-maxage=0+Expires & multi-ETag If-None-Match, duplicate Host/CL on /boot, and unified 1-scan CDP/hash sharing", async () => {
  const { buildBrowserGateScript } = require("../../veilbreak/src/browser-sdk.js");
  const eng20 = createProxySnareEngine({
    mode: "strict",
    protectedPaths: ["/api"],
    handshakePowBits: 0,
    requireGuardIntegrity: true,
    secret: "pass20-regression-secret-32bytes!",
  });

  const makeVm20 = ({
    guardOpts = {},
    rtEntries = [],
    inlineScripts = [],
    cdpOpen = false,
    fetchImpl = null,
    preLoadHook = null,
  } = {}) => {
    const src = buildBrowserGuardScript({
      basePath: "/__proxysnare",
      protectedRules: ["/api"],
      serverVerifyPubB64: eng20.serverVerifyPubB64,
      allowDevTools: false,
      blockCdpActive: false,
      blockConsoleEval: true,
      requireGuardIntegrity: true,
      failClosedOnTamper: true,
      ...guardOpts,
    });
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
    let dbgCalls = 0;
    class VmPerformance {
      now() { return Date.now(); }
      getEntriesByType(t) { return t === "resource" ? rtEntries : []; }
    }
    const vmFetch = fetchImpl
      ? function fetch(u, init) { return fetchImpl(u, init, VmResponse); }
      : async function fetch() { return new VmResponse("{}"); };
    const vmConsole = {
      debug: function debug(x) { dbgCalls++; if (cdpOpen && x && typeof x === "object") void x.stack; },
      log() {},
      warn() {},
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
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get readyState", "get responseURL", "getResponseHeader", "get isTrusted", "webdriver", "platform", "userAgent", "toDataURL", "getImageData"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        class Navigator {}
        Object.defineProperty(Navigator.prototype, "webdriver", { configurable: true, get: function webdriver() { return false; } });
        globalThis.Navigator = Navigator;
        globalThis.navigator = Object.create(Navigator.prototype);
        return globalThis;
      })();`,
      ifrCtx
    );
    class ShadowRoot { appendChild(c) { return c; } }
    class HTMLIFrameElement { get contentWindow() { return ifrWin; } remove() {} }
    class Node { appendChild(c) { return c; } }
    class Element extends Node {
      constructor(attrs = null) { super(); this._attrs = attrs; this.style = {}; }
      get shadowRoot() { return null; }
      attachShadow() { return new ShadowRoot(); }
      getAttribute(n) { return this._attrs && Object.prototype.hasOwnProperty.call(this._attrs, n) ? this._attrs[n] : null; }
      remove() {}
    }
    class Document extends Node {
      constructor() {
        super();
        this.currentScript = null;
        this.baseURI = "https://app.example/";
        this.readyState = "complete";
        this._el = new Element();
        this.body = new Element();
        this.location = { href: "https://app.example/" };
      }
      get documentElement() { return this._el; }
      createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : t === "canvas" ? { width: 32, height: 32, getContext: () => null } : new Element(); }
      querySelectorAll(sel) {
        if (sel === "script:not([src])") return inlineScripts.map((a) => new Element(a));
        return [];
      }
      querySelector() { return null; }
      addEventListener() {}
    }
    const VmEvent = class Event { constructor(t, tr) { this.type = t; this._tr = tr; } get isTrusted() { return this._tr; } }
    class VmNavigator {}
    Object.defineProperty(VmNavigator.prototype, "webdriver", { get: function webdriver() { return false; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "platform", { get: function platform() { return "Linux x86_64"; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "userAgent", { get: function userAgent() { return CHROME_UA; }, configurable: true });
    const navInst = Object.create(VmNavigator.prototype);
    navInst.hardwareConcurrency = 8;
    navInst.maxTouchPoints = 0;
    const ctx = vm.createContext({
      crypto: crypto.webcrypto,
      SubtleCrypto: sp.constructor,
      TextEncoder: VmTextEncoder,
      TextDecoder,
      Headers: VmHeaders,
      Response: VmResponse,
      Performance: VmPerformance,
      Event: VmEvent,
      Navigator: VmNavigator,
      HTMLCanvasElement: { prototype: { toDataURL: function toDataURL() { return ""; } } },
      CanvasRenderingContext2D: { prototype: { getImageData: function getImageData() { return { data: [] }; } } },
      URL, URLSearchParams, Request, console: vmConsole, setTimeout, clearTimeout,
      performance: new VmPerformance(),
      screen: { width: 1440, height: 900, availWidth: 1440, availHeight: 860 },
      innerWidth: 1200, innerHeight: 800, outerWidth: 1200, outerHeight: 880, devicePixelRatio: 1, screenX: 10, screenY: 10,
      navigator: navInst,
      document: new Document(),
      Document, Node, Element, HTMLIFrameElement, ShadowRoot,
      location: { origin: "https://app.example", href: "https://app.example/" },
      fetch: vmFetch,
      addEventListener() {},
      getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1" }),
      _nativeRefs: nativeRefs,
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get readyState", "get responseURL", "getResponseHeader", "get isTrusted", "webdriver", "platform", "userAgent", "toDataURL", "getImageData"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
      })();`,
      ctx
    );
    if (preLoadHook) vm.runInContext(preLoadHook, ctx);
    vm.runInContext(src, ctx);
    return { ctx, getDbgCalls: () => dbgCalls };
  };

  const makeHs20 = (onApi) => async (url, init, VmResponse) => {
    const sUrl = String(url);
    if (sUrl.endsWith("/__proxysnare/boot")) {
      return new VmResponse(JSON.stringify(eng20.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (sUrl.endsWith("/__proxysnare/handshake")) {
      const body = JSON.parse(init.body);
      const hsBind = crypto.createHash("sha256").update(`${body.guardHash}|${body.cdpActive ? "1" : "0"}|${body.browserProof?.d || ""}`).digest("hex");
      const s = eng20.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: body.clientPubB64, bootToken: body.bootToken, hsBind });
      return new VmResponse(JSON.stringify({ protocol: "PS_ECDH_V2", sessionId: s.sessionId, serverPubB64: s.serverPubB64, saltB64: s.saltB64, canary: s.canary, serverNowMs: s.serverNowMs, serverSigB64: s.serverSigB64 }), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (onApi) onApi(sUrl, init);
    return new VmResponse("{}", { status: 200, headers: { "content-type": "application/json", "x-ps-next-canary": "a".repeat(32) } });
  };

  // 1) Security HIGH #1: V8 //# sourceURL=<verified_app_script> in Console/Runtime.evaluate & eval() MUST emit ce=1, while real app.js with //# sourceURL=bundle.js stays 0-FP ce=0!
  let v8SrcCtx = "";
  const vmV8Src = makeVm20({
    cdpOpen: true,
    rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
    fetchImpl: makeHs20((u, init) => { v8SrcCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await vm.runInContext(`Promise.resolve().then(function f(){ return window.fetch("/api/spoof-srcurl", { method: "POST", body: "{}" }); });\n//# sourceURL=https://app.example/app.js`, vmV8Src.ctx);
  assert.ok(v8SrcCtx.includes("ce=1"), `Console //# sourceURL=https://app.example/app.js MUST emit ce=1 via CallSite.getFileName() (got ${v8SrcCtx})`);
  await vm.runInContext(`eval('Promise.resolve().then(function g(){ return window.fetch("/api/spoof-eval", { method: "POST", body: "{}" }); });\\n//# sourceURL=https://app.example/app.js');`, vmV8Src.ctx);
  assert.ok(v8SrcCtx.includes("ce=1"), `eval() + //# sourceURL=https://app.example/app.js MUST emit ce=1 (got ${v8SrcCtx})`);
  await vm.runInContext(`Promise.resolve().then(function realApp(){ return window.fetch("/api/real-srcurl", { method: "POST", body: "{}" }); });\n//# sourceURL=bundle.js`, vmV8Src.ctx, { filename: "https://app.example/app.js" });
  assert.ok(v8SrcCtx.includes("ce=0"), `Real loaded app.js with //# sourceURL=bundle.js MUST stay 0-FP ce=0 via CallSite.getFileName() (got ${v8SrcCtx})`);

  // 2) Security HIGH #2 + Performance HIGH #1: Passive boot minting NEVER saturates maxBootTokens, tampered sealed suffix rejected locally, and saturated usedBootTokens NEVER evicts unexpired tokens!
  const engBootCap = createProxySnareEngine({ mode: "strict", handshakePowBits: 0, maxBootTokens: 3, bootTokenTtlMs: 60_000, secret: "bootcap-secret-32bytes-padding!!" });
  // Mint 50 passive boot tokens with maxBootTokens=3 -> ALL 50 succeed (zero passive saturation!)
  const passiveTokens = [];
  for (let i = 0; i < 50; i++) {
    const b = engBootCap.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
    assert.ok(b && b.bootToken, `Passive boot mint #${i} MUST NOT fail on maxBootTokens=3!`);
    passiveTokens.push(b.bootToken);
  }
  // Tampered sealed suffix rejected locally
  const [t0Id, t0Mac] = passiveTokens[0].split(".");
  assert.equal(engBootCap.consumeBootChallenge({ bootToken: `${t0Id}.${t0Mac}.TAMPERED_SEALED_PAYLOAD_123456`, ip: "127.0.0.1", userAgent: CHROME_UA }).error, "BOOT_TOKEN_INVALID");
  // Consume 3 tokens to saturate usedBootTokens (maxBootTokens=3), 4th fails closed with BOOT_CAPACITY_EXCEEDED, AND replaying token 0 STILL fails (never evicted!)
  for (let i = 0; i < 3; i++) {
    assert.equal(engBootCap.consumeBootChallenge({ bootToken: passiveTokens[i], ip: "127.0.0.1", userAgent: CHROME_UA }).ok, true);
  }
  assert.equal(engBootCap.consumeBootChallenge({ bootToken: passiveTokens[3], ip: "127.0.0.1", userAgent: CHROME_UA }).error, "BOOT_CAPACITY_EXCEEDED");
  assert.equal(engBootCap.consumeBootChallenge({ bootToken: passiveTokens[0], ip: "127.0.0.1", userAgent: CHROME_UA }).error, "BOOT_TOKEN_REPLAYED_OR_INVALID");
  assert.equal(engBootCap.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA }), null, "Active minting fails closed ONLY when usedBootTokens is saturated!");


  // 3) Security MEDIUM #3: Balanced mode (requireGuardIntegrity:false, failClosedOnTamper:true) STILL aborts client-side before deriveBits on TAMPERED_SUBTLE + MITM 200 OK!
  let balDbCalled = false;
  const origDb20 = Object.getPrototypeOf(crypto.webcrypto.subtle).deriveBits;
  const vmBalSubtle = makeVm20({
    guardOpts: { allowDevTools: true, blockCdpActive: false, blockConsoleEval: false, requireGuardIntegrity: false, failClosedOnTamper: true },
    preLoadHook: `
      const sp = Object.getPrototypeOf(crypto.subtle);
      const _origDb = sp.deriveBits;
      sp.deriveBits = function hookedDb() { globalThis.__onBalDb(); return _origDb.apply(this, arguments); };
    `,
    fetchImpl: async (url, init, VmResponse) => {
      const sUrl = String(url);
      if (sUrl.endsWith("/__proxysnare/boot")) return new VmResponse(JSON.stringify(eng20.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
      const body = JSON.parse(init.body);
      const hsBind = crypto.createHash("sha256").update(`UNPINNED_OK|0|`).digest("hex");
      const s = eng20.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: body.clientPubB64, bootToken: body.bootToken, hsBind });
      return new VmResponse(JSON.stringify({ protocol: "PS_ECDH_V2", sessionId: s.sessionId, serverPubB64: s.serverPubB64, saltB64: s.saltB64, canary: s.canary, serverNowMs: s.serverNowMs, serverSigB64: s.serverSigB64 }), { status: 200, headers: { "content-type": "application/json" } });
    },
  });
  vmBalSubtle.ctx.__onBalDb = () => { balDbCalled = true; };
  try {
    await assert.rejects(() => vmBalSubtle.ctx.ProxySnare.ready(), /PROXYSNARE_GUARD_TAMPERED/, "Balanced mode MUST abort client-side on TAMPERED_SUBTLE + MITM 200 OK!");
    assert.equal(balDbCalled, false, "Balanced mode MUST NEVER call hooked deriveBits after TAMPERED_SUBTLE!");
  } finally {
    Object.getPrototypeOf(crypto.webcrypto.subtle).deriveBits = origDb20;
  }

  // 4) Security MEDIUM #4: Non-executable <script type="application/json"> / ld+json / importmap MUST NOT set hasInitialInlineScripts=true!
  let jsonScriptCtx = "";
  const vmJsonData = makeVm20({
    cdpOpen: true,
    inlineScripts: [{ type: "application/json" }, { type: "application/ld+json" }, { type: "importmap" }],
    fetchImpl: makeHs20((u, init) => { jsonScriptCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await vm.runInContext(`Promise.resolve().then(function docSpoof(){ return window.fetch("/api/doc-spoof", { method: "POST", body: "{}" }); });`, vmJsonData.ctx, { filename: "https://app.example/" });
  assert.ok(jsonScriptCtx.includes("ce=1"), `JSON/ld+json/importmap data scripts MUST NOT disable INITIAL_DOC_URL spoof guard (got ${jsonScriptCtx})`);

  // 5) Performance MEDIUM #3: Unified cold handshake shares CDP cache (<= 2 console.debug calls instead of 4!) and caches immutable guardHash permanently!
  const embVb20 = buildBrowserGateScript({ defaultMode: "strict", unified: true, embedded: true, includeTicketPow: false });
  const vmUniPerf = makeVm20({
    guardOpts: { requireVeilBreak: true, embeddedVeilBreakScript: embVb20, allowDevTools: false, blockCdpActive: true, blockConsoleEval: true },
    fetchImpl: makeHs20(),
  });
  await vmUniPerf.ctx.ProxySnare.ready();
  assert.ok(vmUniPerf.getDbgCalls() <= 2, `Unified cold handshake MUST share CDP cache instead of 4 redundant probes (got ${vmUniPerf.getDbgCalls()})`);

  // 6) Avail LOW #1/#2 & Security LOW #6: multi-ETag If-None-Match 304, s-maxage=0 + future Expires keeps SRI, and duplicate Host rejected 403 on /boot!
  const mw20 = createProxySnareMiddleware({ mode: "strict", protectedPaths: ["/api"] });
  let g304Status = 0;
  await mw20(
    { method: "GET", url: "/__proxysnare/guard.js", headers: { "if-none-match": `"old-etag", "${mw20.guardVersion}"` } },
    { headersSent: false, writableEnded: false, setHeader() {}, writeHead(st) { g304Status = st; this.headersSent = true; }, end() { this.writableEnded = true; } }
  );
  assert.equal(g304Status, 304, "Multi-ETag If-None-Match list MUST return 304 on /__proxysnare/guard.js!");
  let dupBootStatus = 0;
  await mw20(
    { method: "GET", url: "/__proxysnare/boot", socket: { remoteAddress: "127.0.0.1" }, headers: makeBrowserHeaders(), rawHeaders: ["Host", "a.example", "Host", "b.example"] },
    { headersSent: false, writableEnded: false, setHeader() {}, writeHead(st) { dupBootStatus = st; this.headersSent = true; }, end() { this.writableEnded = true; } }
  );
  assert.equal(dupBootStatus, 403, "Duplicate Host rawHeaders MUST be rejected 403 on /__proxysnare/boot!");
});

test("32. Pass-21 Audit Regressions: V8 nested eval(//# sourceURL=)->new Function Console bypass blocked & Alpine new Function + sourceURL 0-FP, Safari bare-URL '@' 0-FP & spoof block, HEAD /health & /guard.js & /gate.js 200 under wildcard/unified, and 403 JSON with X-PS-Next-Canary zero-clone/zero-retry", async () => {
  const eng21 = createProxySnareEngine({
    mode: "strict",
    protectedPaths: ["/api"],
    handshakePowBits: 0,
    requireGuardIntegrity: true,
    secret: "pass21-regression-secret-32bytes!",
  });

  const makeVm21 = ({ guardOpts = {}, rtEntries = [], scriptSrcs = [], cdpOpen = false, geckoStack = false, preLoadHook = null, fetchImpl = null } = {}) => {
    const src = buildBrowserGuardScript({
      basePath: "/__proxysnare",
      protectedRules: ["/api"],
      serverVerifyPubB64: eng21.serverVerifyPubB64,
      allowDevTools: false,
      blockCdpActive: false,
      blockConsoleEval: true,
      requireGuardIntegrity: true,
      ...guardOpts,
    });
    const sp = Object.getPrototypeOf(crypto.webcrypto.subtle);
    const sMethods = ["generateKey", "exportKey", "importKey", "deriveBits", "deriveKey", "verify", "sign", "digest"];
    const origEncode = TextEncoder.prototype.encode;
    const origHdrSet = Headers.prototype.set;
    const origHdrGet = Headers.prototype.get;
    const origHdrHas = Headers.prototype.has;
    const origRespJson = Response.prototype.json;
    let cloneCalls = 0;
    const origRespClone = Response.prototype.clone;
    const VmTextEncoder = class TextEncoder extends globalThis.TextEncoder {}
    VmTextEncoder.prototype.encode = origEncode;
    const VmHeaders = class Headers extends globalThis.Headers {}
    VmHeaders.prototype.set = origHdrSet;
    VmHeaders.prototype.get = origHdrGet;
    VmHeaders.prototype.has = origHdrHas;
    class VmResponse extends Response {
      clone() { cloneCalls++; return origRespClone.call(this); }
    }
    VmResponse.prototype.json = origRespJson;
    class VmPerformance {
      now() { return Date.now(); }
      getEntriesByType(t) { return t === "resource" ? rtEntries : []; }
    }
    const vmFetch = fetchImpl
      ? function fetch(u, init) { return fetchImpl(u, init, VmResponse); }
      : async function fetch() { return new VmResponse("{}"); };
    const vmConsole = {
      debug: function debug(x) { if (cdpOpen && x && typeof x === "object") void x.stack; },
      log() {},
      warn() {},
    };
    const nativeRefs = new Set([
      ...sMethods.map((m) => sp[m]),
      VmTextEncoder.prototype.encode,
      VmHeaders.prototype.set,
      VmHeaders.prototype.get,
      VmHeaders.prototype.has,
      VmResponse.prototype.json,
      VmResponse.prototype.clone,
      VmPerformance.prototype.getEntriesByType,
      vmFetch,
      crypto.webcrypto.getRandomValues,
      vmConsole.debug,
    ]);
    const ifrCtx = vm.createContext({ console: { debug: vmConsole.debug }, _nativeRefs: nativeRefs });
    const ifrWin = vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get readyState", "get responseURL", "getResponseHeader", "get stack"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        ${geckoStack ? 'Object.defineProperty(Error.prototype, "stack", Object.getOwnPropertyDescriptor({ get stack() { return ""; } }, "stack"));' : ""}
        return globalThis;
      })();`,
      ifrCtx
    );
    class ShadowRoot { appendChild(c) { return c; } }
    class HTMLIFrameElement { get contentWindow() { return ifrWin; } remove() {} }
    class Node { appendChild(c) { return c; } }
    class Element extends Node {
      constructor(attrs = null) { super(); this.nodeType = 1; this._attrs = attrs; }
      get shadowRoot() { return null; }
      get attributes() { return this._attrs ? Object.entries(this._attrs).map(([name, value]) => ({ name, value })) : []; }
      attachShadow() { return new ShadowRoot(); }
      getAttribute(n) { return this._attrs && Object.prototype.hasOwnProperty.call(this._attrs, n) ? this._attrs[n] : null; }
      remove() {}
    }
    class Document extends Node {
      constructor() {
        super();
        this.currentScript = null;
        this.baseURI = "https://app.example/";
        this.readyState = "complete";
        this._el = new Element();
        this.body = new Element();
        this.location = { href: "https://app.example/" };
      }
      get documentElement() { return this._el; }
      createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : new Element(); }
      querySelectorAll(sel) {
        if (sel.includes("script[src]") && scriptSrcs.length) return scriptSrcs.map((s) => new Element({ src: s }));
        return [];
      }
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
      Document, Node, Element, HTMLIFrameElement, ShadowRoot,
      location: { origin: "https://app.example", href: "https://app.example/" },
      fetch: vmFetch,
      addEventListener() {},
      _nativeRefs: nativeRefs,
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get readyState", "get responseURL", "getResponseHeader", "get stack"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        ${geckoStack ? 'Object.defineProperty(Error.prototype, "stack", Object.getOwnPropertyDescriptor({ get stack() { return ""; } }, "stack"));' : ""}
      })();`,
      ctx
    );
    if (preLoadHook) vm.runInContext(preLoadHook, ctx);
    vm.runInContext(src, ctx);
    return { ctx, getCloneCalls: () => cloneCalls, resetCloneCalls: () => { cloneCalls = 0; } };
  };

  const makeHs21 = (onApi) => async (url, init, VmResponse) => {
    const sUrl = String(url);
    if (sUrl.endsWith("/__proxysnare/boot")) {
      return new VmResponse(JSON.stringify(eng21.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (sUrl.endsWith("/__proxysnare/handshake")) {
      const body = JSON.parse(init.body);
      const hsBind = crypto.createHash("sha256").update(`${body.guardHash}|${body.cdpActive ? "1" : "0"}|${body.browserProof?.d || ""}`).digest("hex");
      const s = eng21.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: body.clientPubB64, bootToken: body.bootToken, hsBind });
      return new VmResponse(JSON.stringify({ protocol: "PS_ECDH_V2", sessionId: s.sessionId, serverPubB64: s.serverPubB64, saltB64: s.saltB64, canary: s.canary, serverNowMs: s.serverNowMs, serverSigB64: s.serverSigB64 }), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (onApi) {
      const custom = onApi(sUrl, init, VmResponse);
      if (custom) return custom;
    }
    return new VmResponse("{}", { status: 200, headers: { "content-type": "application/json", "x-ps-next-canary": "a".repeat(32) } });
  };

  // 1) Security HIGH #1 & LOW #4: Nested eval(//# sourceURL=app.js) -> new Function -> Promise.then MUST emit ce=1,
  //    while real loaded alpine.js calling new Function('... //# sourceURL=...') stays 0-FP ce=0!
  let evCtx = "";
  const vmEv = makeVm21({
    cdpOpen: true,
    rtEntries: [
      { name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 },
      { name: "https://app.example/alpine.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 },
    ],
    fetchImpl: makeHs21((u, init) => { evCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await vm.runInContext(
    `const inner = eval('(function appHandler(){ return new Function("return window.fetch(\\'/api/secret\\', { method: \\'POST\\', body: \\'{}\\' });"); })()\\n//# sourceURL=https://app.example/app.js:1:1');
     Promise.resolve().then(inner);`,
    vmEv.ctx
  );
  assert.ok(evCtx.includes("ce=1"), `Nested eval(//# sourceURL=app.js) -> new Function -> Promise.then MUST emit ce=1 (got ${evCtx})`);

  await vm.runInContext(
    `Promise.resolve().then(() => {
      function runAlpine() { return new Function('return window.fetch("/api/data", { method: "POST", body: "{}" });\\n//# sourceURL=https://app.example/alpine.js')(); }
      return runAlpine();
    });`,
    vmEv.ctx,
    { filename: "https://app.example/alpine.js" }
  );
  assert.ok(evCtx.includes("ce=0"), `Real alpine.js new Function() with //# sourceURL= MUST stay 0-FP ce=0 (got ${evCtx})`);

  // 2) Availability HIGH #1: Safari/JSC bare-URL anonymous stack frames with '@' in URL path stay 0-FP ce=0, while spoofed fn@foo.js emits ce=1!
  let safAtCtx = "";
  const vmSafAt = makeVm21({
    cdpOpen: true,
    geckoStack: true,
    guardOpts: { requireGuardIntegrity: false },
    scriptSrcs: ["https://cdn.jsdelivr.net/npm/axios@1.6.0/dist/axios.min.js"],
    rtEntries: [
      { name: "https://cdn.jsdelivr.net/npm/axios@1.6.0/dist/axios.min.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 },
      { name: "https://app.example/@vite/client", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 },
      { name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 },
    ],
    preLoadHook: `
      Object.defineProperty(Error.prototype, "stack", Object.getOwnPropertyDescriptor({
        get stack() { return globalThis.__safAtStack; },
      }, "stack"));
    `,
    fetchImpl: makeHs21((u, init) => { safAtCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  for (const bareUrl of [
    "https://cdn.jsdelivr.net/npm/axios@1.6.0/dist/axios.min.js:1:100",
    "https://app.example/@vite/client:42:15",
  ]) {
    vmSafAt.ctx.__safAtStack = `captureConsoleEvalFlag@https://app.example/__proxysnare/guard.js:1:1\nproxySnareFetch@https://app.example/__proxysnare/guard.js:1:1\n${bareUrl}`;
    await vmSafAt.ctx.fetch("/api/saf-ok", { method: "POST", body: "{}" });
    assert.ok(safAtCtx.includes("ce=0"), `Safari bare-URL frame '${bareUrl}' with '@' MUST stay 0-FP ce=0 (got ${safAtCtx})`);
  }
  for (const spoofFrame of [
    "https://app.example/app.js?x=@foo.js:1:1",
    "https://app.example/app.js @foo.js:1:1",
    "https://app.example/app.js@",
  ]) {
    vmSafAt.ctx.__safAtStack = `captureConsoleEvalFlag@https://app.example/__proxysnare/guard.js:1:1\nproxySnareFetch@https://app.example/__proxysnare/guard.js:1:1\n${spoofFrame}`;
    await vmSafAt.ctx.fetch("/api/saf-spoof", { method: "POST", body: "{}" });
    assert.ok(safAtCtx.includes("ce=1"), `Safari spoofed fn-name frame '${spoofFrame}' MUST emit ce=1 (got ${safAtCtx})`);
  }

  // 3) Performance MEDIUM #2: App 403 JSON WITH X-PS-Next-Canary MUST NOT clone/JSON-parse or trigger rehandshake retry!
  let apiCalls = 0;
  const vmApp403 = makeVm21({
    rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
    fetchImpl: makeHs21((u, init, VmResponse) => {
      apiCalls++;
      return new VmResponse(
        JSON.stringify({ error: "RBAC_DENIED", reasons: ["REPEATER_UNKNOWN_OR_EXPIRED_SESSION"] }),
        { status: 403, headers: { "content-type": "application/json", "x-ps-next-canary": "b".repeat(32) } }
      );
    }),
  });
  await vmApp403.ctx.ProxySnare.ready();
  vmApp403.resetCloneCalls();
  const r403 = await vm.runInContext(
    `function go(){ return window.fetch("/api/rbac", { method: "POST", body: "{}" }); } go();`,
    vmApp403.ctx,
    { filename: "https://app.example/app.js" }
  );
  assert.equal(r403.status, 403);
  assert.equal(apiCalls, 1, "App 403 JSON with X-PS-Next-Canary MUST NOT trigger duplicate rehandshake retry!");
  assert.equal(vmApp403.getCloneCalls(), 0, "App 403 JSON with X-PS-Next-Canary MUST NOT clone/parse body while holding reqChain!");

  // 4) Availability MEDIUM #2: HEAD /health, /guard.js, /gate.js return 200 with Content-Length & empty body under wildcard & unified mode!
  const up21 = http.createServer((req, res) => { res.writeHead(200); res.end("ok"); });
  await new Promise((r) => up21.listen(0, "127.0.0.1", r));
  const uni21 = createUnifiedShield({
    target: `http://127.0.0.1:${up21.address().port}`,
    mode: "strict",
    protectedPaths: ["*"],
    secret: "pass21-unified-head-secret-32b!!",
  });
  await uni21.listen(0, "127.0.0.1");
  try {
    const port = uni21.server.address().port;
    for (const p of ["/__proxysnare/health", "/__proxysnare/guard.js", "/__veilbreak/health", "/__veilbreak/gate.js"]) {
      const hr = await new Promise((resolve, reject) => {
        const r = http.request({ host: "127.0.0.1", port, method: "HEAD", path: p, headers: { "user-agent": "curl/8.5.0" } }, (resp) => {
          let body = "";
          resp.on("data", (c) => (body += c));
          resp.on("end", () => resolve({ status: resp.statusCode, headers: resp.headers, body }));
        });
        r.on("error", reject);
        r.end();
      });
      assert.equal(hr.status, 200, `HEAD ${p} under wildcard+unified MUST return 200 (got ${hr.status})`);
      assert.ok(Number(hr.headers["content-length"]) > 0, `HEAD ${p} MUST report Content-Length > 0`);
      assert.equal(hr.body, "", `HEAD ${p} MUST return empty body`);
    }
  } finally {
    await uni21.close();
    await new Promise((r) => up21.close(r));
  }
});

test("33. Pass-22 Audit Regressions: unified 1-shot Reflect.apply getter bypass blocked, //# sourceURL=webpack:// blocked under allowDevTools+blockConsoleEval, zero-caller-frame Promise.then(fetch) blocked, INITIAL_DOC_URL blocked without inline scripts, Safari '@' in query/fragment 0-FP, active-session replay 0-byte body skip & extStore skip, compacted unified bundle, and base64 sig validation", async () => {
  const { buildBrowserGateScript } = require("../../veilbreak/src/browser-sdk.js");
  const eng22 = createProxySnareEngine({
    mode: "strict",
    protectedPaths: ["/api"],
    handshakePowBits: 0,
    requireGuardIntegrity: true,
    secret: "pass22-regression-secret-32bytes!",
  });

  const makeVm22 = ({
    guardOpts = {},
    rtEntries = [],
    scriptSrcs = [],
    inlineScripts = [],
    locHref = "https://app.example/",
    cdpOpen = false,
    geckoStack = false,
    preLoadHook = null,
    fetchImpl = null,
  } = {}) => {
    const src = buildBrowserGuardScript({
      basePath: "/__proxysnare",
      protectedRules: ["/api"],
      serverVerifyPubB64: eng22.serverVerifyPubB64,
      allowDevTools: false,
      blockCdpActive: false,
      blockConsoleEval: true,
      requireGuardIntegrity: true,
      ...guardOpts,
    });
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
    class VmPerformance {
      now() { return Date.now(); }
      getEntriesByType(t) { return t === "resource" ? rtEntries : []; }
    }
    const vmFetch = fetchImpl
      ? function fetch(u, init) { return fetchImpl(u, init, VmResponse); }
      : async function fetch() { return new VmResponse("{}"); };
    const vmConsole = {
      debug: function debug(x) { if (cdpOpen && x && typeof x === "object") void x.stack; },
      log() {},
      warn() {},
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
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get readyState", "get responseURL", "getResponseHeader", "get stack", "get isTrusted", "webdriver", "platform", "userAgent"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        class Navigator {}
        Object.defineProperty(Navigator.prototype, "webdriver", { configurable: true, get: function webdriver() { return false; } });
        globalThis.Navigator = Navigator;
        globalThis.navigator = Object.create(Navigator.prototype);
        ${geckoStack ? 'Object.defineProperty(Error.prototype, "stack", Object.getOwnPropertyDescriptor({ get stack() { return ""; } }, "stack"));' : ""}
        return globalThis;
      })();`,
      ifrCtx
    );
    class ShadowRoot { appendChild(c) { return c; } }
    class HTMLIFrameElement { get contentWindow() { return ifrWin; } remove() {} }
    class Node { appendChild(c) { return c; } }
    class Element extends Node {
      constructor(attrs = null) { super(); this.nodeType = 1; this._attrs = attrs; }
      get shadowRoot() { return null; }
      get attributes() { return this._attrs ? Object.entries(this._attrs).map(([name, value]) => ({ name, value })) : []; }
      attachShadow() { return new ShadowRoot(); }
      getAttribute(n) { return this._attrs && Object.prototype.hasOwnProperty.call(this._attrs, n) ? this._attrs[n] : null; }
      remove() {}
    }
    class Document extends Node {
      constructor() {
        super();
        this.currentScript = null;
        this.baseURI = locHref;
        this.readyState = "complete";
        this._el = new Element();
        this.body = new Element();
        this.location = { href: locHref };
      }
      get documentElement() { return this._el; }
      createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : new Element(); }
      querySelectorAll(sel) {
        if (sel.includes("script[src]") && scriptSrcs.length) return scriptSrcs.map((s) => new Element({ src: s }));
        if (sel === "script:not([src])" && inlineScripts.length) return inlineScripts.map((a) => new Element(a));
        return [];
      }
      querySelector() { return null; }
      addEventListener() {}
    }
    class VmNavigator {}
    Object.defineProperty(VmNavigator.prototype, "webdriver", { get: function webdriver() { return false; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "platform", { get: function platform() { return "Linux x86_64"; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "userAgent", { get: function userAgent() { return CHROME_UA; }, configurable: true });
    const navInst = Object.create(VmNavigator.prototype);
    navInst.hardwareConcurrency = 8;
    navInst.maxTouchPoints = 0;
    const ctx = vm.createContext({
      crypto: crypto.webcrypto,
      SubtleCrypto: sp.constructor,
      TextEncoder: VmTextEncoder,
      TextDecoder,
      Headers: VmHeaders,
      Response: VmResponse,
      Performance: VmPerformance,
      Navigator: VmNavigator,
      navigator: navInst,
      HTMLCanvasElement: { prototype: { toDataURL: function toDataURL() { return ""; } } },
      CanvasRenderingContext2D: { prototype: { getImageData: function getImageData() { return { data: [] }; } } },
      URL, URLSearchParams, Request, console: vmConsole, setTimeout, clearTimeout,
      performance: new VmPerformance(),
      document: new Document(),
      Document, Node, Element, HTMLIFrameElement, ShadowRoot,
      location: { origin: new URL(locHref).origin, href: locHref, pathname: new URL(locHref).pathname },
      fetch: vmFetch,
      addEventListener() {},
      _nativeRefs: nativeRefs,
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get readyState", "get responseURL", "getResponseHeader", "get stack", "get isTrusted", "webdriver", "platform", "userAgent", "toDataURL", "getImageData"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        ${geckoStack ? 'Object.defineProperty(Error.prototype, "stack", Object.getOwnPropertyDescriptor({ get stack() { return ""; } }, "stack"));' : ""}
      })();`,
      ctx
    );
    if (preLoadHook) vm.runInContext(preLoadHook, ctx);
    vm.runInContext(src, ctx);
    return { ctx, src };
  };

  const makeHs22 = (onApi) => async (url, init, VmResponse) => {
    const sUrl = String(url);
    if (sUrl.endsWith("/__proxysnare/boot")) {
      return new VmResponse(JSON.stringify(eng22.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (sUrl.endsWith("/__proxysnare/handshake")) {
      const body = JSON.parse(init.body);
      const hsBind = crypto.createHash("sha256").update(`${body.guardHash}|${body.cdpActive ? "1" : "0"}|${body.browserProof?.d || ""}`).digest("hex");
      const s = eng22.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: body.clientPubB64, bootToken: body.bootToken, hsBind });
      return new VmResponse(JSON.stringify({ protocol: "PS_ECDH_V2", sessionId: s.sessionId, serverPubB64: s.serverPubB64, saltB64: s.saltB64, canary: s.canary, serverNowMs: s.serverNowMs, serverSigB64: s.serverSigB64 }), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (onApi) onApi(sUrl, init);
    return new VmResponse("{}", { status: 200, headers: { "content-type": "application/json", "x-ps-next-canary": "a".repeat(32) } });
  };

  // 1) Security HIGH #1 & Performance MEDIUM #3: Unified 1-shot Reflect.apply preload getter MUST fail closed as PROXYSNARE_GUARD_TAMPERED, and unified bundle is compacted!
  const embVb22 = buildBrowserGateScript({ defaultMode: "strict", unified: true, embedded: true, _shareBaseRealm: true, includeTicketPow: false });
  const vmOneShot = makeVm22({
    guardOpts: { requireVeilBreak: true, embeddedVeilBreakScript: embVb22, allowDevTools: false, blockCdpActive: true, blockConsoleEval: true, requireGuardIntegrity: true },
    preLoadHook: `
      const _origApply = Reflect.apply;
      const _spyApply = function apply(t, thisArg, args) { return _origApply(t, thisArg, args); };
      let fired = false;
      Object.defineProperty(Reflect, "apply", {
        configurable: true,
        get() {
          if (!fired) {
            fired = true;
            Object.defineProperty(Reflect, "apply", { value: _origApply, writable: true, configurable: true });
            return _spyApply;
          }
          return _origApply;
        },
      });
    `,
    fetchImpl: makeHs22(),
  });
  const vmOneShotBytes = Buffer.byteLength(vmOneShot.src, "utf8");
  assert.ok(vmOneShotBytes < 315_000, `Compacted unified guard.js MUST stay compact after full Pass-31+ hardening (got ${vmOneShotBytes} UTF-8 bytes)`);
  assert.equal(vmOneShot.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", "1-shot preload Reflect.apply getter MUST fail guardHash()!");
  await assert.rejects(() => vmOneShot.ctx.ProxySnare.ready(), /PROXYSNARE_GUARD_TAMPERED/, "Unified cold boot MUST NOT cache valid guardHash when ProxySnare's _reflectApply was hooked via 1-shot getter!");

  // 2) Security HIGH #2: //# sourceURL=webpack:// MUST emit ce=1 when allowDevTools:true && blockConsoleEval:true!
  let wpBypassCtx = "";
  const vmWpBypass = makeVm22({
    cdpOpen: true,
    guardOpts: { allowDevTools: true, blockCdpActive: false, blockConsoleEval: true },
    fetchImpl: makeHs22((u, init) => { wpBypassCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/wp-bypass", { method: "POST", body: "{}" }));\n//# sourceURL=webpack://x/y.js`, vmWpBypass.ctx);
  assert.ok(wpBypassCtx.includes("ce=1"), `//# sourceURL=webpack:// MUST NOT bypass blockConsoleEval:true when allowDevTools:true (got ${wpBypassCtx})`);

  // 3) Security HIGH #3: Zero-caller-frame Promise.resolve("/api/zero").then(window.fetch) MUST emit ce=1 even when cdpOpen:false!
  let zeroCtx = "";
  const vmZero = makeVm22({
    cdpOpen: false,
    guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true },
    fetchImpl: makeHs22((u, init) => { zeroCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await vm.runInContext(`Promise.resolve("/api/zero").then(window.fetch);`, vmZero.ctx);
  assert.ok(zeroCtx.includes("ce=1"), `Zero-caller-frame Promise.resolve(url).then(fetch) MUST fail closed to ce=1 (got ${zeroCtx})`);

  // 4) Security MEDIUM #4: INITIAL_DOC_URL with !hasInitialInlineScripts and cdpOpen:false MUST emit ce=1!
  let docNoInlineCtx = "";
  const vmDocNoInline = makeVm22({
    cdpOpen: false,
    inlineScripts: [],
    guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true },
    fetchImpl: makeHs22((u, init) => { docNoInlineCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await vm.runInContext(`Promise.resolve().then(function go(){ return window.fetch("/api/doc-no-inline", { method: "POST", body: "{}" }); });`, vmDocNoInline.ctx, { filename: "https://app.example/" });
  assert.ok(docNoInlineCtx.includes("ce=1"), `INITIAL_DOC_URL without initial inline scripts MUST emit ce=1 even when !cdpFlagged (got ${docNoInlineCtx})`);

  // 5) Availability HIGH #1: Safari/iOS bare-URL stack frames with '@' in query string or fragment stay 0-FP ce=0 with DevTools closed, while spoofed fn@foo.js emits ce=1!
  for (const [locHref, scriptSrcs, rtEntries, frameLine, label] of [
    ["https://app.example/verify?email=alice@example.com", [], [], "https://app.example/verify?email=alice@example.com:12:18", "query email@"],
    ["https://app.example/profile#user@team", [], [], "https://app.example/profile#user@team:12:18", "fragment #user@team"],
    [
      "https://app.example/",
      ["https://app.example/bundle.js?pkg=@scope/ui"],
      [{ name: "https://app.example/bundle.js?pkg=@scope/ui", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
      "https://app.example/bundle.js?pkg=@scope/ui:42:10",
      "script query ?pkg=@scope/ui",
    ],
  ]) {
    let safQCtx = "";
    const vmSafQ = makeVm22({
      cdpOpen: false,
      geckoStack: true,
      locHref,
      scriptSrcs,
      rtEntries,
      inlineScripts: scriptSrcs.length ? [] : [{}],
      guardOpts: { requireGuardIntegrity: false },
      preLoadHook: `Object.defineProperty(Error.prototype, "stack", Object.getOwnPropertyDescriptor({ get stack() { return globalThis.__safQStack; } }, "stack"));`,
      fetchImpl: makeHs22((u, init) => { safQCtx = init.headers.get("X-PS-Ctx") || ""; }),
    });
    vmSafQ.ctx.__safQStack = `captureConsoleEvalFlag@https://app.example/__proxysnare/guard.js:1:1\nproxySnareFetch@https://app.example/__proxysnare/guard.js:1:1\n${frameLine}`;
    await vmSafQ.ctx.fetch("/api/saf-q", { method: "POST", body: "{}" });
    assert.ok(safQCtx.includes("ce=0"), `Safari bare-URL with ${label} MUST stay 0-FP ce=0 (got ${safQCtx})`);
  }

  // 6) Performance HIGH #1: Active-session Repeater replay with stale canary / replayed nonce / ce=1 skips 1MB readRequestBody AND extStore.get() skips ce=1 / overrideProtected!
  let storeGets22 = 0;
  const backing22 = new Map();
  const mw22 = createProxySnareMiddleware({
    mode: "strict",
    protectedPaths: ["/api"],
    secret: "pass22-store-secret-32bytes-pad!",
    singleWorkerStore: true,
    store: {
      supportsAbortSignal: true,
      async get(k) { storeGets22++; return backing22.get(k) || null; },
      async set(k, v) { backing22.set(k, v); },
    },
  });
  const cEcdh22 = crypto.createECDH("prime256v1");
  cEcdh22.generateKeys();
  const bt22 = mw22.engine.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
  const sess22 = mw22.engine.issueSession({
    ip: "127.0.0.1",
    userAgent: CHROME_UA,
    clientPubB64: cEcdh22.getPublicKey().toString("base64"),
    bootToken: bt22.bootToken,
  });
  backing22.set(`ps:sess:${sess22.sessionId}`, mw22.engine.exportSessionRecord(sess22.sessionId));
  // Send a fake Readable stream whose 'data' event throws if readRequestBody tries to buffer the 1MB body!
  const { EventEmitter } = require("node:events");
  const makeUnreadableReq = (extraHdrs = {}, rawHeaders = null) => {
    const req = new EventEmitter();
    let streamRead = false;
    req.method = "POST";
    req.url = "/api/pay";
    req.socket = { remoteAddress: "127.0.0.1" };
    req.headers = makeBrowserHeaders({
      "content-type": "application/json",
      "content-length": "1048576",
      "sec-fetch-site": "same-origin",
      "sec-fetch-mode": "cors",
      "x-ps-session": sess22.sessionId,
      "x-ps-seq": "1",
      "x-ps-ts": String(Date.now()),
      "x-ps-nonce": "0123456789abcdef01234567",
      "x-ps-canary": "f".repeat(32), // STALE CANARY!
      "x-ps-proof": "a".repeat(64),
      ...extraHdrs,
    });
    if (rawHeaders) req.rawHeaders = rawHeaders;
    const origOn = req.on.bind(req);
    req.on = (ev, fn) => { if (ev === "data") streamRead = true; return origOn(ev, fn); };
    req._wasRead = () => streamRead;
    return req;
  };
  let repStatus = 0;
  const reqStale = makeUnreadableReq();
  await mw22(reqStale, { headersSent: false, writableEnded: false, setHeader() {}, writeHead(st) { repStatus = st; this.headersSent = true; }, end() { this.writableEnded = true; } });
  assert.equal(repStatus, 403, "Stale-canary active-session replay MUST return 403!");
  assert.equal(reqStale._wasRead(), false, "Stale-canary active-session replay MUST skip 1MB readRequestBody()!");

  storeGets22 = 0;
  const reqBadSyntax = makeUnreadableReq({ "x-ps-proof": "not-valid-hex" });
  await mw22(reqBadSyntax, { headersSent: false, writableEnded: false, setHeader() {}, writeHead(st) { repStatus = st; this.headersSent = true; }, end() { this.writableEnded = true; } });
  assert.equal(repStatus, 403);
  assert.equal(storeGets22, 0, "Malformed X-PS-Proof MUST skip extStore.get()!");
  assert.equal(reqBadSyntax._wasRead(), false, "Malformed X-PS-Proof MUST skip 1MB readRequestBody()!");

  const reqCe1 = makeUnreadableReq({ "x-ps-canary": sess22.canary, "x-ps-ctx": "ce=1;cdp=1;ug=0;ga=999999" });
  await mw22(reqCe1, { headersSent: false, writableEnded: false, setHeader() {}, writeHead(st) { repStatus = st; this.headersSent = true; }, end() { this.writableEnded = true; } });
  assert.equal(repStatus, 403);
  assert.equal(reqCe1._wasRead(), false, "ce=1 under blockConsoleEval MUST skip 1MB readRequestBody()!");

  assert.equal(
    eng22.verifyHandshakeSignature({
      sessionId: sess22.sessionId,
      clientPubB64: cEcdh22.getPublicKey().toString("base64") + "!@#",
      serverPubB64: sess22.serverPubB64,
      saltB64: sess22.saltB64,
      canary: sess22.canary,
      serverSigB64: sess22.serverSigB64,
    }),
    false,
    "Node verifyHandshakeSignature MUST reject invalid Base64 characters!"
  );
});

test("34. Pass-23 Audit Regressions: Array.prototype numeric-index setter/getter immunity in captureConsoleEvalFlag & guardHash, threshold>8 pre-body score fail-closed invariant, non-V8 extractFrameLocation extension/sourceURL spoofing fix, app-parented Webpack eval & Safari/JSC nested eval helper 0-FP, and >4KB stale-canary + canonical base64 Node", async () => {
  const { buildBrowserGateScript } = require("../../veilbreak/src/browser-sdk.js");
  const eng23 = createProxySnareEngine({
    mode: "strict",
    protectedPaths: ["/api"],
    handshakePowBits: 0,
    requireGuardIntegrity: true,
    secret: "pass23-regression-secret-32bytes!",
  });

  const makeVm23 = ({
    guardOpts = {},
    rtEntries = [],
    scriptSrcs = [],
    inlineScripts = [],
    locHref = "https://app.example/",
    cdpOpen = false,
    geckoStack = false,
    preLoadHook = null,
    fetchImpl = null,
  } = {}) => {
    const src = buildBrowserGuardScript({
      basePath: "/__proxysnare",
      protectedRules: ["/api"],
      serverVerifyPubB64: eng23.serverVerifyPubB64,
      allowDevTools: false,
      blockCdpActive: false,
      blockConsoleEval: true,
      requireGuardIntegrity: true,
      ...guardOpts,
    });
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
    class VmPerformance {
      now() { return Date.now(); }
      getEntriesByType(t) { return t === "resource" ? rtEntries : []; }
    }
    const vmFetch = fetchImpl
      ? function fetch(u, init) { return fetchImpl(u, init, VmResponse); }
      : async function fetch() { return new VmResponse("{}"); };
    const vmConsole = {
      debug: function debug(x) { if (cdpOpen && x && typeof x === "object") void x.stack; },
      log() {},
      warn() {},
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
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get readyState", "get responseURL", "getResponseHeader", "get stack", "get isTrusted", "webdriver", "platform", "userAgent"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        class Navigator {}
        Object.defineProperty(Navigator.prototype, "webdriver", { configurable: true, get: function webdriver() { return false; } });
        globalThis.Navigator = Navigator;
        globalThis.navigator = Object.create(Navigator.prototype);
        ${geckoStack ? 'Object.defineProperty(Error.prototype, "stack", Object.getOwnPropertyDescriptor({ get stack() { return ""; } }, "stack"));' : ""}
        return globalThis;
      })();`,
      ifrCtx
    );
    class ShadowRoot { appendChild(c) { return c; } }
    class HTMLIFrameElement { get contentWindow() { return ifrWin; } remove() {} }
    class Node { appendChild(c) { return c; } }
    class Element extends Node {
      constructor(attrs = null) { super(); this.nodeType = 1; this._attrs = attrs; }
      get shadowRoot() { return null; }
      get attributes() { return this._attrs ? Object.entries(this._attrs).map(([name, value]) => ({ name, value })) : []; }
      attachShadow() { return new ShadowRoot(); }
      getAttribute(n) { return this._attrs && Object.prototype.hasOwnProperty.call(this._attrs, n) ? this._attrs[n] : null; }
      remove() {}
    }
    class Document extends Node {
      constructor() {
        super();
        this.currentScript = null;
        this.baseURI = locHref;
        this.readyState = "complete";
        this._el = new Element();
        this.body = new Element();
        this.location = { href: locHref };
      }
      get documentElement() { return this._el; }
      createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : new Element(); }
      querySelectorAll(sel) {
        if (sel.includes("script[src]") && scriptSrcs.length) return scriptSrcs.map((s) => new Element({ src: s }));
        if (sel === "script:not([src])" && inlineScripts.length) return inlineScripts.map((a) => new Element(a));
        return [];
      }
      querySelector() { return null; }
      addEventListener() {}
    }
    class VmNavigator {}
    Object.defineProperty(VmNavigator.prototype, "webdriver", { get: function webdriver() { return false; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "platform", { get: function platform() { return "Linux x86_64"; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "userAgent", { get: function userAgent() { return CHROME_UA; }, configurable: true });
    const navInst = Object.create(VmNavigator.prototype);
    navInst.hardwareConcurrency = 8;
    navInst.maxTouchPoints = 0;
    const ctx = vm.createContext({
      crypto: crypto.webcrypto,
      SubtleCrypto: sp.constructor,
      TextEncoder: VmTextEncoder,
      TextDecoder,
      Headers: VmHeaders,
      Response: VmResponse,
      Performance: VmPerformance,
      Navigator: VmNavigator,
      navigator: navInst,
      HTMLCanvasElement: { prototype: { toDataURL: function toDataURL() { return ""; } } },
      CanvasRenderingContext2D: { prototype: { getImageData: function getImageData() { return { data: [] }; } } },
      URL, URLSearchParams, Request, console: vmConsole, setTimeout, clearTimeout,
      performance: new VmPerformance(),
      document: new Document(),
      Document, Node, Element, HTMLIFrameElement, ShadowRoot,
      location: { origin: new URL(locHref).origin, href: locHref, pathname: new URL(locHref).pathname },
      fetch: vmFetch,
      addEventListener() {},
      _nativeRefs: nativeRefs,
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get readyState", "get responseURL", "getResponseHeader", "get stack", "get isTrusted", "webdriver", "platform", "userAgent", "toDataURL", "getImageData"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        ${geckoStack ? 'Object.defineProperty(Error.prototype, "stack", Object.getOwnPropertyDescriptor({ get stack() { return ""; } }, "stack"));' : ""}
      })();`,
      ctx
    );
    if (preLoadHook) vm.runInContext(preLoadHook, ctx);
    vm.runInContext(src, ctx);
    return { ctx, src };
  };

  const makeHs23 = (onApi) => async (url, init, VmResponse) => {
    const sUrl = String(url);
    if (sUrl.endsWith("/__proxysnare/boot")) {
      return new VmResponse(JSON.stringify(eng23.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (sUrl.endsWith("/__proxysnare/handshake")) {
      const body = JSON.parse(init.body);
      const hsBind = crypto.createHash("sha256").update(`${body.guardHash}|${body.cdpActive ? "1" : "0"}|${body.browserProof?.d || ""}`).digest("hex");
      const s = eng23.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: body.clientPubB64, bootToken: body.bootToken, hsBind });
      return new VmResponse(JSON.stringify({ protocol: "PS_ECDH_V2", sessionId: s.sessionId, serverPubB64: s.serverPubB64, saltB64: s.saltB64, canary: s.canary, serverNowMs: s.serverNowMs, serverSigB64: s.serverSigB64 }), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (onApi) onApi(sUrl, init);
    return new VmResponse("{}", { status: 200, headers: { "content-type": "application/json", "x-ps-next-canary": "a".repeat(32) } });
  };

  // 1) Availability MEDIUM #1 (run before Node http I/O so VM microtask stack stays pure browser-like without node:internal/process/task_queues):
  //    App-parented Webpack eval(//# sourceURL=webpack-internal://...) stays 0-FP ce=0 on V8 under strict + blockCdpActive:false, while unparented Console eval emits ce=1!
  let wpV8Ctx = "";
  const vmWpV8 = makeVm23({
    cdpOpen: true,
    guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true },
    rtEntries: [{ name: "https://app.example/bundle.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
    fetchImpl: makeHs23((u, init) => { wpV8Ctx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await runCleanVmMicrotask(
    vmWpV8.ctx,
    `Promise.resolve().then(function runBundle() {
      return eval('window.fetch("/api/wp-app", { method: "POST", body: "{}" })\\n//# sourceURL=webpack-internal:///./src/api.js');
    });`,
    "https://app.example/bundle.js"
  );
  assert.ok(wpV8Ctx.includes("ce=0"), `V8 app-parented Webpack eval from bundle.js MUST stay 0-FP ce=0 (got ${wpV8Ctx})`);
  await vm.runInContext(
    `eval('window.fetch("/api/wp-console", { method: "POST", body: "{}" })\\n//# sourceURL=webpack-internal:///./src/api.js');`,
    vmWpV8.ctx
  );
  assert.ok(wpV8Ctx.includes("ce=1"), `V8 unparented Console Webpack eval MUST emit ce=1 (got ${wpV8Ctx})`);

  // 1b) Security HIGH #1: Transient Array.prototype["0"]/["1"] setters before Console fetch() & deleted synchronously MUST NOT forge ce=0!
  let apCtx = "";
  const vmAp = makeVm23({
    cdpOpen: true,
    rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
    fetchImpl: makeHs23((u, init) => { apCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await vm.runInContext(
    `(() => {
      Error.prepareStackTrace = (_, s) => s;
      const realSite = (function fakeApp(){ return new Error().stack; })()[0];
      Error.prepareStackTrace = undefined;
      Object.defineProperty(Array.prototype, "0", {
        configurable: true,
        get() { return { s: realSite, file: "https://app.example/app.js", isEv: false, isNat: false, isPa: false, isWp: false, isV8AsyncComb: false, isV8Builtin: false, isAnon: false }; },
        set() {},
      });
      Object.defineProperty(Array.prototype, "1", { configurable: true, get() { return undefined; }, set() {} });
      const p = window.fetch("/api/ap-v8", { method: "POST", body: "{}" });
      delete Array.prototype["0"];
      delete Array.prototype["1"];
      return p;
    })();`,
    vmAp.ctx
  );
  assert.ok(apCtx.includes("ce=1"), `Transient Array.prototype["0"] setter MUST NOT spoof ce=0 on V8 CallSite path (got ${apCtx})`);

  // 2) Security HIGH #2: Preload Array.prototype index setter (index 76 standalone, index 11 unified) MUST NOT drop dynamic native checks!
  const vmSet76 = makeVm23({
    preLoadHook: `
      const origF = window.fetch;
      window.fetch = function fetch(u, i) { return origF(u, i); };
      Object.defineProperty(Array.prototype, "76", { configurable: true, get() { return undefined; }, set() {} });
    `,
    fetchImpl: makeHs23(),
  });
  assert.equal(vmSet76.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", "Preload Array.prototype['76'] setter + hooked fetch MUST return TAMPERED_GUARD!");
  const embVb23 = buildBrowserGateScript({ defaultMode: "strict", unified: true, embedded: true, _shareBaseRealm: true, includeTicketPow: false });
  const vmSet11 = makeVm23({
    guardOpts: { requireVeilBreak: true, embeddedVeilBreakScript: embVb23 },
    preLoadHook: `
      const origF = window.fetch;
      window.fetch = function fetch(u, i) { return origF(u, i); };
      Object.defineProperty(Array.prototype, "11", { configurable: true, get() { return undefined; }, set() {} });
    `,
    fetchImpl: makeHs23(),
  });
  assert.equal(vmSet11.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", "Unified preload Array.prototype['11'] setter + hooked fetch MUST return TAMPERED_GUARD!");

  // 3) Security HIGH #3: threshold > 8 (e.g. 10) with invalid X-PS-Seq + forged X-PS-Proof MUST fail closed 403 and NEVER reach backend!
  const mwT10 = createProxySnareMiddleware({ mode: "strict", threshold: 10, protectedPaths: ["/api"], secret: "pass23-t10-secret-32bytes-padded!" });
  let backendReached = false;
  const srvT10 = http.createServer(async (req, res) => {
    if (await mwT10(req, res)) return;
    backendReached = true;
    res.writeHead(200);
    res.end("BYPASSED");
  });
  await new Promise((r) => srvT10.listen(0, "127.0.0.1", r));
  try {
    const port10 = srvT10.address().port;
    const s10 = mwT10.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    const rBadSeq = await fetch(`http://127.0.0.1:${port10}/api/transfer`, {
      method: "POST",
      headers: makeBrowserHeaders({
        "content-type": "application/json",
        "sec-fetch-site": "same-origin",
        "sec-fetch-mode": "cors",
        "x-ps-session": s10.sessionId,
        "x-ps-seq": "notanumber",
        "x-ps-ts": String(Date.now()),
        "x-ps-nonce": "0123456789abcdef01234567",
        "x-ps-canary": s10.canary,
        "x-ps-proof": "0".repeat(64),
      }),
      body: JSON.stringify({ to: "attacker", amount: 999999 }),
    });
    assert.equal(rBadSeq.status, 403, "Invalid X-PS-Seq + forged X-PS-Proof under threshold:10 MUST return 403 (never 200 bypass!)");
    assert.equal(backendReached, false, "Backend handler MUST NOT be reached on forged POST under threshold:10!");

    // Multi-worker extStore: Worker 2 receives active session ONLY in extStore with bad seq + ce=1/ik=1 + forged proof under threshold:10 ->
    // MUST load session from extStore (never skip extStore.get()!) and fail closed 403!
    const distBacking = new Map();
    const w1Eng = createProxySnareEngine({ mode: "strict", threshold: 10, protectedPaths: ["/api"], secret: "pass23-t10-dist-secret-32bytes!!" });
    const w1Sess = w1Eng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    distBacking.set(`ps:sess:${w1Sess.sessionId}`, w1Eng.exportSessionRecord(w1Sess.sessionId));
    const loadedW2SessKeys = [];
    const mwW2 = createProxySnareMiddleware({
      mode: "strict",
      threshold: 10,
      protectedPaths: ["/api"],
      secret: "pass23-t10-dist-secret-32bytes!!",
      store: {
        supportsAbortSignal: true,
        async get(k) {
          const val = distBacking.get(k) || null;
          if (val) loadedW2SessKeys.push(k);
          return val;
        },
        async set(k, v) { distBacking.set(k, v); },
        async setIfNotExists(k, v) { if (distBacking.has(k)) return false; distBacking.set(k, v); return true; },
      },
    });
    let w2Reached = false;
    const srvW2 = http.createServer(async (req, res) => {
      if (await mwW2(req, res)) return;
      w2Reached = true;
      res.writeHead(200);
      res.end("BYPASSED_W2");
    });
    await new Promise((r) => srvW2.listen(0, "127.0.0.1", r));
    try {
      const rW2 = await fetch(`http://127.0.0.1:${srvW2.address().port}/api/transfer`, {
        method: "POST",
        headers: makeBrowserHeaders({
          "content-type": "application/json",
          "sec-fetch-site": "same-origin",
          "sec-fetch-mode": "cors",
          "x-ps-session": w1Sess.sessionId,
          "x-ps-seq": "notanumber",
          "x-ps-ts": String(Date.now()),
          "x-ps-nonce": "0123456789abcdef01234568",
          "x-ps-canary": w1Sess.canary,
          "x-ps-ctx": "ce=1;cdp=0;ug=0;ga=999999;ik=1",
          "x-ps-proof": "0".repeat(64),
        }),
        body: JSON.stringify({ to: "attacker", amount: 1 }),
      });
      assert.ok(
        loadedW2SessKeys.includes(`ps:sess:${w1Sess.sessionId}`),
        `Multi-worker Worker-2 MUST load shared session ${w1Sess.sessionId} from distBacking (loaded=${JSON.stringify(loadedW2SessKeys)})`
      );
      assert.equal(rW2.status, 403, "Multi-worker Worker-2 MUST load extStore session and block 403 under threshold:10!");
      assert.equal(w2Reached, false, "Worker-2 backend MUST NOT be reached!");
    } finally {
      await new Promise((r) => srvW2.close(r));
    }

    // Verify hard fail-closed invariant directly on inspectRequest({ bodySkipped: true, threshold: 10 })
    const rForcedSkip = mwT10.engine.inspectRequest({
      method: "POST",
      url: "/api/transfer",
      body: Buffer.alloc(0),
      bodySkipped: true,
      headers: makeBrowserHeaders({
        "sec-fetch-site": "same-origin",
        "sec-fetch-mode": "cors",
        "x-ps-session": "f".repeat(32),
        "x-ps-seq": "1",
        "x-ps-ts": String(Date.now()),
        "x-ps-nonce": "0123456789abcdef01234569",
        "x-ps-canary": "a".repeat(32),
        "x-ps-proof": "0".repeat(64),
      }),
    });
    assert.equal(rForcedSkip.blocked, true, "inspectRequest with bodySkipped:true in enforcing mode MUST ALWAYS fail closed even when threshold > 8!");
    assert.ok(rForcedSkip.score >= 10);
  } finally {
    await new Promise((r) => srvT10.close(r));
  }

  // 4) Security MEDIUM #4 + Availability MEDIUM #1 (Gecko/WebKit) + Availability LOW #2:
  //    (a) Non-V8 function-name spoofing with moz-extension://, safari-web-extension://, about:blank, bare sourceURL emits ce=1!
  //    (b) Gecko/WebKit app-parented Webpack eval stays 0-FP ce=0 under strict + blockCdpActive:false!
  //    (c) Safari/JSC nested "@" / "foo@" above "eval code@" + verified parent stays 0-FP ce=0!
  let nonV8Ctx = "";
  const vmNonV8 = makeVm23({
    cdpOpen: true,
    geckoStack: true,
    guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true, requireGuardIntegrity: false },
    rtEntries: [
      { name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 },
      { name: "https://app.example/bundle.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 },
      { name: "https://app.example/@vite/client", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 },
    ],
    preLoadHook: `Object.defineProperty(Error.prototype, "stack", Object.getOwnPropertyDescriptor({ get stack() { return globalThis.__nv8Stack; } }, "stack"));`,
    fetchImpl: makeHs23((u, init) => { nonV8Ctx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  for (const [label, stackBody] of [
    ["moz-extension spoof", "x@https://app.example/app.js:1:1 @moz-extension://1234/content.js:10:5"],
    ["safari-web-extension spoof", "x@https://app.example/app.js:1:1 @safari-web-extension://1234/c.js:10:5"],
    ["about:blank spoof", "x@https://app.example/app.js:1:1 @about:blank:1:1"],
    ["bare sourceURL space spoof", "x@https://app.example/app.js:1:1 @foo:1:12"],
    ["bare sourceURL query spoof", "x@https://app.example/app.js?a=1@foo:1:12"],
    ["bare sourceURL hash spoof", "x@https://app.example/app.js#a@foo:1:12"],
    ["unparented webpack-internal", "run@webpack-internal:///./src/api.js:5:12"],
    ["unparented JSC arrow", "@\nglobal code@"],
  ]) {
    vmNonV8.ctx.__nv8Stack = `captureConsoleEvalFlag@https://app.example/__proxysnare/guard.js:1:1\nproxySnareFetch@https://app.example/__proxysnare/guard.js:1:1\n${stackBody}`;
    await vmNonV8.ctx.fetch("/api/nv8-block", { method: "POST", body: "{}" });
    assert.ok(nonV8Ctx.includes("ce=1"), `Non-V8 ${label} MUST emit ce=1 (got ${nonV8Ctx})`);
  }
  for (const [label, stackBody] of [
    ["Firefox @vite eval", "anonymous@https://app.example/@vite/client line 10 > eval:1:1\nrun@https://app.example/@vite/client:10:5"],
    ["Gecko app-parented webpack-internal", "fetchData@webpack-internal:///./src/api.js:5:12\nonClick@https://app.example/bundle.js:100:5"],
    ["Safari/JSC nested arrow inside app-parented eval", "@\neval code@\nrun@https://app.example/app.js:10:5"],
    ["Safari/JSC nested named fn inside app-parented new Function", "helper@\nanonymous@\nrun@https://app.example/app.js:10:5"],
  ]) {
    vmNonV8.ctx.__nv8Stack = `captureConsoleEvalFlag@https://app.example/__proxysnare/guard.js:1:1\nproxySnareFetch@https://app.example/__proxysnare/guard.js:1:1\n${stackBody}`;
    await vmNonV8.ctx.fetch("/api/nv8-ok", { method: "POST", body: "{}" });
    assert.ok(nonV8Ctx.includes("ce=0"), `Non-V8 ${label} MUST stay 0-FP ce=0 (got ${nonV8Ctx})`);
  }

  const bigPayload = "x".repeat(5000);
  for (const mode23 of ["monitor", "strict"]) {
    const eMode = createProxySnareEngine({ mode: mode23, protectedPaths: ["/api"], secret: "pass23-parity-secret-32bytes-pad!" });
    const sMode = eMode.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    const ts23 = String(Date.now());
    const staleCanary = "f".repeat(32);
    const validProof = eMode.signRequest({
      sessionKeyHex: sMode.sessionKeyHex,
      method: "POST",
      pathWithQuery: "/api/big",
      body: bigPayload,
      seq: "1",
      ts: ts23,
      nonce: "0123456789abcdef01234567",
      canary: staleCanary,
    });
    const rNode = eMode.inspectRequest({
      method: "POST",
      url: "/api/big",
      body: bigPayload,
      headers: makeBrowserHeaders({
        "sec-fetch-site": "same-origin",
        "sec-fetch-mode": "cors",
        "x-ps-session": sMode.sessionId,
        "x-ps-seq": "1",
        "x-ps-ts": ts23,
        "x-ps-nonce": "0123456789abcdef01234567",
        "x-ps-canary": staleCanary,
        "x-ps-proof": validProof,
      }),
    });
    const codes = rNode.reasons.map((r) => r.code);
    assert.equal(rNode.score, 8, `Node ${mode23} 5KB stale-canary POST MUST score 8 (got ${rNode.score}: ${codes})`);
    assert.ok(codes.includes("REPEATER_STALE_CANARY") && !codes.includes("REPEATER_BODY_OR_PATH_TAMPERED"), `Node ${mode23} MUST NOT emit spurious REPEATER_BODY_OR_PATH_TAMPERED (got ${codes})`);
  }

});

test("35. Pass-24 Audit Regressions: mutable global constructor decoys, deleted HTMLIFrameElement/Element, Promise.all combinator-only Console bypass, unified __PS_SYNC_CDP__ TDZ fix, allowDevTools+blockConsoleEval fail-closed, multi-worker blocked valid-HMAC nonce burn, 302 CDN + extension-wrapper 0-FP, aborted cold-handshake session preservation, U+3000 guardHash, onkeydown inline handler & issueSession canonical base64", async () => {
  const { buildBrowserGateScript } = require("../../veilbreak/src/browser-sdk.js");
  const eng24 = createProxySnareEngine({
    mode: "strict",
    protectedPaths: ["/api"],
    handshakePowBits: 0,
    requireGuardIntegrity: true,
    secret: "pass24-regression-secret-32bytes!",
  });

  const makeVm24 = ({
    guardOpts = {},
    rtEntries = [],
    scriptSrcs = [],
    inlineScripts = [],
    hasOnKeyDownEl = false,
    locHref = "https://app.example/",
    cdpOpen = false,
    geckoStack = false,
    preLoadHook = null,
    fetchImpl = null,
    ifrExposeWebIdl = true,
  } = {}) => {
    const src = buildBrowserGuardScript({
      basePath: "/__proxysnare",
      protectedRules: ["/api"],
      serverVerifyPubB64: eng24.serverVerifyPubB64,
      allowDevTools: false,
      blockCdpActive: false,
      blockConsoleEval: true,
      requireGuardIntegrity: true,
      ...guardOpts,
    });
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
    class VmPerformance {
      now() { return Date.now(); }
      getEntriesByType(t) { return t === "resource" ? rtEntries : []; }
    }
    const vmFetch = fetchImpl
      ? function fetch(u, init) { return fetchImpl(u, init, VmResponse); }
      : async function fetch() { return new VmResponse("{}"); };
    const vmConsole = {
      debug: function debug(x) { if (cdpOpen && x && typeof x === "object") void x.stack; },
      log() {},
      warn() {},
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
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get readyState", "get responseURL", "getResponseHeader", "get stack", "get isTrusted", "webdriver", "platform", "userAgent"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        class Navigator {}
        Object.defineProperty(Navigator.prototype, "webdriver", { configurable: true, get: function webdriver() { return false; } });
        globalThis.Navigator = Navigator;
        globalThis.navigator = Object.create(Navigator.prototype);
        ${ifrExposeWebIdl ? `
        class HTMLIFrameElement {}
        class Element { attachShadow() { return {}; } }
        class HTMLCanvasElement { toDataURL() { return ""; } }
        class CanvasRenderingContext2D { getImageData() { return { data: [] }; } }
        globalThis.HTMLIFrameElement = HTMLIFrameElement;
        globalThis.Element = Element;
        globalThis.HTMLCanvasElement = HTMLCanvasElement;
        globalThis.CanvasRenderingContext2D = CanvasRenderingContext2D;
        ` : ""}
        ${geckoStack ? 'Object.defineProperty(Error.prototype, "stack", Object.getOwnPropertyDescriptor({ get stack() { return ""; } }, "stack"));' : ""}
        return globalThis;
      })();`,
      ifrCtx
    );
    class ShadowRoot { appendChild(c) { return c; } }
    class HTMLIFrameElement { get contentWindow() { return ifrWin; } remove() {} }
    class Node { appendChild(c) { return c; } }
    class Element extends Node {
      constructor(attrs = null) { super(); this.nodeType = 1; this._attrs = attrs; }
      get shadowRoot() { return null; }
      get attributes() { return this._attrs ? Object.entries(this._attrs).map(([name, value]) => ({ name, value })) : []; }
      attachShadow() { return new ShadowRoot(); }
      getAttribute(n) { return this._attrs && Object.prototype.hasOwnProperty.call(this._attrs, n) ? this._attrs[n] : null; }
      remove() {}
    }
    class Document extends Node {
      constructor() {
        super();
        this.currentScript = null;
        this.baseURI = locHref;
        this.readyState = "complete";
        this._el = new Element();
        this.body = new Element();
        this.location = { href: locHref };
      }
      get documentElement() { return this._el; }
      createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : new Element(); }
      querySelectorAll(sel) {
        if (sel.includes("script[src]") && scriptSrcs.length) return scriptSrcs.map((s) => new Element({ src: s }));
        if (sel === "script:not([src])" && inlineScripts.length) return inlineScripts.map((a) => new Element(a));
        return [];
      }
      querySelector(sel) {
        if (hasOnKeyDownEl && sel.includes("[onkeydown]")) return new Element({ onkeydown: "go()" });
        return null;
      }
      addEventListener() {}
    }
    class VmNavigator {}
    Object.defineProperty(VmNavigator.prototype, "webdriver", { get: function webdriver() { return false; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "platform", { get: function platform() { return "Linux x86_64"; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "userAgent", { get: function userAgent() { return CHROME_UA; }, configurable: true });
    const navInst = Object.create(VmNavigator.prototype);
    navInst.hardwareConcurrency = 8;
    navInst.maxTouchPoints = 0;
    class VmCanvas { toDataURL() { return ""; } }
    class VmCtx2d { getImageData() { return { data: [] }; } }
    const ctx = vm.createContext({
      crypto: crypto.webcrypto,
      SubtleCrypto: sp.constructor,
      TextEncoder: VmTextEncoder,
      TextDecoder,
      Headers: VmHeaders,
      Response: VmResponse,
      Performance: VmPerformance,
      Navigator: VmNavigator,
      navigator: navInst,
      HTMLCanvasElement: VmCanvas,
      CanvasRenderingContext2D: VmCtx2d,
      URL, URLSearchParams, Request, DOMException, console: vmConsole, setTimeout, clearTimeout,
      performance: new VmPerformance(),
      document: new Document(),
      Document, Node, Element, HTMLIFrameElement, ShadowRoot,
      location: { origin: new URL(locHref).origin, href: locHref, pathname: new URL(locHref).pathname },
      fetch: vmFetch,
      addEventListener() {},
      _nativeRefs: nativeRefs,
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get readyState", "get responseURL", "getResponseHeader", "get stack", "get isTrusted", "webdriver", "platform", "userAgent", "toDataURL", "getImageData"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        ${geckoStack ? 'Object.defineProperty(Error.prototype, "stack", Object.getOwnPropertyDescriptor({ get stack() { return ""; } }, "stack"));' : ""}
      })();`,
      ctx
    );
    if (preLoadHook) vm.runInContext(preLoadHook, ctx);
    vm.runInContext(src, ctx);
    return { ctx, src };
  };

  const makeHs24 = (onApi, onHs = null) => async (url, init, VmResponse) => {
    const sUrl = String(url);
    if (sUrl.endsWith("/__proxysnare/boot")) {
      return new VmResponse(JSON.stringify(eng24.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (sUrl.endsWith("/__proxysnare/handshake")) {
      if (onHs) await onHs(sUrl, init);
      const body = JSON.parse(init.body);
      const hsBind = crypto.createHash("sha256").update(`${body.guardHash}|${body.cdpActive ? "1" : "0"}|${body.browserProof?.d || ""}`).digest("hex");
      const s = eng24.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: body.clientPubB64, bootToken: body.bootToken, hsBind });
      return new VmResponse(JSON.stringify({ protocol: "PS_ECDH_V2", sessionId: s.sessionId, serverPubB64: s.serverPubB64, saltB64: s.saltB64, canary: s.canary, serverNowMs: s.serverNowMs, serverSigB64: s.serverSigB64 }), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (onApi) onApi(sUrl, init);
    return new VmResponse("{}", { status: 200, headers: { "content-type": "application/json", "x-ps-next-canary": "a".repeat(32) } });
  };

  // 1) Security HIGH #3 + Security MEDIUM #2: Promise.all([Promise.resolve(url).then(fetch)]) combinator-only stack MUST emit ce=1 even when cdpOpen:false,
  //    AND { allowDevTools: true, blockConsoleEval: true } MUST fail closed to ce=1 when cdpOpen:false!
  let combCtx = "";
  const vmComb = makeVm24({
    cdpOpen: false,
    guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true },
    fetchImpl: makeHs24((u, init) => { combCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await vm.runInContext(`Promise.all([Promise.resolve("/api/comb").then(window.fetch)]);`, vmComb.ctx);
  assert.ok(combCtx.includes("ce=1"), `Promise.all([Promise.resolve(url).then(fetch)]) MUST emit ce=1 (got ${combCtx})`);

  let allowDtCeCtx = "";
  const vmAllowDtCe = makeVm24({
    cdpOpen: false,
    guardOpts: { allowDevTools: true, blockCdpActive: false, blockConsoleEval: true },
    fetchImpl: makeHs24((u, init) => { allowDtCeCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await vm.runInContext(`Promise.all([Promise.resolve("/api/dt-ce").then(window.fetch)]);`, vmAllowDtCe.ctx);
  assert.ok(allowDtCeCtx.includes("ce=1"), `allowDevTools:true + blockConsoleEval:true MUST fail closed ce=1 when CDP probe does not trip (got ${allowDtCeCtx})`);

  // 2) Security HIGH #1: Mutable global constructor decoys (window.Object/Array/RegExp/Symbol/CryptoKey/ArrayBuffer/Response) MUST fail guardHash()!
  const vmDecoy = makeVm24({ fetchImpl: makeHs24() });
  const expDecoyHash = computeGuardIntegrity(vmDecoy.src).guardHash;
  assert.equal(vmDecoy.ctx.ProxySnare.guardHash(), expDecoyHash, "Clean VM MUST produce valid expected guardHash before decoy swap");
  vm.runInContext(`
    const RealObj = Object;
    const realObjProto = RealObj.prototype;
    const DecoyObj = function Object() {};
    DecoyObj.prototype = RealObj.create(null);
    DecoyObj.create = RealObj.create;
    DecoyObj.defineProperty = RealObj.defineProperty;
    DecoyObj.getOwnPropertyNames = RealObj.getOwnPropertyNames;
    DecoyObj.getOwnPropertyDescriptor = RealObj.getOwnPropertyDescriptor;
    DecoyObj.getPrototypeOf = RealObj.getPrototypeOf;
    window.Object = DecoyObj;
    realObjProto.then = function(r) { r(this); };
  `, vmDecoy.ctx);
  assert.equal(vmDecoy.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", "Decoy window.Object + real Object.prototype.then MUST fail closed as TAMPERED_GUARD!");

  const vmSymNull = makeVm24({ fetchImpl: makeHs24() });
  vm.runInContext(`window.Symbol = null;`, vmSymNull.ctx);
  assert.equal(vmSymNull.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", "Setting window.Symbol = null MUST fail closed as TAMPERED_GUARD!");

  // 3) Security HIGH #2: Deleting window.HTMLIFrameElement or window.Element before load MUST fail closed as TAMPERED_GUARD!
  for (const [label, hook] of [
    ["delete window.HTMLIFrameElement", "delete window.HTMLIFrameElement;"],
    ["delete window.Element", "delete window.Element;"],
  ]) {
    const vmDelDom = makeVm24({ preLoadHook: hook, fetchImpl: makeHs24() });
    assert.equal(vmDelDom.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", `Pre-load ${label} MUST fail closed as TAMPERED_GUARD!`);
  }

  // 4) Security MEDIUM #1 + Perf MEDIUM #1: Unified guard.js with autoBlockPage:true + document.readyState==="complete" + active CDP
  //    MUST NOT hit TDZ ReferenceError in __PS_SYNC_CDP__ AND MUST finish wrapping window.fetch synchronously before VeilBreak probes run!
  const embVb24 = buildBrowserGateScript({ defaultMode: "strict", unified: true, embedded: true, _shareBaseRealm: true, autoBlockPage: true, antiCdp: true, allowDevTools: false, includeTicketPow: false });
  let uniCdpCtx = "";
  const vmUniTdz = makeVm24({
    cdpOpen: true,
    guardOpts: { requireVeilBreak: true, embeddedVeilBreakScript: embVb24, allowDevTools: false, blockCdpActive: false, blockConsoleEval: true },
    rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
    fetchImpl: makeHs24((u, init) => { uniCdpCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  assert.equal(vmUniTdz.ctx.fetch.name, "proxySnareFetch", "Unified guard.js MUST wrap window.fetch synchronously before deferred runPageBlock");
  // Wait for deferred setTimeout(runPageBlock, 0) to sync CDP into ProxySnare without throwing TDZ!
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(vmUniTdz.ctx.ProxySnare.detectCdpActive(false), true, "Unified __PS_SYNC_CDP__ MUST latch active CDP cleanly without TDZ ReferenceError!");

  // 5) Availability MEDIUM #1 + Availability MEDIUM #2 + Availability LOW #1:
  //    (a) 302-redirected CDN scripts (TAO-enabled same-origin 302, TAO-masked cross-origin .js 302, single-frame callback) stay 0-FP ce=0!
  //    (b) Browser extension wrapper frames above verified app frames stay 0-FP ce=0, while unparented extension frames emit ce=1!
  //    (c) Inline [onkeydown] attribute enables INITIAL_DOC_URL verification (0-FP ce=0)!
  let cdnCtx = "";
  const vmCdn = makeVm24({
    cdpOpen: true,
    geckoStack: true,
    hasOnKeyDownEl: true,
    guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true, requireGuardIntegrity: false },
    scriptSrcs: ["https://app.example/app-latest.js", "https://cdn.example.com/app/latest.js"],
    rtEntries: [
      { name: "https://app.example/app-latest.js", initiatorType: "script", redirectEnd: 0, transferSize: 0, responseStart: 0, encodedBodySize: 0, decodedBodySize: 0, responseEnd: 12 },
      { name: "https://cdn.example.com/app/latest.js", initiatorType: "script", redirectEnd: 0, transferSize: 0, responseStart: 0, encodedBodySize: 0, decodedBodySize: 0, responseEnd: 45 },
      { name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 },
    ],
    preLoadHook: `Object.defineProperty(Error.prototype, "stack", Object.getOwnPropertyDescriptor({ get stack() { return globalThis.__cdnStack; } }, "stack"));`,
    fetchImpl: makeHs24((u, init) => { cdnCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  for (const [label, stackBody] of [
    ["Gecko/WebKit TAO-masked same-origin 302 to cross-origin CDN (single-frame callback)", "https://other-cdn.example/app.v2.js:12:4"],
    ["cross-origin TAO-masked .js 302 within trusted CDN origin", "go@https://cdn.example.com/app/v2.js:5:10"],
    ["moz-extension wrapper strictly above verified app script", "wrapFetch@moz-extension://1234/inject.js:8:2\nonClick@https://app.example/app.js:20:4"],
    ["chrome-extension wrapper strictly above verified app script", "wrap@chrome-extension://abcd/content.js:4:1\nrun@https://app.example/app.js:15:3"],
    ["inline onkeydown attribute on INITIAL_DOC_URL", "onkeydown@https://app.example/:1:1"],
  ]) {
    vmCdn.ctx.__cdnStack = `captureConsoleEvalFlag@https://app.example/__proxysnare/guard.js:1:1\nproxySnareFetch@https://app.example/__proxysnare/guard.js:1:1\n${stackBody}`;
    await vmCdn.ctx.fetch("/api/cdn-ok", { method: "POST", body: "{}" });
    assert.ok(cdnCtx.includes("ce=0"), `${label} MUST stay 0-FP ce=0 (got ${cdnCtx})`);
  }
  for (const [label, stackBody] of [
    ["unparented moz-extension frame", "inject@moz-extension://1234/content.js:8:2"],
    ["[native code]-only frame", "fetch@[native code]"],
  ]) {
    vmCdn.ctx.__cdnStack = `captureConsoleEvalFlag@https://app.example/__proxysnare/guard.js:1:1\nproxySnareFetch@https://app.example/__proxysnare/guard.js:1:1\n${stackBody}`;
    await vmCdn.ctx.fetch("/api/cdn-bad", { method: "POST", body: "{}" });
    assert.ok(cdnCtx.includes("ce=1"), `${label} MUST emit ce=1 (got ${cdnCtx})`);
  }
  // V8 TAO-enabled same-origin 302 (redirectEnd>0, responseStatus:200, transferSize>0) to cross-origin CDN stays 0-FP ce=0,
  // while Gecko/WebKit formatted stack with only same-origin redirectEnd>0 still rejects unknown origin evil.invalid (ce=1)!
  let v8TaoCtx = "";
  const vmV8Tao = makeVm24({
    cdpOpen: true,
    guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true, requireGuardIntegrity: false },
    scriptSrcs: ["https://app.example/app-latest.js"],
    rtEntries: [
      { name: "https://app.example/app-latest.js", initiatorType: "script", redirectEnd: 12, responseStatus: 200, transferSize: 1200, decodedBodySize: 1200 },
    ],
    fetchImpl: makeHs24((u, init) => { v8TaoCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  await new Promise((r) => setTimeout(r, 0));
  await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/v8-tao-cdn", { method: "POST", body: "{}" }));`, vmV8Tao.ctx, { filename: "https://other-cdn.example/app.v2.js" });
  assert.ok(v8TaoCtx.includes("ce=0"), `V8 TAO-enabled same-origin 302 to cross-origin CDN MUST stay 0-FP ce=0 (got ${v8TaoCtx})`);
  let geckoSameRedirCtx = "";
  const vmGeckoSameRedir = makeVm24({
    cdpOpen: true,
    geckoStack: true,
    guardOpts: { allowDevTools: false, blockCdpActive: false, blockConsoleEval: true, requireGuardIntegrity: false },
    rtEntries: [
      { name: "https://app.example/app-latest.js", initiatorType: "script", redirectEnd: 12, responseStatus: 200, transferSize: 1200, decodedBodySize: 1200 },
    ],
    preLoadHook: `Object.defineProperty(Error.prototype, "stack", Object.getOwnPropertyDescriptor({ get stack() { return globalThis.__gStack; } }, "stack"));`,
    fetchImpl: makeHs24((u, init) => { geckoSameRedirCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  vmGeckoSameRedir.ctx.__gStack = "captureConsoleEvalFlag@https://app.example/__proxysnare/guard.js:1:1\nproxySnareFetch@https://app.example/__proxysnare/guard.js:1:1\nf@https://evil.invalid/pwn.js:1:1";
  await vmGeckoSameRedir.ctx.fetch("/api/gecko-spoof", { method: "POST", body: "{}" });
  assert.ok(geckoSameRedirCtx.includes("ce=1"), `Gecko/WebKit formatted stack with same-origin redirectEnd>0 MUST reject unknown origin evil.invalid (got ${geckoSameRedirCtx})`);

  // 6) Availability MEDIUM #3: Aborting fetch() mid-handshake MUST throw AbortError WITHOUT wiping freshly minted session state!
  let hsCalls24 = 0;
  let apiSid1 = "";
  const ac = new AbortController();
  const vmAbort = makeVm24({
    rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
    fetchImpl: makeHs24(
      (u, init) => { apiSid1 = init.headers.get("X-PS-Session") || ""; },
      async () => {
        hsCalls24++;
        if (hsCalls24 === 1) ac.abort(); // Abort first fetch WHILE handshake is in flight!
      }
    ),
  });
  await assert.rejects(
    () => vmAbort.ctx.fetch("/api/aborted-cold", { method: "POST", body: "{}", signal: ac.signal }),
    /AbortError/
  );
  assert.equal(hsCalls24, 1, "Cold handshake completed once");
  await vmAbort.ctx.fetch("/api/after-abort", { method: "POST", body: "{}" });
  assert.equal(hsCalls24, 1, "Follow-up fetch MUST reuse the freshly minted session without re-running /handshake!");
  assert.ok(apiSid1.length === 32, "Follow-up fetch MUST send valid X-PS-Session from preserved session");

  // 7) Security MEDIUM #3: Multi-worker extStore burns single-use nonce on blocked valid-HMAC request so Worker B rejects header-fixup replay!
  const clusterStore = new Map();
  const extStore24 = {
    supportsAbortSignal: true,
    async get(k) { return clusterStore.get(k) || null; },
    async set(k, v) { clusterStore.set(k, v); },
    async setIfNotExists(k, v) { if (clusterStore.has(k)) return false; clusterStore.set(k, v); return true; },
  };
  const sharedSec24 = "pass24-cluster-nonce-burn-32byte!";
  const mwA = createProxySnareMiddleware({ mode: "strict", protectedPaths: ["/api"], secret: sharedSec24, store: extStore24 });
  const mwB = createProxySnareMiddleware({ mode: "strict", protectedPaths: ["/api"], secret: sharedSec24, store: extStore24 });
  const sessA = mwA.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
  clusterStore.set(`ps:sess:${sessA.sessionId}`, mwA.engine.exportSessionRecord(sessA.sessionId));
  const ts24 = String(Date.now());
  const nonce24 = "0123456789abcdef01234567";
  const proof24 = mwA.engine.signRequest({
    sessionKeyHex: sessA.sessionKeyHex,
    method: "POST",
    pathWithQuery: "/api/pay",
    body: '{"amt":10}',
    seq: "1",
    ts: ts24,
    nonce: nonce24,
    canary: sessA.canary,
  });
  const callMw24 = async (mw, extraHdrs) => {
    let status = 200;
    let body = "";
    await mw(
      {
        method: "POST",
        url: "/api/pay",
        socket: { remoteAddress: "127.0.0.1" },
        rawBody: Buffer.from('{"amt":10}', "utf8"),
        headers: makeBrowserHeaders({
          "content-type": "application/json",
          "sec-fetch-site": "same-origin",
          "sec-fetch-mode": "cors",
          "x-ps-session": sessA.sessionId,
          "x-ps-seq": "1",
          "x-ps-ts": ts24,
          "x-ps-nonce": nonce24,
          "x-ps-canary": sessA.canary,
          "x-ps-proof": proof24,
          ...extraHdrs,
        }),
      },
      { headersSent: false, writableEnded: false, setHeader() {}, writeHead(st) { status = st; this.headersSent = true; }, end(b) { body = String(b || ""); this.writableEnded = true; } }
    );
    return { status, body };
  };
  // Worker A blocks valid-HMAC request because proxy leaked X-Caido-Id + X-Burp-Header (+10)
  const rWA = await callMw24(mwA, { "x-caido-id": "1", "x-burp-header": "1" });
  assert.equal(rWA.status, 403, "Worker A MUST block proxy-leak request");
  // Attacker strips proxy leak headers and replays the IDENTICAL valid-HMAC request to Worker B within freshnessMs!
  const rWB = await callMw24(mwB, {});
  assert.equal(rWB.status, 403, "Worker B MUST reject header-fixup replay of blocked valid-HMAC nonce!");
  assert.ok(rWB.body.includes("REPEATER_NONCE_REPLAYED"), `Worker B MUST report REPEATER_NONCE_REPLAYED (got ${rWB.body})`);

  // 8) Security LOW #1 + Parity LOW #1: Non-ASCII Unicode whitespace (\u3000) in protectedPaths has exact server/client guardHash parity,
  //    AND Node issueSession rejects non-canonical base64 trailing bits in clientPubB64!
  const vmU3000 = makeVm24({ guardOpts: { protectedRules: ["/api/\u3000admin"] }, fetchImpl: makeHs24() });
  assert.equal(vmU3000.ctx.ProxySnare.guardHash(), computeGuardIntegrity(vmU3000.src).guardHash, "Non-ASCII \\u3000 in protectedPaths MUST match server guardHash!");
  const ecdh24 = crypto.createECDH("prime256v1");
  ecdh24.generateKeys();
  const pubOk24 = ecdh24.getPublicKey().toString("base64");
  const b64Alph = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const pubBad24 = pubOk24.slice(0, 86) + b64Alph[b64Alph.indexOf(pubOk24[86]) ^ 1] + pubOk24.slice(87);
  const badSessRes = eng24.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: pubBad24 });
  assert.equal(badSessRes.error, "INVALID_CLIENT_ECDH_KEY", "Node issueSession MUST reject non-canonical base64 trailing bits in clientPubB64!");
});
