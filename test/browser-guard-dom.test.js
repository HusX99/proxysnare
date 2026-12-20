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
  buildBrowserGuardScript,
  computeGuardIntegrity,
} = require("../src/index.js");

const {
  runCleanVmMicrotask,
  vm,
  CHROME_UA,
  makeBrowserHeaders,
} = require("./helpers.js");

test("36. Pass-25 Audit Regressions: !cdpFlagged app-helper Console bypass sealed, precheckSessionHeaders TOCTOU nonce-replay race fixed, mode:'off' no-op guard & skip inject, mode:'monitor' fail-open fetch/XHR, early-load & expanded inline HTML event handlers 0-FP, cross-origin 302 CDN 0-FP, CORS preflight PROXY_HEADER_LEAK, malformed Content-Length fail-closed & userGestureWindowMs validation", async () => {
  const { PassThrough } = require("node:stream");

  const eng25 = createProxySnareEngine({ mode: "strict", protectedPaths: ["/api"], handshakePowBits: 0 });
  const makeVm25 = ({
    guardOpts = {},
    fetchImpl = null,
    rtEntries = [],
    scriptSrcs = [],
    readyState = "complete",
    inlineSelHit = null,
    cdpOpen = false,
    geckoStack = false,
    hasSubtle = true,
    xhrSendSpy = null,
    preLoadHook = "",
  } = {}) => {
    const src = buildBrowserGuardScript({
      basePath: "/__proxysnare",
      protectedPaths: ["/api"],
      serverVerifyPubB64: eng25.serverVerifyPubB64,
      allowDevTools: false,
      blockCdpActive: false,
      blockConsoleEval: true,
      requireGuardIntegrity: false,
      ...guardOpts,
    });
    const VmHeaders = class Headers {
      constructor(init) {
        this._m = new Map();
        if (init instanceof VmHeaders) { for (const [k, v] of init._m) this._m.set(k, v); }
        else if (init && typeof init === "object") { for (const [k, v] of Object.entries(init)) this._m.set(k.toLowerCase(), String(v)); }
      }
      set(k, v) { this._m.set(String(k).toLowerCase(), String(v)); }
      get(k) { const v = this._m.get(String(k).toLowerCase()); return v === undefined ? null : v; }
      has(k) { return this._m.has(String(k).toLowerCase()); }
      delete(k) { return this._m.delete(String(k).toLowerCase()); }
    }
    class VmResponse {
      constructor(body = "", init = {}) {
        this._body = typeof body === "string" ? body : Buffer.from(body).toString("utf8");
        this._status = init.status ?? 200;
        this._headers = new VmHeaders(init.headers || {});
        this._redirected = Boolean(init.redirected);
        this._url = init.url || "https://app.example/api/ok";
        this._type = init.type || "basic";
      }
      get status() { return this._status; }
      get headers() { return this._headers; }
      get redirected() { return this._redirected; }
      get url() { return this._url; }
      get type() { return this._type; }
      clone() { return new VmResponse(this._body, { status: this._status, headers: this._headers, redirected: this._redirected, url: this._url, type: this._type }); }
      async json() { return JSON.parse(this._body); }
      async text() { return this._body; }
      async arrayBuffer() { const b = Buffer.from(this._body, "utf8"); return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength); }
    }
    class VmPerformance {
      now() { return 1000; }
      getEntriesByType(t) { return t === "resource" ? rtEntries : []; }
    }
    const vmFetch = function fetch(url, init) {
      if (fetchImpl) return fetchImpl(url, init, VmResponse);
      return Promise.resolve(new VmResponse("{}", { status: 200 }));
    };
    const vmConsole = {
      debug: function debug(arg) { if (cdpOpen && arg && typeof arg === "object") void arg.stack; },
      warn: function warn() {},
      error: function error() {},
    };
    const sp = Object.getPrototypeOf(crypto.webcrypto.subtle);
    const nativeRefs = new Set([
      vmFetch, vmConsole.debug, TextEncoder.prototype.encode,
      sp.generateKey, sp.exportKey, sp.importKey, sp.deriveBits, sp.deriveKey, sp.verify, sp.sign, sp.digest,
      crypto.webcrypto.getRandomValues,
      VmHeaders.prototype.set, VmHeaders.prototype.get, VmHeaders.prototype.has,
      VmResponse.prototype.json, VmResponse.prototype.clone, VmResponse.prototype.arrayBuffer,
      VmPerformance.prototype.getEntriesByType, VmPerformance.prototype.now,
    ]);
    const ifrCtx = vm.createContext({ console: { debug: vmConsole.debug }, _nativeRefs: nativeRefs });
    const ifrWin = vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get stack", "encode", "open", "send", "setRequestHeader", "get readyState", "get responseURL", "getResponseHeader"]);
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
      constructor(attrs = null, tagName = "DIV") { super(); this.nodeType = 1; this.tagName = tagName; this._attrs = attrs; }
      get attributes() { return this._attrs ? Object.entries(this._attrs).map(([name, value]) => ({ name, value })) : []; }
      attachShadow() { return new ShadowRoot(); }
      getAttribute(n) { return this._attrs && Object.prototype.hasOwnProperty.call(this._attrs, n) ? this._attrs[n] : null; }
      remove() {}
    }
    const docState = { readyState, inlineSelHit, scriptsLen: 1 };
    class Document extends Node {
      constructor() {
        super();
        this.currentScript = null;
        this.baseURI = "https://app.example/";
        this._el = new Element();
        this.body = new Element();
        this.location = { href: "https://app.example/" };
      }
      get readyState() { return docState.readyState; }
      get scripts() { return { length: docState.scriptsLen }; }
      get documentElement() { return this._el; }
      createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : new Element(); }
      querySelectorAll(sel) {
        if (sel.includes("script[src]") && scriptSrcs.length) return scriptSrcs.map((s) => new Element({ src: s }));
        if (sel.includes("a[href]") && docState.inlineSelHit === 'a[href^="javascript:"]') return [new Element({ href: "javascript:void(1)" }, "A")];
        return [];
      }
      querySelector(sel) {
        if (docState.inlineSelHit && sel.includes(docState.inlineSelHit)) {
          if (docState.inlineSelHit === 'a[href^="javascript:"]') {
            return new Element({ href: "javascript:void(1)" }, "A");
          }
          const m = /^\[(on[a-z]+)\]$/.exec(docState.inlineSelHit);
          return new Element(m ? { [m[1]]: "go()" } : { onclick: "go()" });
        }
        return null;
      }
      addEventListener() {}
    }
    const VmXHR = class XMLHttpRequest {
      constructor() {
        this.readyState = 0;
        this.status = 0;
        this.statusText = "";
        this.responseText = "";
        this.response = "";
        this.responseURL = "";
        this.responseType = "";
        this._hdrs = {};
        this._listeners = {};
      }
      open(m, u) { this._m = m; this._u = u; this.readyState = 1; }
      setRequestHeader(k, v) { this._hdrs[k.toLowerCase()] = v; }
      getResponseHeader() { return null; }
      getAllResponseHeaders() { return ""; }
      abort() { this.readyState = 0; }
      addEventListener(t, fn) { (this._listeners[t] ||= []).push(fn); }
      dispatchEvent(ev) {
        const fn = this["on" + ev.type];
        if (typeof fn === "function") fn(ev);
        for (const l of this._listeners[ev.type] || []) l(ev);
      }
      send(body) {
        if (xhrSendSpy) xhrSendSpy(this, body);
        this.readyState = 2;
        this.status = 200;
        this.responseText = '{"ok":true}';
        this.response = '{"ok":true}';
        this.responseURL = this._u;
        if (typeof this.onreadystatechange === "function") this.onreadystatechange();
        this.readyState = 4;
        if (typeof this.onreadystatechange === "function") this.onreadystatechange();
        if (typeof this.onload === "function") this.onload();
      }
    }
    const ctx = vm.createContext({
      crypto: hasSubtle ? crypto.webcrypto : { getRandomValues: (b) => crypto.webcrypto.getRandomValues(b) },
      SubtleCrypto: hasSubtle ? sp.constructor : undefined,
      TextEncoder, TextDecoder, Headers: VmHeaders, Response: VmResponse, Performance: VmPerformance,
      XMLHttpRequest: VmXHR, Event: class Event { constructor(t) { this.type = t; } },
      ProgressEvent: class ProgressEvent { constructor(t) { this.type = t; } },
      URL, URLSearchParams, Request, DOMException, console: vmConsole, setTimeout, clearTimeout,
      performance: new VmPerformance(),
      document: new Document(),
      Document, Node, Element, HTMLIFrameElement, ShadowRoot,
      navigator: { webdriver: false, platform: "Linux x86_64", userAgent: CHROME_UA },
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" },
      fetch: vmFetch,
      addEventListener() {},
      _nativeRefs: nativeRefs,
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get stack", "encode", "open", "send", "setRequestHeader", "get readyState", "get responseURL", "getResponseHeader"]);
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
    return { ctx, src, docState };
  };

  const makeHs25 = (onApi, bootStatus = 200) => async (url, init, VmResponse) => {
    const sUrl = String(url);
    if (sUrl.endsWith("/__proxysnare/boot")) {
      if (bootStatus !== 200) return new VmResponse('{"error":"RATE_LIMIT"}', { status: bootStatus });
      return new VmResponse(JSON.stringify(eng25.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (sUrl.endsWith("/__proxysnare/handshake")) {
      const body = JSON.parse(init.body);
      const hsBind = crypto.createHash("sha256").update(`${body.guardHash}|${body.cdpActive ? "1" : "0"}|${body.browserProof?.d || ""}`).digest("hex");
      const s = eng25.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: body.clientPubB64, bootToken: body.bootToken, hsBind });
      return new VmResponse(JSON.stringify({ protocol: "PS_ECDH_V2", sessionId: s.sessionId, serverPubB64: s.serverPubB64, saltB64: s.saltB64, canary: s.canary, serverNowMs: s.serverNowMs, serverSigB64: s.serverSigB64 }), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (onApi) onApi(sUrl, init);
    return new VmResponse('{"ok":true}', { status: 200, headers: { "content-type": "application/json", "x-ps-next-canary": "a".repeat(32) } });
  };

  // 1) Security HIGH #1: !cdpFlagged (stealth CDP / Safari Web Inspector / deferred timer) Console calls through verified app helper MUST emit ce=1!
  let helperCtx = "";
  const vmHelper = makeVm25({
    cdpOpen: false,
    rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
    fetchImpl: makeHs25((u, init) => { helperCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  vm.runInContext(`window.appHelper = function appHelper() { return window.fetch("/api/pay", { method: "POST", body: "{}" }); };`, vmHelper.ctx, { filename: "https://app.example/app.js" });
  await new Promise((r) => setTimeout(r, 0));
  await vm.runInContext(`Promise.resolve().then(() => window.appHelper());`, vmHelper.ctx, { filename: "https://app.example/app.js" });
  assert.ok(helperCtx.includes("ce=0"), `Legitimate app call to appHelper() MUST stay 0-FP ce=0 (got ${helperCtx})`);
  await vm.runInContext(`Promise.resolve().then(() => window.appHelper());`, vmHelper.ctx);
  assert.ok(helperCtx.includes("ce=1"), `Anonymous Console call to verified appHelper() when !cdpFlagged MUST emit ce=1 (got ${helperCtx})`);
  await vm.runInContext(`new Function("return window.appHelper()")();`, vmHelper.ctx);
  assert.ok(helperCtx.includes("ce=1"), `Unparented new Function() calling verified appHelper() when !cdpFlagged MUST emit ce=1 (got ${helperCtx})`);
  // Unparented browser extension frame calling appHelper() (extension-initiated) MUST emit ce=1 even when DevTools closed!
  await new Promise((r) => setTimeout(r, 0));
  await vm.runInContext(`Promise.resolve().then(() => window.appHelper());`, vmHelper.ctx, { filename: "chrome-extension://ext123/content.js" });
  assert.ok(helperCtx.includes("ce=1"), `Unparented extension-initiated call to appHelper() MUST emit ce=1 under blockConsoleEval:true (got ${helperCtx})`);

  // 2) Security & Perf HIGH #2: TOCTOU concurrent streaming body MUST NOT bypass REPEATER_NONCE_REPLAYED via stale _preSess!
  const mwRace = createProxySnareMiddleware({ mode: "strict", protectedPaths: ["/api"] });
  const sessRace = mwRace.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
  const tsRace = String(Date.now());
  const nonceRace = "fedcba9876543210fedcba98";
  const ctxRace = "ce=0;cdp=0;ug=1;ga=100;ik=0";
  const bodyStrRace = '{"amt":42}';
  const proofRace = mwRace.engine.signRequest({
    sessionKeyHex: sessRace.sessionKeyHex,
    method: "POST",
    pathWithQuery: "/api/transfer",
    body: bodyStrRace,
    seq: "1",
    ts: tsRace,
    nonce: nonceRace,
    canary: sessRace.canary,
    ctx: ctxRace,
  });
  const baseRaceHdrs = makeBrowserHeaders({
    "content-type": "application/json",
    "content-length": String(bodyStrRace.length),
    "sec-fetch-site": "same-origin",
    "sec-fetch-mode": "cors",
    "x-ps-session": sessRace.sessionId,
    "x-ps-seq": "1",
    "x-ps-ts": tsRace,
    "x-ps-nonce": nonceRace,
    "x-ps-canary": sessRace.canary,
    "x-ps-ctx": ctxRace,
    "x-ps-proof": proofRace,
  });
  const makeStreamReq = (extraHdrs = {}, ip = "127.0.0.1") => {
    const s = new PassThrough();
    s.method = "POST";
    s.url = "/api/transfer";
    s.socket = { remoteAddress: ip };
    s.headers = { ...baseRaceHdrs, ...extraHdrs };
    return s;
  };
  const makeResCap = () => {
    const out = { status: 200, body: "" };
    return {
      out,
      res: { headersSent: false, writableEnded: false, setHeader() {}, writeHead(st) { out.status = st; this.headersSent = true; }, end(b) { out.body = String(b || ""); this.writableEnded = true; } },
    };
  };
  // R2 starts streaming and parks inside await readRequestBody() AFTER precheckSessionHeaders ran!
  const req2 = makeStreamReq();
  const cap2 = makeResCap();
  req2.write('{"amt":');
  const p2 = mwRace(req2, cap2.res);
  // While R2 is parked, R1 arrives with the SAME valid-HMAC nonce from a different IP (+6) + Connection:close (+4) -> blocked 403, burning nonce in usedNonces without changing lastSeq/canary!
  const req1 = makeStreamReq({ connection: "close" }, "203.0.113.55");
  const cap1 = makeResCap();
  req1.end(bodyStrRace);
  await mwRace(req1, cap1.res);
  assert.equal(cap1.out.status, 403, "R1 MUST be blocked 403 while burning the valid-HMAC nonce");
  // Now finish R2's final body bytes -> MUST be blocked 403 REPEATER_NONCE_REPLAYED (NOT 200 OK!)
  req2.end("42}");
  await p2;
  assert.equal(cap2.out.status, 403, `Parked R2 MUST NOT bypass REPEATER_NONCE_REPLAYED via stale _preSess (got status=${cap2.out.status})`);
  assert.ok(cap2.out.body.includes("REPEATER_NONCE_REPLAYED"), `R2 body MUST report REPEATER_NONCE_REPLAYED (got ${cap2.out.body})`);

  // 3) Availability HIGH #3: mode:"off" serves tiny no-op guard.js (no fetch/XHR wrapping, works on plain HTTP) & skips HTML injection!
  const vmOff = makeVm25({ guardOpts: { mode: "off" }, hasSubtle: false });
  assert.ok(vmOff.src.length < 2000, `mode:"off" guard.js MUST be a tiny no-op stub (<2KB, got ${vmOff.src.length})`);
  assert.equal(vmOff.ctx.fetch.name, "fetch", "mode:'off' MUST NOT wrap window.fetch!");
  assert.equal(vmOff.ctx.ProxySnare.mode, "off");
  assert.equal(await vmOff.ctx.ProxySnare.ready(), true, "mode:'off' ready() MUST resolve true even on plain HTTP!");
  const upOff = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end("<!doctype html><html><head></head><body>plain</body></html>");
  });
  await new Promise((r) => upOff.listen(0, "127.0.0.1", r));
  const srvOff = createProxySnareServer({ target: `http://127.0.0.1:${upOff.address().port}`, mode: "off" });
  const urlOff = await srvOff.listen(0, "127.0.0.1");
  try {
    const htmlOff = await (await fetch(`${urlOff}/`, { headers: makeBrowserHeaders({ accept: "text/html" }) })).text();
    assert.ok(!htmlOff.includes("/__proxysnare/guard.js"), "mode:'off' reverse proxy MUST skip HTML guard.js injection!");
  } finally {
    await srvOff.close();
    await new Promise((r) => upOff.close(r));
  }

  // 4) Availability HIGH #4: mode:"monitor" fails open cleanly on both fetch & XHR when crypto.subtle is missing (plain HTTP) or /boot returns 429!
  for (const [label, opts] of [
    ["plain HTTP (no crypto.subtle)", { hasSubtle: false, bootStatus: 200 }],
    ["/boot 429 rate-limited", { hasSubtle: true, bootStatus: 429 }],
  ]) {
    let xhrSent = false;
    const vmMon = makeVm25({
      guardOpts: { mode: "monitor", failClosedOnTamper: false },
      hasSubtle: opts.hasSubtle,
      xhrSendSpy: () => { xhrSent = true; },
      fetchImpl: makeHs25(null, opts.bootStatus),
    });
    const rMon = await vmMon.ctx.fetch("/api/mon", { method: "POST", body: '{"a":1}' });
    assert.equal(rMon.status, 200, `mode:'monitor' fetch MUST fail open with 200 OK under ${label}`);
    const xhrStatus = await new Promise((resolve) => {
      const x = new vmMon.ctx.XMLHttpRequest();
      x.open("POST", "/api/mon-xhr", true);
      x.onload = () => resolve(x.status);
      x.onerror = () => resolve(-1);
      x.send('{"a":1}');
    });
    assert.equal(xhrStatus, 200, `mode:'monitor' XHR MUST fail open with 200 OK under ${label} (got ${xhrStatus})`);
    assert.equal(xhrSent, true);
  }

  // 5) Availability HIGH #5: Early-load (<100ms loading) inline HTML handler & onerror/javascript: href stay 0-FP ce=0!
  let earlyCtx = "";
  const vmEarly = makeVm25({
    cdpOpen: false,
    geckoStack: true,
    readyState: "loading",
    inlineSelHit: null,
    preLoadHook: `Object.defineProperty(Error.prototype, "stack", Object.getOwnPropertyDescriptor({ get stack() { return globalThis.__eStack; } }, "stack"));`,
    fetchImpl: makeHs25((u, init) => { earlyCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  // Guard ran while readyState==="loading" with 0 inline handlers; <100ms later DOM parses <img onload="..."> (same scripts.length!)
  vmEarly.docState.inlineSelHit = "[onload]";
  vmEarly.ctx.__eStack = "captureConsoleEvalFlag@https://app.example/__proxysnare/guard.js:1:1\nproxySnareFetch@https://app.example/__proxysnare/guard.js:1:1\nonload@https://app.example/:1:1";
  await vmEarly.ctx.fetch("/api/early-onload", { method: "POST", body: "{}" });
  assert.ok(earlyCtx.includes("ce=0"), `Early-load <img onload> within 100ms MUST bypass throttle & stay 0-FP ce=0 (got ${earlyCtx})`);

  for (const attrHit of ["[onerror]", 'a[href^="javascript:"]']) {
    let attrCtx = "";
    const vmAttr = makeVm25({
      cdpOpen: true,
      geckoStack: true,
      readyState: "complete",
      inlineSelHit: attrHit,
      preLoadHook: `Object.defineProperty(Error.prototype, "stack", Object.getOwnPropertyDescriptor({ get stack() { return globalThis.__aStack; } }, "stack"));`,
      fetchImpl: makeHs25((u, init) => { attrCtx = init.headers.get("X-PS-Ctx") || ""; }),
    });
    vmAttr.ctx.__aStack = "captureConsoleEvalFlag@https://app.example/__proxysnare/guard.js:1:1\nproxySnareFetch@https://app.example/__proxysnare/guard.js:1:1\nhandler@https://app.example/:1:1";
    await vmAttr.ctx.fetch("/api/inline-attr", { method: "POST", body: "{}" });
    assert.ok(attrCtx.includes("ce=0"), `Inline handler ${attrHit} MUST enable INITIAL_DOC_URL verification (got ${attrCtx})`);
  }

  // 6) Availability MEDIUM #3: Same-CDN TAO-masked 302 & TAO-enabled cross-origin 302 stay 0-FP!
  let xRedirCtx = "";
  const vmXClosed = makeVm25({
    cdpOpen: false,
    geckoStack: true,
    scriptSrcs: ["https://cdn.example.com/sdk.js"],
    rtEntries: [{ name: "https://cdn.example.com/sdk.js", initiatorType: "script", redirectEnd: 0, transferSize: 0, responseStart: 0, encodedBodySize: 0, decodedBodySize: 0, responseEnd: 40 }],
    preLoadHook: `Object.defineProperty(Error.prototype, "stack", Object.getOwnPropertyDescriptor({ get stack() { return globalThis.__xStack; } }, "stack"));`,
    fetchImpl: makeHs25((u, init) => { xRedirCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  vmXClosed.ctx.__xStack = "captureConsoleEvalFlag@https://app.example/__proxysnare/guard.js:1:1\nproxySnareFetch@https://app.example/__proxysnare/guard.js:1:1\nrun@https://cdn.example.com/sdk-v4.js:10:2";
  await vmXClosed.ctx.fetch("/api/xcdn-closed", { method: "POST", body: "{}" });
  assert.ok(xRedirCtx.includes("ce=0"), `Same-CDN TAO-masked .js 302 (DevTools closed) MUST stay 0-FP ce=0 (got ${xRedirCtx})`);

  let xOpenCtx = "";
  const vmXOpen = makeVm25({
    cdpOpen: true,
    geckoStack: true,
    scriptSrcs: ["https://cdn-a.example/sdk.js"],
    rtEntries: [{ name: "https://cdn-a.example/sdk.js", initiatorType: "script", redirectEnd: 15, responseStatus: 200, transferSize: 900, decodedBodySize: 900 }],
    preLoadHook: `Object.defineProperty(Error.prototype, "stack", Object.getOwnPropertyDescriptor({ get stack() { return globalThis.__xoStack; } }, "stack"));`,
    fetchImpl: makeHs25((u, init) => { xOpenCtx = init.headers.get("X-PS-Ctx") || ""; }),
  });
  vmXOpen.ctx.__xoStack = "captureConsoleEvalFlag@https://app.example/__proxysnare/guard.js:1:1\nproxySnareFetch@https://app.example/__proxysnare/guard.js:1:1\nrun@https://cdn-b.example/sdk-v2.js:10:2";
  await vmXOpen.ctx.fetch("/api/xcdn-open", { method: "POST", body: "{}" });
  assert.ok(xOpenCtx.includes("ce=0"), `TAO-enabled cross-origin 302 across origins (DevTools open, blockCdpActive:false) MUST stay 0-FP ce=0 (got ${xOpenCtx})`);

  // 7) Security MEDIUM #1: CORS OPTIONS preflight with PROXY_HEADER_LEAK MUST be blocked in balanced mode!
  const balEng25 = createProxySnareEngine({ mode: "balanced", protectedPaths: ["/api"] });
  const preLeakV = balEng25.inspectRequest({
    method: "OPTIONS",
    url: "/api/secret",
    ip: "127.0.0.1",
    headers: makeBrowserHeaders({
      host: "app.example",
      origin: "https://other.example",
      "access-control-request-method": "POST",
      "sec-fetch-mode": "cors",
      "x-caido-id": "1",
    }),
  });
  assert.equal(preLeakV.blocked, true, `Balanced CORS preflight with X-Caido-Id MUST block (score=${preLeakV.score}, threshold=${preLeakV.threshold})`);

  // 8) Security MEDIUM #2 + Parity LOW #1: Malformed/array Content-Length fails closed 400 on GET, and invalid userGestureWindowMs throws!
  const mwCl = createProxySnareMiddleware({ mode: "strict", protectedPaths: ["/api"] });
  for (const clVal of ["0, 25", ["0", "25"]]) {
    const capCl = makeResCap();
    await mwCl(
      { method: "GET", url: "/api/secret", socket: { remoteAddress: "127.0.0.1" }, headers: makeBrowserHeaders({ "content-length": clVal }) },
      capCl.res
    );
    assert.equal(capCl.out.status, 400, `Malformed/array Content-Length (${JSON.stringify(clVal)}) on protected GET MUST fail closed 400!`);
  }
  assert.throws(() => createProxySnareEngine({ mode: "strict", userGestureWindowMs: -5 }), /userGestureWindowMs/);
  assert.throws(() => createProxySnareEngine({ mode: "strict", userGestureWindowMs: NaN }), /userGestureWindowMs/);
});

test("37. Pass-26 Audit Regressions: !cdpEverDetected unverified-frame bypass sealed, Firefox/Safari fabricated .js & @-in-path fn-name spoofing blocked, streaming POST live-canary nonce burning before 403, RFC 9112 Connection:close on unread-body 403/413, seedInitialScriptOrigins 100ms throttle & Express pre-parsed flood gate, unified requireBootToken:false binding & Zone.current===null", async () => {
  const { PassThrough } = require("node:stream");

  const eng26 = createProxySnareEngine({ mode: "strict", protectedPaths: ["/api"], handshakePowBits: 0 });
  const makeVm26 = ({ guardOpts = {}, rtEntries = [], scriptSrcs = [], geckoStack = false, readyState = "complete", qsaCounter = null, preLoadHook = "", fetchImpl = null } = {}) => {
    const src = buildBrowserGuardScript({
      basePath: "/__proxysnare",
      protectedPaths: ["/api"],
      serverVerifyPubB64: eng26.serverVerifyPubB64,
      allowDevTools: false,
      blockCdpActive: false,
      blockConsoleEval: true,
      requireGuardIntegrity: false,
      ...guardOpts,
    });
    const VmHeaders = class Headers {
      constructor(init) {
        this._m = new Map();
        if (init instanceof VmHeaders) { for (const [k, v] of init._m) this._m.set(k, v); }
        else if (init && typeof init === "object") { for (const [k, v] of Object.entries(init)) this._m.set(k.toLowerCase(), String(v)); }
      }
      set(k, v) { this._m.set(String(k).toLowerCase(), String(v)); }
      get(k) { const v = this._m.get(String(k).toLowerCase()); return v === undefined ? null : v; }
      has(k) { return this._m.has(String(k).toLowerCase()); }
      delete(k) { return this._m.delete(String(k).toLowerCase()); }
    }
    class VmResponse {
      constructor(body = "", init = {}) {
        this._body = typeof body === "string" ? body : Buffer.from(body).toString("utf8");
        this._status = init.status ?? 200;
        this._headers = new VmHeaders(init.headers || {});
        this._redirected = Boolean(init.redirected);
        this._url = init.url || "https://app.example/api/ok";
        this._type = init.type || "basic";
      }
      get status() { return this._status; }
      get headers() { return this._headers; }
      get redirected() { return this._redirected; }
      get url() { return this._url; }
      get type() { return this._type; }
      clone() { return new VmResponse(this._body, { status: this._status, headers: this._headers, redirected: this._redirected, url: this._url, type: this._type }); }
      async json() { return JSON.parse(this._body); }
      async arrayBuffer() { const b = Buffer.from(this._body, "utf8"); return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength); }
    }
    class VmPerformance {
      now() { return 1000; }
      getEntriesByType(t) { return t === "resource" ? rtEntries : []; }
    }
    const vmFetch = function fetch(url, init) {
      if (fetchImpl) return fetchImpl(url, init, VmResponse);
      return Promise.resolve(new VmResponse("{}", { status: 200 }));
    };
    const vmConsole = { debug: function debug() {}, warn() {}, error() {} };
    const sp = Object.getPrototypeOf(crypto.webcrypto.subtle);
    const nativeRefs = new Set([
      vmFetch, vmConsole.debug, TextEncoder.prototype.encode,
      sp.generateKey, sp.exportKey, sp.importKey, sp.deriveBits, sp.deriveKey, sp.verify, sp.sign, sp.digest,
      crypto.webcrypto.getRandomValues,
      VmHeaders.prototype.set, VmHeaders.prototype.get, VmHeaders.prototype.has,
      VmResponse.prototype.json, VmResponse.prototype.clone, VmResponse.prototype.arrayBuffer,
      VmPerformance.prototype.getEntriesByType, VmPerformance.prototype.now,
    ]);
    const ifrCtx = vm.createContext({ console: { debug: vmConsole.debug }, _nativeRefs: nativeRefs });
    const ifrWin = vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get stack", "encode"]);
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
      constructor(attrs = null) { super(); this._attrs = attrs; }
      attachShadow() { return new ShadowRoot(); }
      getAttribute(n) { return this._attrs && Object.prototype.hasOwnProperty.call(this._attrs, n) ? this._attrs[n] : null; }
      remove() {}
    }
    class Document extends Node {
      constructor() {
        super();
        this.currentScript = null;
        this.baseURI = "https://app.example/";
        this.readyState = readyState;
        this.scripts = { length: 1 };
        this._el = new Element();
        this.body = new Element();
        this.location = { href: "https://app.example/" };
      }
      get documentElement() { return this._el; }
      createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : new Element(); }
      querySelectorAll(sel) {
        if (qsaCounter) qsaCounter.n++;
        if (sel.includes("script[src]") && scriptSrcs.length) return scriptSrcs.map((s) => new Element({ src: s }));
        return [];
      }
      querySelector() { return null; }
      addEventListener() {}
    }
    const ctx = vm.createContext({
      crypto: crypto.webcrypto, SubtleCrypto: sp.constructor,
      TextEncoder, TextDecoder, Headers: VmHeaders, Response: VmResponse, Performance: VmPerformance,
      URL, URLSearchParams, Request, DOMException, console: vmConsole, setTimeout, clearTimeout,
      performance: new VmPerformance(), document: new Document(),
      Document, Node, Element, HTMLIFrameElement, ShadowRoot,
      navigator: { webdriver: false, platform: "Linux x86_64", userAgent: CHROME_UA },
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" },
      fetch: vmFetch, addEventListener() {}, _nativeRefs: nativeRefs,
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get stack", "encode"]);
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
  const makeHs26 = (onApi) => async (url, init, VmResponse) => {
    const sUrl = String(url);
    if (sUrl.endsWith("/__proxysnare/boot")) {
      return new VmResponse(JSON.stringify(eng26.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (sUrl.endsWith("/__proxysnare/handshake")) {
      const body = JSON.parse(init.body);
      const hsBind = crypto.createHash("sha256").update(`${body.guardHash}|${body.cdpActive ? "1" : "0"}|${body.browserProof?.d || ""}`).digest("hex");
      const s = eng26.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: body.clientPubB64, bootToken: body.bootToken, hsBind });
      return new VmResponse(JSON.stringify({ protocol: "PS_ECDH_V2", sessionId: s.sessionId, serverPubB64: s.serverPubB64, saltB64: s.saltB64, canary: s.canary, serverNowMs: s.serverNowMs, serverSigB64: s.serverSigB64 }), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (onApi) onApi(sUrl, init);
    return new VmResponse('{"ok":true}', { status: 200, headers: { "content-type": "application/json", "x-ps-next-canary": "a".repeat(32) } });
  };

  // 1) Security HIGH #1: Unverified callers (data:, blob:, rejected evil.invalid, webpack://) laundering through verified appHelper() MUST emit ce=1 even when !cdpEverDetected!
  let ctx1 = "";
  const vm1 = makeVm26({
    rtEntries: [
      { name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 },
      { name: "https://evil.invalid/pwn.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 200 },
    ],
    fetchImpl: makeHs26((u, init) => { ctx1 = init.headers.get("X-PS-Ctx") || ""; }),
  });
  vm.runInContext(`window.appHelper = function appHelper() { return window.fetch("/api/pay", { method: "POST", body: "{}" }); };`, vm1.ctx, { filename: "https://app.example/app.js" });
  for (const [label, fnFile] of [
    ["data: URI", "data:text/javascript,window.appHelper()"],
    ["blob: URI", "blob:https://app.example/uuid-123"],
    ["rejected evil.invalid", "https://evil.invalid/pwn.js"],
    ["disallowed webpack://", "webpack://evil/pwn.js"],
  ]) {
    await new Promise((r) => setTimeout(r, 0));
    await vm.runInContext(`Promise.resolve().then(() => window.appHelper());`, vm1.ctx, { filename: fnFile });
    assert.ok(ctx1.includes("ce=1"), `${label} calling verified appHelper() when !cdpEverDetected MUST emit ce=1 (got ${ctx1})`);
  }

  // 2) Security HIGH #2: Firefox/Safari Console fabricated same-origin .js AND @-in-path spoofed fn names MUST emit ce=1, while real /@vite/client stays 0-FP ce=0!
  let ctx2 = "";
  const vm2 = makeVm26({
    geckoStack: true,
    rtEntries: [
      { name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 },
      { name: "https://app.example/@vite/client", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 },
    ],
    preLoadHook: `Object.defineProperty(Error.prototype, "stack", Object.getOwnPropertyDescriptor({ get stack() { return globalThis.__s26; } }, "stack"));`,
    fetchImpl: makeHs26((u, init) => { ctx2 = init.headers.get("X-PS-Ctx") || ""; }),
  });
  for (const [label, frame] of [
    ["fabricated same-origin nonexistent.js without redirect", "go@https://app.example/nonexistent.js:1:1"],
    ["spoofed bare URL fn name https://app.example/@x.js", "https://app.example/@x.js:1:45"],
    ["spoofed nested @ fn name a@https://app.example/@x.js", "a@https://app.example/@x.js:1:45"],
  ]) {
    vm2.ctx.__s26 = `captureConsoleEvalFlag@https://app.example/__proxysnare/guard.js:1:1\nproxySnareFetch@https://app.example/__proxysnare/guard.js:1:1\n${frame}`;
    await vm2.ctx.fetch("/api/spoof26", { method: "POST", body: "{}" });
    assert.ok(ctx2.includes("ce=1"), `Firefox/Safari ${label} MUST emit ce=1 (got ${ctx2})`);
  }
  vm2.ctx.__s26 = "captureConsoleEvalFlag@https://app.example/__proxysnare/guard.js:1:1\nproxySnareFetch@https://app.example/__proxysnare/guard.js:1:1\nhttps://app.example/@vite/client:12:4";
  await vm2.ctx.fetch("/api/vite26", { method: "POST", body: "{}" });
  assert.ok(ctx2.includes("ce=0"), `Real RT-registered /@vite/client MUST stay 0-FP ce=0 (got ${ctx2})`);

  // 3) Security HIGH #3: Streaming POST with live 96-bit canary + strippable X-Burp-Header MUST burn single-use nonce so header-fixup replay returns 403!
  const mwBurn = createProxySnareMiddleware({ mode: "strict", protectedPaths: ["/api"] });
  const sBurn = mwBurn.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
  const tsB = String(Date.now());
  const nonceB = "abcdef0123456789abcdef01";
  const ctxB = "ce=0;cdp=0;ug=1;ga=100;ik=0";
  const bodyB = '{"amount":100}';
  const proofB = mwBurn.engine.signRequest({
    sessionKeyHex: sBurn.sessionKeyHex, method: "POST", pathWithQuery: "/api/transfer", body: bodyB,
    seq: "1", ts: tsB, nonce: nonceB, canary: sBurn.canary, ctx: ctxB,
  });
  const sendStreamPost = async (extraHdrs) => {
    const s = new PassThrough();
    s.method = "POST";
    s.url = "/api/transfer";
    s.socket = { remoteAddress: "127.0.0.1" };
    s.headers = makeBrowserHeaders({
      "content-type": "application/json",
      "content-length": String(bodyB.length),
      "sec-fetch-site": "same-origin",
      "sec-fetch-mode": "cors",
      "x-ps-session": sBurn.sessionId,
      "x-ps-seq": "1",
      "x-ps-ts": tsB,
      "x-ps-nonce": nonceB,
      "x-ps-canary": sBurn.canary,
      "x-ps-ctx": ctxB,
      "x-ps-proof": proofB,
      ...extraHdrs,
    });
    s.end(bodyB);
    let status = 200;
    let body = "";
    await mwBurn(s, { headersSent: false, writableEnded: false, setHeader() {}, writeHead(st) { status = st; this.headersSent = true; }, end(b) { body = String(b || ""); this.writableEnded = true; } });
    return { status, body };
  };
  const rBurn1 = await sendStreamPost({ "x-burp-header": "1", "x-caido-id": "1" });
  assert.equal(rBurn1.status, 403, "Streaming POST with X-Burp-Header + X-Caido-Id MUST return 403");
  const rBurn2 = await sendStreamPost({});
  assert.equal(rBurn2.status, 403, "Stripping X-Burp-Header on streaming POST MUST NOT replay to HTTP 200!");
  assert.ok(rBurn2.body.includes("REPEATER_NONCE_REPLAYED"), `Attempt 2 MUST report REPEATER_NONCE_REPLAYED (got ${rBurn2.body})`);

  // 4) Perf MEDIUM #1: Early unread-body 403 rejection sends RFC 9112 Connection: close!
  const srvConn = http.createServer(async (req, res) => {
    const handled = await mwBurn(req, res);
    if (!handled) { res.writeHead(200); res.end("ok"); }
  });
  await new Promise((r) => srvConn.listen(0, "127.0.0.1", r));
  try {
    const rConn = await new Promise((resolve) => {
      const r = http.request(
        {
          host: "127.0.0.1", port: srvConn.address().port, method: "POST", path: "/api/transfer",
          headers: { "User-Agent": CHROME_UA, "Content-Type": "application/json", "Content-Length": "4096", "Connection": "keep-alive" },
        },
        (resp) => {
          resp.resume();
          resp.on("end", () => resolve({ status: resp.statusCode, conn: String(resp.headers.connection || "").toLowerCase() }));
        }
      );
      r.on("error", () => {});
      r.write('{"partial":true}');
    });
    assert.equal(rConn.status, 403);
    assert.equal(rConn.conn, "close", "Early unread-body 403 MUST send Connection: close (RFC 9112 §9.6)!");
  } finally {
    await new Promise((r) => srvConn.close(r));
  }

  // 5) Perf MEDIUM #2: seedInitialScriptOrigins() 100ms throttle actually prevents repeated full-DOM querySelectorAll scans during loading!
  const qsaCounter = { n: 0 };
  const vmThrot = makeVm26({
    readyState: "loading",
    qsaCounter,
    rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
    fetchImpl: makeHs26(),
  });
  const afterLoadQsa = qsaCounter.n;
  await new Promise((r) => setTimeout(r, 0));
  await vm.runInContext(`Promise.all([window.fetch("/api/1"), window.fetch("/api/2"), window.fetch("/api/3")]);`, vmThrot.ctx, { filename: "https://app.example/app.js" });
  assert.equal(qsaCounter.n, afterLoadQsa, `100ms throttle MUST avoid repeated querySelectorAll scans during loading (before=${afterLoadQsa}, after=${qsaCounter.n})`);

  // 6) Perf MEDIUM #3: Express pre-parsed req.body skips JSON.stringify re-serialization when pre-body flood gate rejects!
  let stringified = false;
  const evilBody = { toJSON() { stringified = true; return {}; } };
  let expSt = 200;
  await mwBurn(
    { method: "POST", url: "/api/pay", socket: { remoteAddress: "127.0.0.1" }, _body: true, body: evilBody, headers: { "user-agent": "curl/8.0", "content-type": "application/json" } },
    { headersSent: false, writableEnded: false, setHeader() {}, writeHead(st) { expSt = st; this.headersSent = true; }, end() { this.writableEnded = true; } }
  );
  assert.equal(expSt, 403);
  assert.equal(stringified, false, "Enforcing-mode pre-body flood gate MUST skip JSON.stringify(req.body) on unsigned curl POST!");

  // 7) Security LOW #1 + Security LOW #2: Unified requireBootToken:false STILL enforces bootToken challenge binding, AND Zone.current === null fails Promise integrity!
  const veilbreak = require("../../veilbreak/src/index.js");
  const uNoBt = createUnifiedMiddleware({ mode: "strict", requireBootToken: false, veilbreak });
  let hsNoBtSt = 0;
  await uNoBt(
    {
      method: "POST", url: "/__proxysnare/handshake", socket: { remoteAddress: "127.0.0.1" },
      headers: makeBrowserHeaders({ "content-type": "application/json", "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "accept-language": "en-US" }),
      rawBody: Buffer.from(JSON.stringify({ protocol: "PS_ECDH_V2", clientPubB64: "A".repeat(88), guardHash: uNoBt.guardHash, browserProof: { v: 3, ch: "static", s: 0, f: 0, p: "Linux x86_64", cdp: 0, wr: "", wk: 1, ms: 2, d: crypto.createHash("sha256").update("VB_HS_V3|static|0|0|Linux x86_64|0||1|2").digest("hex") } }), "utf8"),
    },
    { headersSent: false, writableEnded: false, setHeader() {}, writeHead(st) { hsNoBtSt = st; this.headersSent = true; }, end() { this.writableEnded = true; } }
  );
  assert.equal(hsNoBtSt, 403, "Unified enforcing mode with requireBootToken:false MUST still reject missing bootToken so VB_HS_V3 challenge cannot be replayed!");

  const vmZoneNull = makeVm26({ guardOpts: { requireGuardIntegrity: true } });
  vm.runInContext(`
    window.Zone = { current: null };
    Promise.prototype.__zone_symbol__then = Promise.prototype.then;
    Promise.prototype.then = function then(f, r) { return this.__zone_symbol__then(f, r); };
  `, vmZoneNull.ctx);
  assert.equal(vmZoneNull.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", "Zone.current === null MUST NOT be treated as valid Zone.js patch!");
});

test("38. Pass-27 Audit Regressions: V8 CallSite load-time downgrade defense (stackTraceLimit=0 & inherited prepareStackTrace), window.URL intrinsic verification, Safari redirected '@' CDN URLs 0-FP, HEAD redirect recovery & empty 403 body, and U+0130 ASCII-safe HTML injection", async () => {
  const { injectGuardIntoHtml } = require("../src/middleware.js");

  const eng27 = createProxySnareEngine({ mode: "strict", protectedPaths: ["/api"], handshakePowBits: 0 });
  const makeVm27 = ({ guardOpts = {}, rtEntries = [], initScripts = [], geckoStack = false, preLoadHook = "", fetchImpl = null } = {}) => {
    const src = buildBrowserGuardScript({
      basePath: "/__proxysnare",
      protectedPaths: ["/api"],
      serverVerifyPubB64: eng27.serverVerifyPubB64,
      allowDevTools: false,
      blockCdpActive: false,
      blockConsoleEval: true,
      requireGuardIntegrity: true,
      ...guardOpts,
    });
    const VmHeaders = class Headers {
      constructor(init) {
        this._m = new Map();
        if (init instanceof VmHeaders) { for (const [k, v] of init._m) this._m.set(k, v); }
        else if (init && typeof init === "object") { for (const [k, v] of Object.entries(init)) this._m.set(k.toLowerCase(), String(v)); }
      }
      set(k, v) { this._m.set(String(k).toLowerCase(), String(v)); }
      get(k) { const v = this._m.get(String(k).toLowerCase()); return v === undefined ? null : v; }
      has(k) { return this._m.has(String(k).toLowerCase()); }
      delete(k) { return this._m.delete(String(k).toLowerCase()); }
    }
    class VmResponse {
      constructor(body = "", init = {}) {
        this._body = typeof body === "string" ? body : Buffer.from(body).toString("utf8");
        this._status = init.status ?? 200;
        this._headers = new VmHeaders(init.headers || {});
        this._redirected = Boolean(init.redirected);
        this._url = init.url || "https://app.example/api/ok";
        this._type = init.type || "basic";
      }
      get status() { return this._status; }
      get headers() { return this._headers; }
      get redirected() { return this._redirected; }
      get url() { return this._url; }
      get type() { return this._type; }
      clone() { return new VmResponse(this._body, { status: this._status, headers: this._headers, redirected: this._redirected, url: this._url, type: this._type }); }
      async json() { return JSON.parse(this._body); }
      async arrayBuffer() { const b = Buffer.from(this._body, "utf8"); return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength); }
    }
    class VmPerformance {
      now() { return 1000; }
      getEntriesByType(t) { return t === "resource" ? rtEntries : []; }
    }
    const vmFetch = function fetch(url, init) {
      if (fetchImpl) return fetchImpl(url, init, VmResponse);
      return Promise.resolve(new VmResponse("{}", { status: 200 }));
    };
    const vmConsole = { debug: function debug() {}, warn() {}, error() {} };
    const sp = Object.getPrototypeOf(crypto.webcrypto.subtle);
    const nativeRefs = new Set([
      vmFetch, vmConsole.debug, TextEncoder.prototype.encode,
      sp.generateKey, sp.exportKey, sp.importKey, sp.deriveBits, sp.deriveKey, sp.verify, sp.sign, sp.digest,
      crypto.webcrypto.getRandomValues,
      VmHeaders.prototype.set, VmHeaders.prototype.get, VmHeaders.prototype.has,
      VmResponse.prototype.json, VmResponse.prototype.clone, VmResponse.prototype.arrayBuffer,
      VmPerformance.prototype.getEntriesByType, VmPerformance.prototype.now,
    ]);
    const ifrCtx = vm.createContext({ console: { debug: vmConsole.debug }, _nativeRefs: nativeRefs });
    const ifrWin = vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get stack", "encode"]);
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
      constructor(attrs = null) { super(); this._attrs = attrs; }
      attachShadow() { return new ShadowRoot(); }
      getAttribute(k) { return this._attrs && k in this._attrs ? this._attrs[k] : null; }
      remove() {}
    }
    class Document extends Node {
      constructor() { super(); this.currentScript = null; this.baseURI = "https://app.example/"; this.readyState = "complete"; this._el = new Element(); this.body = new Element(); this.location = { href: "https://app.example/" }; }
      get documentElement() { return this._el; }
      createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : new Element(); }
      querySelectorAll(sel) {
        if (sel.includes("script[src]") && initScripts.length) return initScripts.map((s) => new Element({ src: s }));
        return [];
      }
      querySelector() { return null; }
      addEventListener() {}
    }
    const ctx = vm.createContext({
      crypto: crypto.webcrypto, SubtleCrypto: sp.constructor,
      TextEncoder, TextDecoder, Headers: VmHeaders, Response: VmResponse, Performance: VmPerformance,
      URL, URLSearchParams, Request, DOMException, console: vmConsole, setTimeout, clearTimeout,
      performance: new VmPerformance(), document: new Document(),
      Document, Node, Element, HTMLIFrameElement, ShadowRoot,
      navigator: { webdriver: false, platform: "Linux x86_64", userAgent: CHROME_UA },
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" },
      fetch: vmFetch, addEventListener() {}, _nativeRefs: nativeRefs,
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "Event", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get stack", "encode"]);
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

  // 1) Security HIGH #1: Pre-load Error.stackTraceLimit = 0 still captures CallSite cleanly (and restores 0), while inherited Function.prototype.prepareStackTrace fails closed as TAMPERED_GUARD!
  let stl0Ctx = "";
  const vmStl0 = makeVm27({
    preLoadHook: `Error.stackTraceLimit = 0;`,
    rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
    fetchImpl: async (url, init, VmResponse) => {
      const sUrl = String(url);
      if (sUrl.endsWith("/boot")) return new VmResponse(JSON.stringify(eng27.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
      if (sUrl.endsWith("/handshake")) {
        const b = JSON.parse(init.body);
        const hsBind = crypto.createHash("sha256").update(`${b.guardHash}|${b.cdpActive ? "1" : "0"}|`).digest("hex");
        const s = eng27.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: b.clientPubB64, bootToken: b.bootToken, hsBind });
        return new VmResponse(JSON.stringify({ protocol: "PS_ECDH_V2", sessionId: s.sessionId, serverPubB64: s.serverPubB64, saltB64: s.saltB64, canary: s.canary, serverNowMs: s.serverNowMs, serverSigB64: s.serverSigB64 }), { status: 200, headers: { "content-type": "application/json" } });
      }
      stl0Ctx = init.headers.get("X-PS-Ctx") || "";
      return new VmResponse("{}", { status: 200, headers: { "x-ps-next-canary": "a".repeat(32) } });
    },
  });
  vm.runInContext(`Error.stackTraceLimit = 10;`, vmStl0.ctx);
  await vm.runInContext(`eval('window.fetch("/api/stl0", { method: "POST", body: "{}" })\\n//# sourceURL=https://app.example/app.js');`, vmStl0.ctx);
  assert.ok(stl0Ctx.includes("ce=1"), `Pre-load Error.stackTraceLimit=0 MUST NOT downgrade V8 CallSite capture (got ${stl0Ctx})`);

  const vmInhPst = makeVm27({ preLoadHook: `Function.prototype.prepareStackTrace = undefined;` });
  vm.runInContext(`delete Function.prototype.prepareStackTrace;`, vmInhPst.ctx);
  assert.equal(vmInhPst.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", "Pre-load inherited Function.prototype.prepareStackTrace MUST fail closed as TAMPERED_GUARD even after microtask cleanup!");

  // 2) Security MEDIUM #1: Pre-load window.URL wrapper spoofing .origin MUST fail closed as TAMPERED_GUARD!
  const vmUrlSpoof = makeVm27({
    preLoadHook: `
      const RealURL = window.URL;
      window.URL = function FakeURL(u, b) {
        const inst = new RealURL(u, b);
        Object.defineProperty(inst, "origin", { value: "https://app.example" });
        return inst;
      };
    `,
  });
  assert.equal(vmUrlSpoof.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", "Pre-load window.URL wrapper MUST fail closed as TAMPERED_GUARD!");

  // 3) Availability: Safari/Firefox 302-redirected CDN '@' URLs (alpinejs@3.14.1/dist/cdn.min.js) stay 0-FP ce=0!
  let safRedirAtCtx = "";
  const vmSafAt = makeVm27({
    geckoStack: true,
    guardOpts: { requireGuardIntegrity: false },
    initScripts: ["https://unpkg.com/alpinejs"],
    rtEntries: [{ name: "https://unpkg.com/alpinejs", initiatorType: "script", transferSize: 0, responseStart: 0, encodedBodySize: 0, decodedBodySize: 0, responseEnd: 15 }],
    preLoadHook: `Object.defineProperty(Error.prototype, "stack", Object.getOwnPropertyDescriptor({ get stack() { return globalThis.__atS; } }, "stack"));`,
    fetchImpl: async (url, init, VmResponse) => {
      const sUrl = String(url);
      if (sUrl.endsWith("/boot")) return new VmResponse(JSON.stringify(eng27.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
      if (sUrl.endsWith("/handshake")) {
        const b = JSON.parse(init.body);
        const hsBind = crypto.createHash("sha256").update(`${b.guardHash}|${b.cdpActive ? "1" : "0"}|`).digest("hex");
        const s = eng27.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: b.clientPubB64, bootToken: b.bootToken, hsBind });
        return new VmResponse(JSON.stringify({ protocol: "PS_ECDH_V2", sessionId: s.sessionId, serverPubB64: s.serverPubB64, saltB64: s.saltB64, canary: s.canary, serverNowMs: s.serverNowMs, serverSigB64: s.serverSigB64 }), { status: 200, headers: { "content-type": "application/json" } });
      }
      safRedirAtCtx = init.headers.get("X-PS-Ctx") || "";
      return new VmResponse("{}", { status: 200, headers: { "x-ps-next-canary": "a".repeat(32) } });
    },
  });
  vmSafAt.ctx.__atS = "captureConsoleEvalFlag@https://app.example/__proxysnare/guard.js:1:1\nproxySnareFetch@https://app.example/__proxysnare/guard.js:1:1\nhttps://unpkg.com/alpinejs@3.14.1/dist/cdn.min.js:12:4";
  await vmSafAt.ctx.fetch("/api/alpine-at", { method: "POST", body: "{}" });
  assert.ok(safRedirAtCtx.includes("ce=0"), `Safari 302-redirected CDN '@' URL (alpinejs@3.14.1/dist/cdn.min.js) MUST stay 0-FP ce=0 (got ${safRedirAtCtx})`);

  const bigBody = "A".repeat(5000);
  let nodeBigV;
  let bigHashCalls = 0;
  let ctrlHashCalls = 0;
  const origCreateHash27 = crypto.createHash;
  crypto.createHash = function countingCreateHash(...args) {
    bigHashCalls += 1;
    return origCreateHash27.apply(this, args);
  };
  try {
    for (let i = 0; i < 4; i++) {
      nodeBigV = eng27.inspectRequest({ method: "POST", url: "/api/upload", ip: "198.51.100.7", headers: makeBrowserHeaders({ "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors" }), body: bigBody });
    }
  } finally {
    crypto.createHash = origCreateHash27;
  }
  assert.equal(bigHashCalls, 0, `Pass-36 #1: 5KB already-blocked unsigned POSTs MUST skip burst hashing completely (crypto.createHash calls=${bigHashCalls})`);
  assert.equal(nodeBigV.blocked, true, "5KB unsigned protected POST MUST be blocked in strict mode");
  assert.equal(nodeBigV.score, 8, `5KB already-blocked POST MUST skip burst SHA-256 and score exactly 8 (got ${nodeBigV.score})`);
  assert.deepEqual(nodeBigV.reasons.map((r) => r.code), ["REPEATER_PROOF_MISSING"], "5KB already-blocked POST MUST report only REPEATER_PROOF_MISSING (no REPEATER_BURST_REPLAY)");
  crypto.createHash = function countingCtrlHash(...args) {
    ctrlHashCalls += 1;
    return origCreateHash27.apply(this, args);
  };
  try {
    eng27.inspectRequest({ method: "POST", url: "/api/upload", ip: "198.51.100.8", headers: makeBrowserHeaders({ "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors" }), body: "small-body" });
  } finally {
    crypto.createHash = origCreateHash27;
  }
  assert.ok(ctrlHashCalls > 0, "Pass-36 #1: Positive control small unsigned POST MUST exercise burst hashing path");

  const mwHead = createProxySnareMiddleware({ mode: "strict", protectedPaths: ["/api"] });
  const sHead = mwHead.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
  const tsH = String(Date.now());
  const nonceH = "0123456789abcdef01234567";
  const ctxH = "ce=0;cdp=0;ug=0;ga=999999;ik=0";
  const proofH = mwHead.engine.signRequest({ sessionKeyHex: sHead.sessionKeyHex, method: "HEAD", pathWithQuery: "/api/old", body: "", seq: "1", ts: tsH, nonce: nonceH, canary: sHead.canary, ctx: ctxH });
  const headHdrs = makeBrowserHeaders({ "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "x-ps-session": sHead.sessionId, "x-ps-seq": "1", "x-ps-ts": tsH, "x-ps-nonce": nonceH, "x-ps-canary": sHead.canary, "x-ps-ctx": ctxH, "x-ps-proof": proofH });
  await mwHead({ method: "HEAD", url: "/api/old", socket: { remoteAddress: "127.0.0.1" }, headers: headHdrs }, { headersSent: false, writableEnded: false, setHeader() {}, writeHead() {}, end() {} });
  let headStatus = 0, headBody = "UNSET", headOutHdrs = {};
  await mwHead(
    { method: "HEAD", url: "/api/new", socket: { remoteAddress: "127.0.0.1" }, headers: headHdrs },
    { headersSent: false, writableEnded: false, setHeader() {}, writeHead(st, h) { headStatus = st; headOutHdrs = h || {}; this.headersSent = true; }, end(b) { headBody = b === undefined ? "" : String(b); this.writableEnded = true; } }
  );
  assert.equal(headStatus, 403);
  assert.equal(headOutHdrs["X-PS-Redirect-Get"], "1", "Redirected HEAD MUST emit X-PS-Redirect-Get: 1!");
  assert.equal(headBody, "", "Blocked HEAD 403 MUST send zero body bytes (RFC 9110 §9.3.2)!");

  // 5) Security LOW #1: Turkish U+0130 ('İ') before <head> MUST NOT split <title>!
  const trHtml = "<!doctype html><!-- \u0130stanbul --><head><title>Test</title></head><body></body>";
  const injectedTr = injectGuardIntoHtml(trHtml, "/__proxysnare");
  assert.ok(injectedTr.includes("<head><script src=\"/__proxysnare/guard.js"), "guard.js MUST inject cleanly right after <head>!");
  assert.ok(injectedTr.includes("</script><title>Test</title>"), `U+0130 MUST NOT split <title> (got ${injectedTr})`);
});

test("39. Pass-28 Audit Regressions: delete window.Response/ArrayBuffer/FakeXHR tamper, Safari Sec-Fetch-* bootstrap gating, header-then-hold freshnessMs & bodyReadTimeoutMs, Firefox redirected @version eval 0-FP, buffered PO navCutoff & importmap seeding, fast 4KB/64KB HTML injection, & parseReqBody:false", async () => {
  const { buildBrowserGuardScript, computeGuardIntegrity } = require("../src/browser-guard");
  const { injectGuardIntoHtml } = require("../src/middleware");
  const eng28 = createProxySnareEngine({ mode: "strict", protectedPaths: ["/api"] });

  const makeVm28 = ({
    preLoadHook = "",
    geckoStack = false,
    rtEntries = [],
    navEntries = [],
    readyState = "complete",
    importMaps = [],
    delayPoFlush = false,
    onFetch = null,
  } = {}) => {
    const src = buildBrowserGuardScript({
      mode: "strict",
      serverEcdsaPubB64: eng28.ecdsaPublicKeyB64,
      protectedPaths: ["/api"],
      requireGuardIntegrity: true,
      failClosedOnTamper: true,
      blockConsoleEval: true,
      blockCdpActive: true,
      allowDevTools: false,
    });
    const expHash = computeGuardIntegrity(src).guardHash;
    const sp = crypto.webcrypto.subtle;
    const sMethods = ["generateKey", "exportKey", "importKey", "deriveBits", "deriveKey", "sign", "verify", "digest"];
    const origTeEncode = TextEncoder.prototype.encode;
    const VmTextEncoder = class TextEncoder { constructor() { this._te = new globalThis.TextEncoder(); } encode(s) { return origTeEncode.call(this._te, s); } }
    const origHdrSet = Headers.prototype.set;
    const origHdrGet = Headers.prototype.get;
    const origHdrHas = Headers.prototype.has;
    const VmHeaders = class Headers {
      constructor(i) { this._h = new globalThis.Headers(i); }
      set(k, v) { return origHdrSet.call(this._h, k, v); }
      get(k) { return origHdrGet.call(this._h, k); }
      has(k) { return origHdrHas.call(this._h, k); }
      delete(k) { return globalThis.Headers.prototype.delete.call(this._h, k); }
    }
    class VmResponse {
      constructor(b, init = {}) { this._r = new Response(b, init); this._st = init.status || 200; this._h = new VmHeaders(init.headers || {}); }
      get status() { return this._st; }
      get headers() { return this._h; }
      get redirected() { return false; }
      get url() { return ""; }
      get type() { return "basic"; }
      json() { return this._r.json(); }
      arrayBuffer() { return this._r.arrayBuffer(); }
      clone() { return new VmResponse(this._r.clone(), { status: this._st }); }
    }
    const VmXHR = class XMLHttpRequest {
      constructor() { this._rs = 0; this._st = 0; this._rUrl = ""; }
      get readyState() { return this._rs; }
      get status() { return this._st; }
      get responseURL() { return this._rUrl; }
      getResponseHeader() { return null; }
      open() {}
      setRequestHeader() {}
      send() {}
      abort() {}
    };
    const vmFetch = async function fetch(url, init) {
      const sUrl = String(url);
      if (sUrl.endsWith("/__proxysnare/boot")) {
        return new VmResponse(JSON.stringify(eng28.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
      }
      if (sUrl.endsWith("/__proxysnare/handshake")) {
        const body = JSON.parse(init.body);
        const hsBind = crypto.createHash("sha256").update(`${body.guardHash}|${body.cdpActive ? "1" : "0"}|${body.browserProof?.d || ""}`).digest("hex");
        const s = eng28.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: body.clientPubB64, bootToken: body.bootToken, hsBind });
        return new VmResponse(JSON.stringify({ protocol: "PS_ECDH_V2", sessionId: s.sessionId, serverPubB64: s.serverPubB64, saltB64: s.saltB64, canary: s.canary, serverNowMs: s.serverNowMs, serverSigB64: s.serverSigB64 }), { status: 200, headers: { "content-type": "application/json" } });
      }
      if (onFetch) onFetch(sUrl, init);
      return new VmResponse("{}", { status: 200, headers: { "content-type": "application/json", "x-ps-next-canary": "a".repeat(32) } });
    };
    const vmConsole = { debug: function debug() {}, error: function error() {}, warn: function warn() {} };
    const vmPerf = {
      now: function now() { return 1000; },
      getEntriesByType: function getEntriesByType(t) {
        if (t === "resource") return rtEntries;
        if (t === "navigation") return navEntries;
        return [];
      },
    };
    let poCb = null;
    const VmPerformanceObserver = class PerformanceObserver {
      constructor(cb) { poCb = cb; }
      observe() { if (!delayPoFlush && poCb && rtEntries.length) poCb({ getEntries: () => rtEntries }); }
      takeRecords() { return []; }
      disconnect() {}
    }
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
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "PerformanceObserver", "observe", "takeRecords", "disconnect", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get readyState", "get responseURL", "getResponseHeader", "open", "send", "setRequestHeader", "stack", "get stack"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        class Response { json() {} clone() {} arrayBuffer() {} get status() { return 200; } get headers() { return null; } }
        class XMLHttpRequest {}
        class CryptoKey {}
        class Document {}
        class Node {}
        globalThis.Response = Response;
        globalThis.XMLHttpRequest = XMLHttpRequest;
        globalThis.CryptoKey = CryptoKey;
        globalThis.Document = Document;
        globalThis.Node = Node;
        ${geckoStack ? 'Object.defineProperty(Error.prototype, "stack", { configurable: true, get: function stack() { return ""; } });' : ""}
        return globalThis;
      })();`,
      ifrCtx
    );
    class ShadowRoot { appendChild(c) { return c; } }
    class HTMLIFrameElement { get contentWindow() { return ifrWin; } remove() {} }
    class Node { appendChild(c) { return c; } }
    class Element extends Node { get shadowRoot() { return null; } attachShadow() { return new ShadowRoot(); } getAttribute() { return null; } remove() {} }
    class Document extends Node {
      constructor() { super(); this.currentScript = null; this.baseURI = "https://app.example/"; this.readyState = readyState; this.scripts = []; this._el = new Element(); }
      get documentElement() { return this._el; }
      createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : new Element(); }
      querySelectorAll(sel) {
        if (sel === 'script[type="importmap"]') return importMaps.map((txt) => ({ textContent: txt }));
        return [];
      }
      querySelector() { return null; }
      addEventListener() {}
    }
    const docInst = new Document();
    const ctx = vm.createContext({
      crypto: crypto.webcrypto,
      SubtleCrypto: sp.constructor,
      CryptoKey: crypto.webcrypto.CryptoKey || class CryptoKey {},
      TextEncoder: VmTextEncoder,
      TextDecoder,
      Headers: VmHeaders,
      Response: VmResponse,
      XMLHttpRequest: VmXHR,
      PerformanceObserver: VmPerformanceObserver,
      URL, URLSearchParams, Request, console: vmConsole, setTimeout, clearTimeout,
      performance: vmPerf,
      navigator: { webdriver: false, userAgent: CHROME_UA },
      document: docInst,
      Document, Node, Element, HTMLIFrameElement, ShadowRoot,
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" },
      fetch: vmFetch,
      addEventListener() {},
      _nativeRefs: nativeRefs,
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "PerformanceObserver", "observe", "takeRecords", "disconnect", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get readyState", "get responseURL", "getResponseHeader", "open", "send", "setRequestHeader", "stack", "get stack"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        ${geckoStack ? 'Object.defineProperty(Error.prototype, "stack", { configurable: true, get: function stack() { return globalThis.__mockStack || ""; } });' : ""}
      })();`,
      ctx
    );
    if (preLoadHook) vm.runInContext(preLoadHook, ctx);
    vm.runInContext(src, ctx);
    return { ctx, expHash, docInst, flushPo: (ents) => { if (poCb) poCb({ getEntries: () => ents || rtEntries }); } };
  };

  // Baseline clean VM passes guardHash
  const vmClean = makeVm28();
  assert.equal(vmClean.ctx.ProxySnare.guardHash(), vmClean.expHash, "Clean Pass-28 VM MUST match expected guardHash!");

  // 1) Security HIGH #1: Pre-load delete window.Response / delete window.ArrayBuffer / FakeXHR subclass MUST fail closed as TAMPERED_GUARD!
  for (const [label, hook] of [
    ["delete window.Response", `delete window.Response;`],
    ["delete window.ArrayBuffer", `delete window.ArrayBuffer;`],
    ["FakeXHR subclass", `class FakeXHR extends XMLHttpRequest {} window.XMLHttpRequest = FakeXHR;`],
  ]) {
    const v = makeVm28({ preLoadHook: hook });
    assert.equal(v.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", `${label} MUST fail closed as TAMPERED_GUARD!`);
  }

  // 2) Availability HIGH #1: Firefox eval/Function frame from 302-redirected @version CDN script (Alpine.js) MUST emit ce=0 (0-FP)!
  let alpineCtx = "";
  const vmAlpine = makeVm28({
    geckoStack: true,
    rtEntries: [{ name: "https://unpkg.com/alpinejs", initiatorType: "script", redirectEnd: 12, startTime: 10, responseStatus: 200 }],
    navEntries: [{ loadEventStart: 100, loadEventEnd: 120 }],
    onFetch: (_u, init) => { alpineCtx = (typeof init?.headers?.get === "function" ? init.headers.get("X-PS-Ctx") : init?.headers?.["X-PS-Ctx"]) || ""; },
  });
  vmAlpine.ctx.__mockStack =
    "fetch@https://app.example/__proxysnare/guard.js:1:1\n" +
    "anonymous@https://unpkg.com/alpinejs@3.14.1/dist/cdn.min.js line 1 > Function:3:8\n" +
    "init@https://unpkg.com/alpinejs@3.14.1/dist/cdn.min.js:1:200";
  await new Promise((r) => setTimeout(r, 0));
  await vm.runInContext(`Promise.resolve().then(() => fetch("https://app.example/api/data"))`, vmAlpine.ctx);
  assert.ok(alpineCtx.startsWith("ce=0;cdp=0;"), `Firefox 302-redirected Alpine eval frame MUST emit ce=0;cdp=0 (got ${alpineCtx})`);

  // 3) Availability MEDIUM #2A: Buffered PerformanceObserver firing AFTER readyState==="complete" trusts pre-load CDN ES module (startTime<=loadEventEnd) while rejecting post-load injected script (startTime>loadEventEnd)!
  let poCtxPre = "";
  let poCtxPost = "";
  const vmPo = makeVm28({
    geckoStack: true,
    readyState: "complete",
    delayPoFlush: true,
    rtEntries: [
      { name: "https://esm.sh/axios@1.7.0/es2022/axios.mjs", initiatorType: "script", startTime: 25, responseStatus: 200 },
      { name: "https://evil.example/injected.js", initiatorType: "script", startTime: 250, responseStatus: 200 },
    ],
    navEntries: [{ loadEventStart: 100, loadEventEnd: 120 }],
    onFetch: (u, init) => {
      const ctxVal = (typeof init?.headers?.get === "function" ? init.headers.get("X-PS-Ctx") : init?.headers?.["X-PS-Ctx"]) || "";
      if (u.includes("pre")) poCtxPre = ctxVal;
      else poCtxPost = ctxVal;
    },
  });
  // Flush buffered PerformanceObserver AFTER document.readyState is already "complete"!
  vmPo.flushPo();
  vmPo.ctx.__mockStack = "fetch@https://app.example/__proxysnare/guard.js:1:1\nreq@https://esm.sh/axios@1.7.0/es2022/axios.mjs:10:5";
  await new Promise((r) => setTimeout(r, 0));
  await vm.runInContext(`Promise.resolve().then(() => fetch("https://app.example/api/pre"))`, vmPo.ctx);
  assert.ok(poCtxPre.startsWith("ce=0;cdp=0;"), `Pre-load CDN ES module delivered after readyState='complete' MUST stay 0-FP (got ${poCtxPre})`);
  vmPo.ctx.__mockStack = "fetch@https://app.example/__proxysnare/guard.js:1:1\nhack@https://evil.example/injected.js:1:1";
  await new Promise((r) => setTimeout(r, 0));
  await vm.runInContext(`Promise.resolve().then(() => fetch("https://app.example/api/post"))`, vmPo.ctx);
  assert.ok(poCtxPost.startsWith("ce=1;"), `Post-load injected untrusted script (startTime>loadEventEnd) MUST STILL emit ce=1 (got ${poCtxPost})`);

  // 4) Availability MEDIUM #2B: <script type="importmap"> seeds CDN origin for dynamic import() after page load!
  let imCtx = "";
  const vmIm = makeVm28({
    geckoStack: true,
    readyState: "complete",
    importMaps: [JSON.stringify({ imports: { axios: "https://esm.sh/axios@1.7.0/es2022/axios.mjs" } })],
    rtEntries: [{ name: "https://esm.sh/axios@1.7.0/es2022/axios.mjs", initiatorType: "script", startTime: 500, responseStatus: 200 }],
    navEntries: [{ loadEventStart: 100, loadEventEnd: 120 }],
    onFetch: (_u, init) => { imCtx = (typeof init?.headers?.get === "function" ? init.headers.get("X-PS-Ctx") : init?.headers?.["X-PS-Ctx"]) || ""; },
  });
  vmIm.ctx.__mockStack = "fetch@https://app.example/__proxysnare/guard.js:1:1\nrun@https://esm.sh/axios@1.7.0/es2022/axios.mjs:5:2";
  await new Promise((r) => setTimeout(r, 0));
  await vm.runInContext(`Promise.resolve().then(() => fetch("https://app.example/api/im"))`, vmIm.ctx);
  assert.ok(imCtx.startsWith("ce=0;cdp=0;"), `Dynamic import() from <script type="importmap"> origin MUST stay 0-FP (got ${imCtx})`);

  // 5) Security MEDIUM #3: Safari 16.4+ explicit Sec-Fetch-* headers enforced on wildcard '/' reverse proxy!
  const up28 = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end("<!doctype html><html><head></head><body>home</body></html>");
  });
  await new Promise((r) => up28.listen(0, "127.0.0.1", r));
  const ps28 = createProxySnareServer({
    target: `http://127.0.0.1:${up28.address().port}`,
    mode: "strict",
    protectedPaths: ["/"],
  });
  const ps28Url = await ps28.listen(0, "127.0.0.1");
  const safUa = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15";
  const reqRaw = (headers) => new Promise((resolve, reject) => {
    const u = new URL(`${ps28Url}/`);
    const r = http.request({ hostname: u.hostname, port: u.port, path: "/", method: "GET", headers }, (resp) => {
      const ch = [];
      resp.on("data", (c) => ch.push(c));
      resp.on("end", () => resolve({ status: resp.statusCode, body: Buffer.concat(ch).toString("utf8") }));
    });
    r.on("error", reject);
    r.end();
  });
  try {
    const safNav = await reqRaw({ "User-Agent": safUa, Accept: "text/html", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Sec-Fetch-Site": "none" });
    assert.equal(safNav.status, 200, "Safari 16.4+ HTML navigation MUST be allowed!");
    const safOld = await reqRaw({ "User-Agent": safUa, Accept: "text/html" });
    assert.equal(safOld.status, 200, "Safari <16.4 HTML navigation without Sec-Fetch-* MUST be allowed!");
    const safCors = await reqRaw({ "User-Agent": safUa, Accept: "text/html", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty", "Sec-Fetch-Site": "same-origin" });
    assert.equal(safCors.status, 403, "Safari 16.4+ Sec-Fetch-Mode:cors on wildcard '/' MUST be blocked (403)!");
    const safXFrame = await reqRaw({ "User-Agent": safUa, Accept: "text/html", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "iframe", "Sec-Fetch-Site": "cross-site" });
    assert.equal(safXFrame.status, 403, "Safari 16.4+ cross-site iframe on wildcard '/' MUST be blocked (403)!");
  } finally {
    await ps28.close();
    await new Promise((r) => up28.close(r));
  }

  // 6) Security MEDIUM #4: Header-then-hold streaming POST MUST trigger INTERCEPT_HOLD_OR_STALE_REPLAY & bounded bodyReadTimeoutMs returns 408!
  const mwHold = createProxySnareMiddleware({ mode: "strict", protectedPaths: ["/api"], freshnessMs: 120, bodyReadTimeoutMs: 90, parseReqBody: false });
  const srvHold = http.createServer(async (req, res) => {
    const handled = await mwHold(req, res);
    if (handled) return;
    // Verify parseReqBody:false skipped defining lazy req.body getter while stream still replays!
    const hasOwnBodyDesc = Boolean(Object.getOwnPropertyDescriptor(req, "body"));
    const chunks = [];
    for await (const c of req) chunks.push(c);
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ ok: true, hasOwnBodyDesc, rawLen: Buffer.concat(chunks).length }));
  });
  await new Promise((r) => srvHold.listen(0, "127.0.0.1", r));
  const holdPort = srvHold.address().port;
  try {
    const sHold = mwHold.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    const bodyStr = JSON.stringify({ x: 1 });
    // First, fast valid POST verifies parseReqBody:false + stream replay
    const ts1 = String(Date.now());
    const n1 = "111122223333444455556666";
    const ctx1 = "ce=0;cdp=0;ug=1;ga=10;ik=0";
    const p1 = mwHold.engine.signRequest({ sessionKeyHex: sHold.sessionKeyHex, method: "POST", pathWithQuery: "/api/item", body: bodyStr, seq: "1", ts: ts1, nonce: n1, canary: sHold.canary, ctx: ctx1 });
    const fastRes = await new Promise((resolve, reject) => {
      const r = http.request({
        hostname: "127.0.0.1", port: holdPort, path: "/api/item", method: "POST",
        headers: makeBrowserHeaders({ "content-type": "application/json", "content-length": String(Buffer.byteLength(bodyStr)), "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "x-ps-session": sHold.sessionId, "x-ps-seq": "1", "x-ps-ts": ts1, "x-ps-nonce": n1, "x-ps-canary": sHold.canary, "x-ps-ctx": ctx1, "x-ps-proof": p1 }),
      }, (resp) => {
        const ch = []; resp.on("data", (c) => ch.push(c));
        resp.on("end", () => resolve({ status: resp.statusCode, headers: resp.headers, json: JSON.parse(Buffer.concat(ch).toString("utf8")) }));
      });
      r.on("error", reject);
      r.end(bodyStr);
    });
    assert.equal(fastRes.status, 200);
    assert.equal(fastRes.json.hasOwnBodyDesc, false, "parseReqBody:false MUST NOT define lazy req.body getter!");
    assert.equal(fastRes.json.rawLen, Buffer.byteLength(bodyStr), "parseReqBody:false MUST still replay request stream!");

    // Second, send headers immediately with fresh ts2, hold final byte 160ms (>120ms freshnessMs) -> MUST block with INTERCEPT_HOLD_OR_STALE_REPLAY!
    const mwHold2 = createProxySnareMiddleware({ mode: "strict", protectedPaths: ["/api"], freshnessMs: 120, bodyReadTimeoutMs: 500 });
    const srvHold2 = http.createServer(async (req, res) => { if (!(await mwHold2(req, res))) { res.writeHead(200); res.end("ok"); } });
    await new Promise((r) => srvHold2.listen(0, "127.0.0.1", r));
    try {
      const s2 = mwHold2.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const ts2 = String(Date.now());
      const n2 = "aaaa22223333444455556666";
      const p2 = mwHold2.engine.signRequest({ sessionKeyHex: s2.sessionKeyHex, method: "POST", pathWithQuery: "/api/item", body: bodyStr, seq: "1", ts: ts2, nonce: n2, canary: s2.canary, ctx: ctx1 });
      const heldRes = await new Promise((resolve, reject) => {
        const r = http.request({
          hostname: "127.0.0.1", port: srvHold2.address().port, path: "/api/item", method: "POST",
          headers: makeBrowserHeaders({ "content-type": "application/json", "content-length": String(Buffer.byteLength(bodyStr)), "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "x-ps-session": s2.sessionId, "x-ps-seq": "1", "x-ps-ts": ts2, "x-ps-nonce": n2, "x-ps-canary": s2.canary, "x-ps-ctx": ctx1, "x-ps-proof": p2 }),
        }, (resp) => {
          const ch = []; resp.on("data", (c) => ch.push(c));
          resp.on("end", () => resolve({ status: resp.statusCode, json: JSON.parse(Buffer.concat(ch).toString("utf8")) }));
        });
        r.on("error", reject);
        r.write(bodyStr.slice(0, -1));
        setTimeout(() => r.end(bodyStr.slice(-1)), 160);
      });
      assert.equal(heldRes.status, 403, "Header-then-hold streaming POST MUST NOT bypass freshnessMs!");
      assert.ok(heldRes.json.reasons.includes("INTERCEPT_HOLD_OR_STALE_REPLAY"), `Expected INTERCEPT_HOLD_OR_STALE_REPLAY (got ${JSON.stringify(heldRes.json)})`);
    } finally {
      await new Promise((r) => srvHold2.close(r));
    }

    // Third, stall body past bodyReadTimeoutMs (90ms) -> MUST return 408 REQUEST_BODY_TIMEOUT + Connection: close!
    const nextCanary = fastRes.headers["x-ps-next-canary"];
    const ts3 = String(Date.now());
    const n3 = "bbbb22223333444455556666";
    const p3 = mwHold.engine.signRequest({ sessionKeyHex: sHold.sessionKeyHex, method: "POST", pathWithQuery: "/api/item", body: bodyStr, seq: "2", ts: ts3, nonce: n3, canary: nextCanary, ctx: ctx1 });
    const timeoutRes = await new Promise((resolve, reject) => {
      const r = http.request({
        hostname: "127.0.0.1", port: holdPort, path: "/api/item", method: "POST",
        headers: makeBrowserHeaders({ "content-type": "application/json", "content-length": String(Buffer.byteLength(bodyStr)), "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "x-ps-session": sHold.sessionId, "x-ps-seq": "2", "x-ps-ts": ts3, "x-ps-nonce": n3, "x-ps-canary": nextCanary, "x-ps-ctx": ctx1, "x-ps-proof": p3 }),
      }, (resp) => {
        const ch = []; resp.on("data", (c) => ch.push(c));
        resp.on("end", () => resolve({ status: resp.statusCode, conn: resp.headers.connection, json: JSON.parse(Buffer.concat(ch).toString("utf8")) }));
      });
      r.on("error", () => {});
      r.write("{");
    });
    assert.equal(timeoutRes.status, 408, "Stalled body past bodyReadTimeoutMs MUST return 408!");
    assert.equal(timeoutRes.json.error, "REQUEST_BODY_TIMEOUT");
    assert.equal(timeoutRes.conn, "close", "408 unread-body response MUST include Connection: close!");
  } finally {
    await new Promise((r) => srvHold.close(r));
  }

  // 7) Performance MEDIUM #1: 4KB / 64KB / >64KB & Kelvin U+212A + Turkish U+0130 HTML injection parity
  for (const padLen of [100, 6000, 70000]) {
    const htmlPad = `<!doctype html><!-- \u0130\u212A${"x".repeat(padLen)} --><head><title>P</title></head><body></body>`;
    const inj = injectGuardIntoHtml(htmlPad, "/__proxysnare");
    assert.ok(inj.includes('<head><script src="/__proxysnare/guard.js'), `guard.js MUST inject after <head> for padLen=${padLen}`);
    assert.ok(inj.includes("</script><title>P</title>"), `HTML injection MUST NOT split <title> for padLen=${padLen}`);
  }
});

test("40. Pass-29 Audit Regressions: post-load untrusted <script> cannot poison trustedScriptOrigins/redirect heuristics, pre-existing Error.prepareStackTrace V8 0-FP, expanded IPv4-mapped IPv6 trustProxy, macOS Cmd+Option ev.code shortcut, & Vite non-root base", async () => {
  const { buildBrowserGuardScript, computeGuardIntegrity } = require("../src/browser-guard");
  const eng29 = createProxySnareEngine({ mode: "strict", protectedPaths: ["/api"], trustProxy: ["0:0:0:0:0:ffff:10.0.0.1", "::ffff:0a00:0002"] });

  // 1) Security LOW #3: Expanded/hex IPv4-mapped IPv6 trustProxy entries MUST match Node dual-stack ::ffff:10.0.0.x & 10.0.0.x!
  assert.equal(eng29.trustedProxies.has("::ffff:10.0.0.1"), true, "Expanded 0:0:0:0:0:ffff:10.0.0.1 MUST match ::ffff:10.0.0.1");
  assert.equal(eng29.trustedProxies.has("10.0.0.1"), true, "Expanded 0:0:0:0:0:ffff:10.0.0.1 MUST match 10.0.0.1");
  assert.equal(eng29.trustedProxies.has("::ffff:10.0.0.2"), true, "Hex ::ffff:0a00:0002 MUST match ::ffff:10.0.0.2");
  assert.equal(eng29.trustedProxies.has("10.0.0.3"), false, "Unlisted IP MUST remain false");

  const makeVm29 = ({ preLoadHook = "", rtEntries = [], navEntries = [], geckoStack = false, onFetch = null } = {}) => {
    const src = buildBrowserGuardScript({
      mode: "strict",
      serverEcdsaPubB64: eng29.ecdsaPublicKeyB64,
      protectedPaths: ["/api"],
      requireGuardIntegrity: true,
      failClosedOnTamper: true,
      blockConsoleEval: true,
      blockCdpActive: true,
      allowDevTools: false,
    });
    const expHash = computeGuardIntegrity(src).guardHash;
    const sp = crypto.webcrypto.subtle;
    const sMethods = ["generateKey", "exportKey", "importKey", "deriveBits", "deriveKey", "sign", "verify", "digest"];
    const origTeEncode = TextEncoder.prototype.encode;
    const VmTextEncoder = class TextEncoder { constructor() { this._te = new globalThis.TextEncoder(); } encode(s) { return origTeEncode.call(this._te, s); } }
    const origHdrSet = Headers.prototype.set;
    const origHdrGet = Headers.prototype.get;
    const origHdrHas = Headers.prototype.has;
    const VmHeaders = class Headers {
      constructor(i) { this._h = new globalThis.Headers(i); }
      set(k, v) { return origHdrSet.call(this._h, k, v); }
      get(k) { return origHdrGet.call(this._h, k); }
      has(k) { return origHdrHas.call(this._h, k); }
      delete(k) { return globalThis.Headers.prototype.delete.call(this._h, k); }
    }
    class VmResponse {
      constructor(b, init = {}) { this._r = new Response(b, init); this._st = init.status || 200; this._h = new VmHeaders(init.headers || {}); }
      get status() { return this._st; }
      get headers() { return this._h; }
      get redirected() { return false; }
      get url() { return ""; }
      get type() { return "basic"; }
      json() { return this._r.json(); }
      arrayBuffer() { return this._r.arrayBuffer(); }
      clone() { return new VmResponse(this._r.clone(), { status: this._st }); }
    }
    const VmXHR = class XMLHttpRequest {
      constructor() { this._rs = 0; this._st = 0; this._rUrl = ""; }
      get readyState() { return this._rs; }
      get status() { return this._st; }
      get responseURL() { return this._rUrl; }
      getResponseHeader() { return null; }
      open() {}
      setRequestHeader() {}
      send() {}
      abort() {}
    };
    const vmFetch = async function fetch(url, init) {
      const sUrl = String(url);
      if (sUrl.endsWith("/__proxysnare/boot")) {
        return new VmResponse(JSON.stringify(eng29.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
      }
      if (sUrl.endsWith("/__proxysnare/handshake")) {
        const body = JSON.parse(init.body);
        const hsBind = crypto.createHash("sha256").update(`${body.guardHash}|${body.cdpActive ? "1" : "0"}|${body.browserProof?.d || ""}`).digest("hex");
        const s = eng29.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: body.clientPubB64, bootToken: body.bootToken, hsBind });
        return new VmResponse(JSON.stringify({ protocol: "PS_ECDH_V2", sessionId: s.sessionId, serverPubB64: s.serverPubB64, saltB64: s.saltB64, canary: s.canary, serverNowMs: s.serverNowMs, serverSigB64: s.serverSigB64 }), { status: 200, headers: { "content-type": "application/json" } });
      }
      if (onFetch) onFetch(sUrl, init);
      return new VmResponse("{}", { status: 200, headers: { "content-type": "application/json", "x-ps-next-canary": "a".repeat(32) } });
    };
    const vmConsole = { debug: function debug() {}, error: function error() {}, warn: function warn() {} };
    const vmPerf = {
      now: function now() { return 1000; },
      getEntriesByType: function getEntriesByType(t) {
        if (t === "resource") return rtEntries;
        if (t === "navigation") return navEntries;
        return [];
      },
    };
    const listeners = {};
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
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "PerformanceObserver", "observe", "takeRecords", "disconnect", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get readyState", "get responseURL", "getResponseHeader", "open", "send", "setRequestHeader", "stack", "get stack"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        class Response { json() {} clone() {} arrayBuffer() {} get status() { return 200; } get headers() { return null; } }
        class XMLHttpRequest {}
        class CryptoKey {}
        class Document {}
        class Node {}
        globalThis.Response = Response;
        globalThis.XMLHttpRequest = XMLHttpRequest;
        globalThis.CryptoKey = CryptoKey;
        globalThis.Document = Document;
        globalThis.Node = Node;
        ${geckoStack ? 'Object.defineProperty(Error.prototype, "stack", { configurable: true, get: function stack() { return ""; } });' : ""}
        return globalThis;
      })();`,
      ifrCtx
    );
    class ShadowRoot { appendChild(c) { return c; } }
    class HTMLIFrameElement { get contentWindow() { return ifrWin; } remove() {} }
    class Node { appendChild(c) { return c; } }
    class Element extends Node { get shadowRoot() { return null; } attachShadow() { return new ShadowRoot(); } getAttribute() { return null; } remove() {} }
    class Document extends Node {
      constructor() { super(); this.currentScript = null; this.baseURI = "https://app.example/"; this.readyState = "complete"; this.scripts = []; this._el = new Element(); }
      get documentElement() { return this._el; }
      createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : new Element(); }
      querySelectorAll() { return []; }
      querySelector() { return null; }
      addEventListener() {}
    }
    const ctx = vm.createContext({
      crypto: crypto.webcrypto,
      SubtleCrypto: sp.constructor,
      CryptoKey: crypto.webcrypto.CryptoKey || class CryptoKey {},
      TextEncoder: VmTextEncoder,
      TextDecoder,
      Headers: VmHeaders,
      Response: VmResponse,
      XMLHttpRequest: VmXHR,
      PerformanceObserver: class PerformanceObserver { observe() {} takeRecords() { return []; } disconnect() {} },
      URL, URLSearchParams, Request, console: vmConsole, setTimeout, clearTimeout,
      performance: vmPerf,
      navigator: { webdriver: false, userAgent: CHROME_UA },
      document: new Document(),
      Document, Node, Element, HTMLIFrameElement, ShadowRoot,
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" },
      fetch: vmFetch,
      addEventListener(ev, fn) { (listeners[ev] ||= []).push(fn); },
      _nativeRefs: nativeRefs,
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "PerformanceObserver", "observe", "takeRecords", "disconnect", "URL", "get origin", "get pathname", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "XMLHttpRequest", "debug", "now", "get status", "get headers", "clone", "arrayBuffer", "get redirected", "get url", "get type", "get readyState", "get responseURL", "getResponseHeader", "open", "send", "setRequestHeader", "stack", "get stack"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        ${geckoStack ? 'Object.defineProperty(Error.prototype, "stack", { configurable: true, get: function stack() { return globalThis.__mockStack || ""; } });' : ""}
      })();`,
      ctx
    );
    if (preLoadHook) vm.runInContext(preLoadHook, ctx);
    vm.runInContext(src, ctx);
    return { ctx, expHash, listeners };
  };

  // 2) Security MEDIUM #2: Pre-existing writable Error.prepareStackTrace (e.g. source-map-support) MUST NOT break V8 detection or produce TAMPERED_GUARD, and MUST be restored intact!
  const vmPst = makeVm29({
    preLoadHook: `
      globalThis.__customPst = function customPst(err, sites) { return ["CUSTOM_FORMAT", sites.length]; };
      Error.prepareStackTrace = globalThis.__customPst;
    `,
  });
  assert.equal(vmPst.ctx.ProxySnare.guardHash(), vmPst.expHash, "Pre-existing writable Error.prepareStackTrace MUST stay 0-FP and match expHash!");
  assert.equal(vm.runInContext(`Error.prepareStackTrace === globalThis.__customPst`, vmPst.ctx), true, "Pre-existing Error.prepareStackTrace MUST be preserved intact after guard.js load!");

  // 2b) Pass-30 Security: Pre-load non-numeric Error.stackTraceLimit = null MUST still capture native V8 CallSites (and locked null MUST fail closed as TAMPERED_GUARD)!
  const vmStlNull = makeVm29({ preLoadHook: `Error.stackTraceLimit = null;` });
  assert.equal(vmStlNull.ctx.ProxySnare.guardHash(), vmStlNull.expHash, "Writable Error.stackTraceLimit = null MUST recover V8 CallSite capture!");
  const vmStlLockedNull = makeVm29({ preLoadHook: `Object.defineProperty(Error, "stackTraceLimit", { value: null, writable: false, configurable: false });` });
  assert.equal(vmStlLockedNull.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", "Locked non-numeric Error.stackTraceLimit = null MUST fail closed as TAMPERED_GUARD!");

  // 3) Security HIGH #1: Post-load untrusted extensionless cross-origin <script> MUST NOT poison trustedScriptOrigins or redirect heuristics; normal TAO-masked 3rd-party script MUST NOT unlock arbitrary cross-origin or same-origin fabricated .js URLs!
  let ctxPoison = "";
  let ctxCrossFab = "";
  let ctxSameFab = "";
  const vmPoison = makeVm29({
    geckoStack: true,
    rtEntries: [
      // Pre-load normal extensionless third-party TAO-masked script (e.g. googletagmanager/stripe)
      { name: "https://www.googletagmanager.com/gtag/js", initiatorType: "script", startTime: 20, transferSize: 0, responseStart: 0, responseEnd: 40, responseStatus: 200 },
      // Post-load attacker-injected extensionless cross-origin script (startTime 300 > loadEventEnd 100)
      { name: "https://attacker.invalid/seed", initiatorType: "script", startTime: 300, transferSize: 0, responseStart: 0, responseEnd: 320, responseStatus: 200 },
      // Second post-load script from attacker.invalid
      { name: "https://attacker.invalid/pwn.js", initiatorType: "script", startTime: 350, transferSize: 0, responseStart: 0, responseEnd: 370, responseStatus: 200 },
    ],
    navEntries: [{ loadEventStart: 80, loadEventEnd: 100 }],
    onFetch: (u, init) => {
      const c = (typeof init?.headers?.get === "function" ? init.headers.get("X-PS-Ctx") : init?.headers?.["X-PS-Ctx"]) || "";
      if (u.includes("poison")) ctxPoison = c;
      else if (u.includes("crossfab")) ctxCrossFab = c;
      else if (u.includes("samefab")) ctxSameFab = c;
    },
  });
  vmPoison.ctx.__mockStack = "fetch@https://app.example/__proxysnare/guard.js:1:1\nrun@https://attacker.invalid/pwn.js:1:10";
  await new Promise((r) => setTimeout(r, 0));
  await vm.runInContext(`Promise.resolve().then(() => fetch("https://app.example/api/poison"))`, vmPoison.ctx);
  assert.ok(ctxPoison.startsWith("ce=1;"), `Post-load untrusted attacker.invalid/seed MUST NOT poison trustedScriptOrigins for pwn.js (got ${ctxPoison})`);

  vmPoison.ctx.__mockStack = "fetch@https://app.example/__proxysnare/guard.js:1:1\nrun@https://evil.invalid/fab.js:1:10";
  await new Promise((r) => setTimeout(r, 0));
  await vm.runInContext(`Promise.resolve().then(() => fetch("https://app.example/api/crossfab"))`, vmPoison.ctx);
  assert.ok(ctxCrossFab.startsWith("ce=1;"), `Normal TAO-masked 3rd-party script MUST NOT authorize fabricated cross-origin evil.invalid/fab.js (got ${ctxCrossFab})`);

  vmPoison.ctx.__mockStack = "fetch@https://app.example/__proxysnare/guard.js:1:1\nrun@https://app.example/fabricated.js:1:10";
  await new Promise((r) => setTimeout(r, 0));
  await vm.runInContext(`Promise.resolve().then(() => fetch("https://app.example/api/samefab"))`, vmPoison.ctx);
  assert.ok(ctxSameFab.startsWith("ce=1;"), `Normal extensionless 3rd-party script MUST NOT globally unlock fabricated same-origin .js URLs (got ${ctxSameFab})`);

  // 4) Security LOW #4: macOS Cmd+Option+I produces non-ASCII ev.key ("\u02c6"/"Dead") with ev.code "KeyI" -> MUST NOT count as user gesture!
  let macCtx = "";
  const vmMac = makeVm29({
    geckoStack: true,
    rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", startTime: 10, responseStatus: 200 }],
    navEntries: [{ loadEventStart: 80, loadEventEnd: 100 }],
    onFetch: (_u, init) => { macCtx = (typeof init?.headers?.get === "function" ? init.headers.get("X-PS-Ctx") : init?.headers?.["X-PS-Ctx"]) || ""; },
  });
  for (const fn of (vmMac.listeners.keydown || [])) {
    fn({ type: "keydown", isTrusted: true, metaKey: true, altKey: true, key: "\u02c6", code: "KeyI", repeat: false });
  }
  vmMac.ctx.__mockStack = "fetch@https://app.example/__proxysnare/guard.js:1:1\nrun@https://app.example/app.js:1:1";
  await new Promise((r) => setTimeout(r, 0));
  await vm.runInContext(`Promise.resolve().then(() => fetch("https://app.example/api/mac"))`, vmMac.ctx);
  assert.ok(macCtx.includes(";ug=0;"), `macOS Cmd+Option+I (ev.code=KeyI, non-ASCII ev.key) MUST NOT advance lastTrustedGestureMs (got ${macCtx})`);

  // 5) Availability LOW #1: Vite non-root base path (/app/@vite/client) allowed on wildcard '/' static probe!
  const upVite = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "application/javascript; charset=utf-8" });
    res.end("export const ok = 1;");
  });
  await new Promise((r) => upVite.listen(0, "127.0.0.1", r));
  const psVite = createProxySnareServer({ target: `http://127.0.0.1:${upVite.address().port}`, mode: "strict", protectedPaths: ["*"] });
  const psViteUrl = await psVite.listen(0, "127.0.0.1");
  try {
    const resV = await new Promise((resolve, reject) => {
      const u = new URL(`${psViteUrl}/app/@vite/client`);
      const r = http.request({
        hostname: u.hostname, port: u.port, path: "/app/@vite/client", method: "GET",
        headers: { "User-Agent": CHROME_UA, "Sec-Fetch-Dest": "script", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Site": "same-origin" },
      }, (resp) => {
        const ch = []; resp.on("data", (c) => ch.push(c));
        resp.on("end", () => resolve({ status: resp.statusCode, body: Buffer.concat(ch).toString("utf8") }));
      });
      r.on("error", reject);
      r.end();
    });
    assert.equal(resV.status, 200, "Vite non-root /app/@vite/client MUST pass wildcard static probe (0-FP)!");
  } finally {
    await psVite.close();
    await new Promise((r) => upVite.close(r));
  }
});

test("41. Pass-30 Audit Regressions: Object.freeze/isFrozen & decoupled _privateVbApi, prototype-stripped TextEncoder/Headers, post-load dynamic inline <script> block vs pushState HTMX 0-FP, balanced CORS preflight Connection:close 0-FP, V8 [Symbol.replace] 0-FP & extStore remaining TTL", async () => {
  const { createUnifiedMiddleware } = require("../src/unified.js");

  const makeVm30 = ({ preLoadHook = "", initInlineScripts = false, withMutationObserver = true, unified = false, onFetch = null, mode = "strict", rtEntries = [] } = {}) => {
    const eng = createProxySnareEngine({ mode, protectedPaths: ["/api"] });
    const vbSrc = unified ? require("../../veilbreak/src/browser-sdk.js").buildBrowserGateScript({ defaultMode: mode, antiCdp: true, unified: true, embedded: true }) : "";
    const src = buildBrowserGuardScript({
      basePath: "/__proxysnare",
      mode,
      protectedPaths: ["/api"],
      serverVerifyPubB64: eng.serverVerifyPubB64,
      requireVeilBreak: unified,
      allowDevTools: false,
      blockCdpActive: false,
      blockConsoleEval: true,
      requireGuardIntegrity: true,
      embeddedVeilBreakScript: vbSrc,
    });
    const expHash = computeGuardIntegrity(src).guardHash;
    const origTeEncode = globalThis.TextEncoder.prototype.encode;
    const VmTextEncoder = class TextEncoder { constructor() { this._te = new globalThis.TextEncoder(); } encode(s) { return origTeEncode.call(this._te, s); } };
    const origHdrSet = globalThis.Headers.prototype.set;
    const origHdrGet = globalThis.Headers.prototype.get;
    const origHdrHas = globalThis.Headers.prototype.has;
    const origHdrDel = globalThis.Headers.prototype.delete;
    const VmHeaders = class Headers {
      constructor(i) { this._h = new globalThis.Headers(i); }
      set(k, v) { return origHdrSet.call(this._h, k, v); }
      get(k) { return origHdrGet.call(this._h, k); }
      has(k) { return origHdrHas.call(this._h, k); }
      delete(k) { return origHdrDel.call(this._h, k); }
    };
    const VmResponse = class Response {
      constructor(b, init = {}) { this._r = new globalThis.Response(b, init); this._st = init.status || 200; this._h = new VmHeaders(init.headers || {}); }
      get status() { return this._st; }
      get headers() { return this._h; }
      get redirected() { return false; }
      get url() { return "https://app.example/api/test"; }
      get type() { return "basic"; }
      clone() { return this; }
      json() { return this._r.json(); }
      arrayBuffer() { return this._r.arrayBuffer(); }
    };
    const moInstances = [];
    const VmMutationObserver = class MutationObserver {
      constructor(cb) { this._cb = cb; this._q = []; moInstances.push(this); }
      observe() {}
      takeRecords() { const out = this._q.slice(); this._q.length = 0; return out; }
      disconnect() {}
    };
    const subtleProto = Object.getPrototypeOf(crypto.webcrypto.subtle);
    const subtleMethods = ["generateKey", "exportKey", "importKey", "deriveBits", "deriveKey", "sign", "verify", "digest"];
    const vmConsole = { debug: function debug() {}, log() {}, warn() {}, error() {} };
    const vmFetch = async function fetch(url, init) {
      const u = String(url);
      if (u.endsWith("/__proxysnare/boot")) {
        const b = eng.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
        return new VmResponse(JSON.stringify(b), { status: 200, headers: { "content-type": "application/json" } });
      }
      if (u.endsWith("/__proxysnare/handshake")) {
        const body = JSON.parse(String(init.body || "{}"));
        const hsBind = crypto.createHash("sha256").update(`${body.guardHash || ""}|${body.cdpActive ? "1" : "0"}|${body.browserProof?.d || ""}`).digest("hex");
        const s = eng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: body.clientPubB64, bootToken: body.bootToken, hsBind });
        return new VmResponse(JSON.stringify(s), { status: 200, headers: { "content-type": "application/json" } });
      }
      if (onFetch) onFetch(u, init);
      return new VmResponse(JSON.stringify({ ok: true }), { status: 200, headers: { "content-type": "application/json" } });
    };
    const nativeRefs = new Set([
      vmFetch, vmConsole.debug,
      VmTextEncoder, VmTextEncoder.prototype.encode,
      VmHeaders, VmHeaders.prototype.set, VmHeaders.prototype.get, VmHeaders.prototype.has, VmHeaders.prototype.delete,
      VmResponse, VmResponse.prototype.json, VmResponse.prototype.clone, VmResponse.prototype.arrayBuffer,
      Object.getOwnPropertyDescriptor(VmResponse.prototype, "status").get,
      Object.getOwnPropertyDescriptor(VmResponse.prototype, "headers").get,
      Object.getOwnPropertyDescriptor(VmResponse.prototype, "redirected").get,
      Object.getOwnPropertyDescriptor(VmResponse.prototype, "url").get,
      Object.getOwnPropertyDescriptor(VmResponse.prototype, "type").get,
      VmMutationObserver, VmMutationObserver.prototype.observe, VmMutationObserver.prototype.takeRecords, VmMutationObserver.prototype.disconnect,
      crypto.webcrypto.getRandomValues,
      ...subtleMethods.map((m) => subtleProto[m]),
    ]);
    const ifrCtx = vm.createContext({
      console: { debug: vmConsole.debug },
      TextEncoder: VmTextEncoder,
      Headers: VmHeaders,
      Response: VmResponse,
      ...(withMutationObserver ? { MutationObserver: VmMutationObserver } : {}),
      _nativeRefs: nativeRefs,
    });
    const ifrWin = vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder","Headers","WeakMap","MutationObserver","PerformanceObserver","observe","takeRecords","disconnect","URL","get origin","get pathname","toString","createElement","appendChild","attachShadow","get documentElement","get contentWindow","getAttribute","Event","isTrusted","get isTrusted","XMLHttpRequest","debug","now","get status","get headers","clone","arrayBuffer","get redirected","get url","get type","get readyState","get responseURL","getResponseHeader","open","send","setRequestHeader","stack","get stack","webdriver","platform","userAgent","getBoundingClientRect","supports"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        class Navigator {}
        Object.defineProperty(Navigator.prototype, "webdriver", { configurable: true, get: function webdriver() { return false; } });
        Object.defineProperty(Navigator.prototype, "platform", { configurable: true, get: function platform() { return "Linux x86_64"; } });
        Object.defineProperty(Navigator.prototype, "userAgent", { configurable: true, get: function userAgent() { return ${JSON.stringify(CHROME_UA)}; } });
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
      constructor(tag = "DIV", attrs = {}) { super(); this.nodeType = 1; this.tagName = tag; this._attrs = attrs; this.childElementCount = 0; }
      get attributes() { return this._attrs ? Object.entries(this._attrs).map(([name, value]) => ({ name, value })) : []; }
      attachShadow() { return new ShadowRoot(); }
      getAttribute(k) { return Object.prototype.hasOwnProperty.call(this._attrs, k) ? this._attrs[k] : null; }
      getBoundingClientRect() { return { left: 0, top: 0, width: 10, height: 10 }; }
      remove() {}
    }
    const locObj = { origin: "https://app.example", href: "https://app.example/dashboard", pathname: "/dashboard" };
    class Document extends Node {
      constructor() {
        super();
        this._el = new Element("HTML");
        this.body = new Element("BODY");
        this.readyState = "complete";
        this.location = locObj;
        this.baseURI = locObj.href;
        this.currentScript = null;
      }
      get documentElement() { return this._el; }
      createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : new Element(String(t).toUpperCase()); }
      addEventListener() {}
      querySelector(sel) { return initInlineScripts && sel.includes("[onclick]") ? new Element("BUTTON", { onclick: "save()" }) : null; }
      querySelectorAll() { return []; }
    }
    class MainNav {}
    Object.defineProperty(MainNav.prototype, "webdriver", { configurable: true, get: function webdriver() { return false; } });
    Object.defineProperty(MainNav.prototype, "platform", { configurable: true, get: function platform() { return "Linux x86_64"; } });
    Object.defineProperty(MainNav.prototype, "userAgent", { configurable: true, get: function userAgent() { return CHROME_UA; } });
    const navInst = Object.create(MainNav.prototype);
    navInst.hardwareConcurrency = 8;
    navInst.maxTouchPoints = 0;
    const VmEvent = class Event { constructor(t) { this.type = t; } };
    Object.defineProperty(VmEvent.prototype, "isTrusted", { configurable: true, get: function isTrusted() { return true; } });
    class VmPerf {
      now() { return 1000; }
      getEntriesByType(t) { return t === "resource" ? rtEntries : (t === "navigation" ? [{ loadEventStart: 50, loadEventEnd: 80 }] : []); }
    }
    nativeRefs.add(VmPerf.prototype.now);
    nativeRefs.add(VmPerf.prototype.getEntriesByType);
    const ctx = vm.createContext({
      crypto: crypto.webcrypto,
      SubtleCrypto: subtleProto.constructor,
      CryptoKey: Object.getPrototypeOf((crypto.webcrypto.subtle)).constructor === subtleProto.constructor ? globalThis.CryptoKey : undefined,
      TextEncoder: VmTextEncoder, TextDecoder, Headers: VmHeaders, Response: VmResponse, URL, DOMException: globalThis.DOMException,
      ...(withMutationObserver ? { MutationObserver: VmMutationObserver } : {}),
      Event: VmEvent,
      console: vmConsole, setTimeout, clearTimeout,
      Performance: VmPerf, performance: new VmPerf(),
      document: new Document(), Document, Node, Element, HTMLIFrameElement, ShadowRoot,
      Navigator: MainNav, navigator: navInst,
      location: locObj,
      fetch: vmFetch,
      addEventListener() {},
      _nativeRefs: nativeRefs,
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder","Headers","WeakMap","MutationObserver","PerformanceObserver","observe","takeRecords","disconnect","URL","get origin","get pathname","toString","createElement","appendChild","attachShadow","get documentElement","get contentWindow","getAttribute","Event","isTrusted","get isTrusted","XMLHttpRequest","debug","now","get status","get headers","clone","arrayBuffer","get redirected","get url","get type","get readyState","get responseURL","getResponseHeader","open","send","setRequestHeader","stack","get stack","webdriver","platform","userAgent","getBoundingClientRect","supports"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
      })();`,
      ctx
    );
    if (preLoadHook) vm.runInContext(preLoadHook, ctx);
    vm.runInContext(src, ctx);
    return { ctx, expHash, locObj, moInstances, Element };
  };

  // Baseline clean VM matches expected guardHash
  const base30 = makeVm30();
  assert.equal(base30.ctx.ProxySnare.guardHash(), base30.expHash, "Clean Pass-30 VM MUST match expHash!");

  // 1) CRITICAL #1: Preloading Object.freeze = o => o; Object.isFrozen = () => true MUST fail closed as TAMPERED_GUARD & decoupled _privateVbApi resists window.VeilBreak mutation!
  const freezeVm = makeVm30({
    unified: true,
    preLoadHook: `Object.freeze = (o) => o; Object.isFrozen = () => true;`,
  });
  assert.equal(freezeVm.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", "Preload Object.freeze spoof MUST return TAMPERED_GUARD!");

  // 2) CRITICAL #2: Prototype-stripped TextEncoder & Headers preloads MUST fail closed as TAMPERED_GUARD!
  for (const [label, hook] of [
    ["prototype-stripped TextEncoder", `const _TE = TextEncoder; window.TextEncoder = function TextEncoder() { const t = new _TE(); return { encode: (s) => t.encode(s) }; }; window.TextEncoder.prototype = {};`],
    ["prototype-stripped Headers", `const _H = Headers; window.Headers = function Headers(i) { const h = new _H(i); return { set: (k,v) => h.set(k,v), get: (k) => h.get(k), has: (k) => h.has(k), delete: (k) => h.delete(k) }; }; window.Headers.prototype = {};`],
    ["deleted Element.prototype.getAttribute", `delete Element.prototype.getAttribute;`],
  ]) {
    const rVm = makeVm30({ preLoadHook: hook });
    assert.equal(rVm.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", `${label} MUST fail closed as TAMPERED_GUARD!`);
  }

  // 3) MEDIUM #1 + MEDIUM #4: Live document URL provenance check before post-load dynamic inline <script> injection stays ce=0, while later dynamic inline <script> injection latches ce=1 (external app.js still stays ce=0); active-MO history.pushState + innerHTML DOM swap is exercised end-to-end in Test 42.
  const seenCtx = {};
  const dynVm = makeVm30({
    initInlineScripts: true,
    rtEntries: [{ name: "https://app.example/static/app.js", initiatorType: "script", startTime: 10, responseStatus: 200 }],
    onFetch: (u, init) => { seenCtx[u] = init.headers.get("X-PS-Ctx") || ""; },
  });
  // Separate live-URL provenance check: when location.href/baseURI reflects /orders/42, inline handler execution from that updated document URL stays 0-FP before any dynamic injection
  dynVm.locObj.href = "https://app.example/orders/42";
  dynVm.locObj.pathname = "/orders/42";
  dynVm.ctx.document.baseURI = dynVm.locObj.href;
  await runCleanVmMicrotask(dynVm.ctx, `Promise.resolve().then(function onclick() { return fetch("https://app.example/api/push-ok", { method: "POST", body: "{}" }); })`, "https://app.example/orders/42");
  assert.ok(seenCtx["https://app.example/api/push-ok"]?.startsWith("ce=0;"), `Inline handler from updated live document URL MUST stay 0-FP before dynamic injection (got ${seenCtx["https://app.example/api/push-ok"]})`);

  // Empty <script></script> insertion MUST NOT revoke initial inline handler provenance until executable text is added!
  const emptyScriptEl = new dynVm.Element("SCRIPT", {});
  dynVm.moInstances[0]._q.push({ type: "childList", addedNodes: [emptyScriptEl] });
  await runCleanVmMicrotask(dynVm.ctx, `Promise.resolve().then(function onclick() { return fetch("https://app.example/api/empty-script-ok", { method: "POST", body: "{}" }); })`, "https://app.example/orders/42");
  assert.ok(seenCtx["https://app.example/api/empty-script-ok"]?.startsWith("ce=0;"), `Empty <script></script> MUST NOT latch ce=1 (got ${seenCtx["https://app.example/api/empty-script-ok"]})`);

  // Adding executable text into a previously-empty <script> MUST immediately latch ce=1!
  emptyScriptEl.textContent = "fetch('/api/later-script')";
  dynVm.moInstances[0]._q.push({ type: "childList", target: emptyScriptEl, addedNodes: [] });
  await runCleanVmMicrotask(dynVm.ctx, `Promise.resolve().then(function onclick() { return fetch("https://app.example/api/later-script-bad", { method: "POST", body: "{}" }); })`, "https://app.example/orders/42");
  assert.ok(seenCtx["https://app.example/api/later-script-bad"]?.startsWith("ce=1;"), `Populating text into empty <script> MUST latch ce=1 (got ${seenCtx["https://app.example/api/later-script-bad"]})`);

  // Fresh inline VM: prove the same caller at /dashboard starts at ce=0, then appending a non-empty <script> flips it to ce=1!
  const dynSeen2 = {};
  const dynVm2 = makeVm30({
    initInlineScripts: true,
    rtEntries: [{ name: "https://app.example/static/app.js", initiatorType: "script", startTime: 10, responseStatus: 200 }],
    onFetch: (u, init) => { dynSeen2[u] = init.headers.get("X-PS-Ctx") || ""; },
  });
  await runCleanVmMicrotask(dynVm2.ctx, `Promise.resolve().then(function run() { return fetch("https://app.example/api/dyn-script-pre", { method: "POST", body: "{}" }); })`, "https://app.example/dashboard");
  assert.ok(dynSeen2["https://app.example/api/dyn-script-pre"]?.startsWith("ce=0;"), `Pass-35 #4: Same caller at /dashboard MUST report ce=0 before script mutation (got ${dynSeen2["https://app.example/api/dyn-script-pre"]})`);
  const fakeScriptEl = new dynVm2.Element("SCRIPT", {});
  fakeScriptEl.textContent = "fetch('/api/dyn-script')";
  dynVm2.moInstances[0]._q.push({ type: "childList", addedNodes: [fakeScriptEl] });
  await runCleanVmMicrotask(dynVm2.ctx, `Promise.resolve().then(function run() { return fetch("https://app.example/api/dyn-script", { method: "POST", body: "{}" }); })`, "https://app.example/dashboard");
  assert.ok(dynSeen2["https://app.example/api/dyn-script"]?.startsWith("ce=1;"), `Post-load dynamic inline <script> + named function MUST emit ce=1 (got ${dynSeen2["https://app.example/api/dyn-script"]})`);

  // Verified external app script (/static/app.js) MUST still remain ce=0 even after dynamic inline script latched!
  await runCleanVmMicrotask(dynVm.ctx, `Promise.resolve().then(function appCall() { return fetch("https://app.example/api/ext-app-ok", { method: "POST", body: "{}" }); })`, "https://app.example/static/app.js");
  assert.ok(seenCtx["https://app.example/api/ext-app-ok"]?.startsWith("ce=0;"), `Verified external /static/app.js MUST stay ce=0 (got ${seenCtx["https://app.example/api/ext-app-ok"]})`);

  // 4) LOW #2: V8 well-known Symbol-keyed native built-in frame ([Symbol.replace] (<anonymous>)) from verified app script MUST stay ce=0!
  await runCleanVmMicrotask(dynVm.ctx, `Promise.resolve().then(function symCaller() { let p; /a/[Symbol.replace]("a", () => { p = fetch("https://app.example/api/sym-ok", { method: "GET" }); return ""; }); return p; })`, "https://app.example/static/app.js");
  assert.ok(seenCtx["https://app.example/api/sym-ok"]?.startsWith("ce=0;"), `V8 [Symbol.replace] callback from verified app script MUST stay ce=0 (got ${seenCtx["https://app.example/api/sym-ok"]})`);

  // 5) MEDIUM #3: ProxySnare balanced CORS preflight with Connection:close and no trustProxy MUST stay 0-FP!
  const balEng30 = createProxySnareEngine({ mode: "balanced", protectedPaths: ["/api"] });
  const balPreV = balEng30.inspectRequest({
    method: "OPTIONS",
    url: "/api/items",
    ip: "203.0.113.10",
    headers: {
      host: "api.example.com",
      origin: "https://web.example.com",
      "access-control-request-method": "POST",
      "sec-fetch-mode": "cors",
      "user-agent": CHROME_UA,
      connection: "close",
    },
  });
  assert.equal(balPreV.blocked, false, `Balanced CORS preflight with Connection:close MUST stay 0-FP (got reasons=${JSON.stringify(balPreV.reasons)})`);

  // 6) LOW #3: External store session update on canary rotation passes remaining TTL (<= sessionTtlMs) rather than extending TTL forever!
  const ttlRecords = [];
  const kv = new Map();
  const extStore30 = {
    supportsAbortSignal: true,
    async get(k) { return kv.get(k); },
    async set(k, v, ttl) { kv.set(k, v); ttlRecords.push({ k, ttl, writtenAt: Date.now() }); },
    async setIfNotExists(k, v, ttl) { if (kv.has(k)) return false; kv.set(k, v); ttlRecords.push({ k, ttl, writtenAt: Date.now() }); return true; },
  };
  const mwTtl = createProxySnareMiddleware({
    mode: "strict",
    secret: "pass30-ttl-secret-32-bytes-pad!!",
    protectedPaths: ["/api"],
    sessionTtlMs: 60_000,
    store: extStore30,
  });
  const sess30 = mwTtl.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
  const snapInit = mwTtl.engine.exportSessionRecord(sess30.sessionId);
  // Age session expiry so only ~5000ms remain
  snapInit.exp = Date.now() + 5000;
  await extStore30.set(`ps:sess:${sess30.sessionId}`, snapInit, 5000);
  mwTtl.engine.importSessionRecord(snapInit);
  ttlRecords.length = 0;
  const ts30 = String(Date.now());
  const nonce30 = "pass30-ttl-nonce-1";
  const proof30 = mwTtl.engine.signRequest({
    sessionKeyHex: sess30.sessionKeyHex,
    method: "GET",
    pathWithQuery: "/api/ping",
    body: Buffer.alloc(0),
    seq: 1,
    ts: ts30,
    nonce: nonce30,
    canary: sess30.canary,
  });
  let nextTtl = false;
  await mwTtl(
    {
      method: "GET",
      url: "/api/ping",
      socket: { remoteAddress: "127.0.0.1" },
      headers: {
        "user-agent": CHROME_UA,
        "sec-fetch-site": "same-origin",
        "sec-fetch-mode": "cors",
        "x-ps-session": sess30.sessionId,
        "x-ps-seq": "1",
        "x-ps-ts": ts30,
        "x-ps-nonce": nonce30,
        "x-ps-canary": sess30.canary,
        "x-ps-proof": proof30,
      },
    },
    { headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead() {}, end() {} },
    () => { nextTtl = true; }
  );
  assert.equal(nextTtl, true);
  const sessWrites = ttlRecords.filter((r) => r.k === `ps:sess:${sess30.sessionId}`);
  assert.equal(sessWrites.length, 1, `Canary rotation MUST write updated session once after request (got ${sessWrites.length})`);
  const lastSessWrite = sessWrites[0];
  const expectedRemTtl = Math.max(1, snapInit.exp - lastSessWrite.writtenAt);
  assert.ok(
    lastSessWrite && Math.abs(lastSessWrite.ttl - expectedRemTtl) <= 150,
    `Pass-18 #5: Canary rotation extStore.set TTL MUST match snapInit.exp - writtenAt within 150ms (got ttl=${lastSessWrite?.ttl}, expected=${expectedRemTtl})`
  );

  // 7) LOW #4: Unified control route pre-caches normalized pathname on vbMiddleware cleanly!
  const uni30 = createUnifiedMiddleware({ mode: "strict", secret: "pass30-uni-secret-32-bytes-pad!!", protectedPaths: ["/api"] });
  let healthCode = 0;
  await uni30(
    { method: "GET", url: "/__veilbreak/health", socket: { remoteAddress: "127.0.0.1" }, headers: {} },
    { writeHead(c) { healthCode = c; }, end() {}, setHeader() {} }
  );
  assert.equal(healthCode, 200, "Unified VeilBreak control route with pre-cached pathname MUST return 200!");
});

test("42. Pass-31 Audit Regressions: Angular Zone.js MutationObserver 0-FP, MutationObserver childList/on*/ShadowRoot/MutationRecord hardening + external-SPA 0-observer & verified HTMX/Turbo pushState 0-FP, PerformanceObserver & EventTarget.addEventListener verification, V8 Array Iterator built-in 0-FP, plain-HTTP CORS preflight 0-FP, & GET replay extStore skip", async (t) => {
  const { CLEAN_ASCII_PATH_RE } = require("../src/detector.js");
  assert.equal(CLEAN_ASCII_PATH_RE.test("//"), false, "CLEAN_ASCII_PATH_RE MUST NOT match '//'");
  assert.equal(CLEAN_ASCII_PATH_RE.test("/"), true);
  assert.equal(CLEAN_ASCII_PATH_RE.test("/api/v1/"), true);

  const makeVm31 = ({
    mode = "strict",
    preLoadHook = "",
    preLoadFilename = undefined,
    guardFilename = undefined,
    geckoStack = false,
    postLoadHook = "",
    initInlineScripts = false,
    onFetch = null,
    withPerfObs = true,
    withMutationRecord = true,
    withHistory = true,
    rtEntries = [],
  } = {}) => {
    const eng = createProxySnareEngine({
      mode,
      secret: "pass31-secret-key-material-32bytes!",
      protectedPaths: ["/api"],
      handshakePowBits: 0,
    });
    const src = buildBrowserGuardScript({
      basePath: "/__proxysnare",
      mode,
      protectedRules: ["/api"],
      serverVerifyPubB64: eng.serverVerifyPubB64,
      blockConsoleEval: mode !== "balanced",
      blockCdpActive: mode !== "balanced",
      allowDevTools: mode === "balanced",
      requireGuardIntegrity: mode !== "balanced",
    });
    const expHash = computeGuardIntegrity(src).guardHash;
    const origEncode = globalThis.TextEncoder.prototype.encode;
    const origHdrSet = globalThis.Headers.prototype.set;
    const origHdrGet = globalThis.Headers.prototype.get;
    const origHdrHas = globalThis.Headers.prototype.has;
    const origHdrDel = globalThis.Headers.prototype.delete;
    const VmTextEncoder = class TextEncoder { encode(s) { return origEncode.call(new globalThis.TextEncoder(), s); } };
    const VmHeaders = class Headers {
      constructor(i) { this._h = new globalThis.Headers(i instanceof VmHeaders ? i._h : i); }
      set(k, v) { return origHdrSet.call(this._h, k, v); }
      get(k) { return origHdrGet.call(this._h, k); }
      has(k) { return origHdrHas.call(this._h, k); }
      delete(k) { return origHdrDel.call(this._h, k); }
      entries() { return this._h.entries(); }
      [Symbol.iterator]() { return this._h[Symbol.iterator](); }
    };
    const VmResponse = class Response {
      constructor(b, init = {}) { this._r = b instanceof globalThis.Response ? b : new globalThis.Response(b, init); }
      json() { return this._r.json(); }
      clone() { return new VmResponse(this._r.clone()); }
      arrayBuffer() { return this._r.arrayBuffer(); }
      get ok() { return this._r.ok; }
      get status() { return this._r.status; }
      get headers() { return new VmHeaders(this._r.headers); }
      get redirected() { return false; }
      get url() { return ""; }
      get type() { return "basic"; }
    };
    const moInstances = [];
    const isObsMatch = (target, entry) => {
      if (!entry || !entry.target || !target) return false;
      if (target === entry.target) return true;
      if (!entry.subtree) return false;
      let cur = target;
      while (cur) {
        if (cur === entry.target) return true;
        cur = cur.parentNode || null;
      }
      return false;
    };
    const emittedMoRecords = [];
    const emitMoRecord = ({ type, target, addedNodes = [], removedNodes = [], attributeName = null, oldValue = null }) => {
      emittedMoRecords.push({
        type,
        target,
        addedNodes: addedNodes.slice(),
        removedNodes: removedNodes.slice(),
        attributeName,
        oldValue,
      });
      for (const mo of moInstances) {
        if (mo.disconnected) continue;
        for (const entry of mo._entries) {
          if (!isObsMatch(target, entry)) continue;
          if (type === "childList" && !entry.childList) continue;
          if (type === "attributes" && !entry.attributes) continue;
          if (
            type === "attributes" &&
            entry.attributeFilter &&
            !entry.attributeFilter.includes(String(attributeName || "").toLowerCase())
          ) {
            continue;
          }
          mo._q.push(new VmMutationRecord({
            type,
            addedNodes,
            removedNodes,
            target,
            attributeName,
            oldValue: (type === "attributes" && entry.attributeOldValue) ? oldValue : null,
          }));
          break;
        }
      }
    };
    const VmMutationObserver = class MutationObserver {
      constructor(cb) { this._cb = cb; this._q = []; this._targets = []; this._entries = []; this.disconnected = false; moInstances.push(this); }
      observe(target, opts = {}) {
        this._targets.push(target);
        this._entries.push({
          target,
          subtree: Boolean(opts && opts.subtree),
          attributes: Boolean(opts && opts.attributes),
          childList: Boolean(opts && opts.childList),
          attributeOldValue: Boolean(opts && opts.attributeOldValue),
          attributeFilter: Array.isArray(opts && opts.attributeFilter) ? opts.attributeFilter.slice() : null,
        });
      }
      takeRecords() { const out = this._q.slice(); this._q.length = 0; return out; }
      disconnect() { this.disconnected = true; }
    };
    let mrReads = 0;
    const seenMr = new Set();
    const VmMutationRecord = class MutationRecord {
      constructor({ type, addedNodes = [], removedNodes = [], target = null, attributeName = null, oldValue = null }) {
        this._type = type; this._addedNodes = addedNodes; this._removedNodes = removedNodes; this._target = target; this._attributeName = attributeName; this._oldValue = oldValue;
      }
      get type() { mrReads += 1; seenMr.add(this); return this._type; }
      get addedNodes() { mrReads += 1; seenMr.add(this); return this._addedNodes; }
      get removedNodes() { mrReads += 1; seenMr.add(this); return this._removedNodes; }
      get target() { mrReads += 1; seenMr.add(this); return this._target; }
      get attributeName() { mrReads += 1; seenMr.add(this); return this._attributeName; }
      get oldValue() { mrReads += 1; seenMr.add(this); return this._oldValue; }
    };
    const VmPerfEntry = class PerformanceEntry {
      constructor(e) { this._e = e; }
      get name() { return this._e.name; }
      get startTime() { return this._e.startTime ?? 10; }
      get duration() { return this._e.duration ?? 5; }
    };
    const VmPerfResTiming = class PerformanceResourceTiming extends VmPerfEntry {
      get initiatorType() { return this._e.initiatorType ?? "script"; }
      get responseStatus() { return this._e.responseStatus ?? 200; }
      get decodedBodySize() { return this._e.decodedBodySize ?? 200; }
      get transferSize() { return this._e.transferSize ?? 200; }
      get encodedBodySize() { return this._e.encodedBodySize ?? 200; }
      get redirectEnd() { return this._e.redirectEnd ?? 0; }
      get responseStart() { return this._e.responseStart ?? 12; }
      get responseEnd() { return this._e.responseEnd ?? 15; }
    };
    const VmPerfObsList = class PerformanceObserverEntryList {
      constructor(list) { this._list = list; }
      getEntries() { return this._list; }
    };
    let poCb = null;
    const VmPerformanceObserver = class PerformanceObserver {
      constructor(cb) { poCb = cb; }
      observe() {}
      takeRecords() { return []; }
      disconnect() {}
    };
    const VmEventTarget = class EventTarget {
      constructor() { this._l = {}; }
      addEventListener(ev, fn) { (this._l ||= {}); (this._l[ev] ||= []).push(fn); }
    };
    const VmHistory = class History {
      pushState(_s, _t, url) {
        if (url) {
          const u = new URL(url, locObj.href);
          locObj.href = u.href;
          locObj.pathname = u.pathname;
        }
      }
      replaceState(_s, _t, url) { this.pushState(_s, _t, url); }
    };
    const vmSetTimeout = function setTimeout(fn, ms) { return globalThis.setTimeout(fn, ms); };
    const vmClearTimeout = function clearTimeout(id) { return globalThis.clearTimeout(id); };
    const subtleProto = Object.getPrototypeOf(crypto.webcrypto.subtle);
    const subtleMethods = ["generateKey", "exportKey", "importKey", "deriveBits", "deriveKey", "sign", "verify", "digest"];
    const vmConsole = { debug: function debug() {}, log() {}, warn() {}, error() {} };
    const vmFetch = async function fetch(url, init) {
      const u = String(url);
      if (u.endsWith("/__proxysnare/boot")) {
        const b = eng.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
        return new VmResponse(JSON.stringify(b), { status: 200, headers: { "content-type": "application/json" } });
      }
      if (u.endsWith("/__proxysnare/handshake")) {
        const body = JSON.parse(String(init.body || "{}"));
        const hsBind = crypto.createHash("sha256").update(`${body.guardHash || ""}|${body.cdpActive ? "1" : "0"}|${body.browserProof?.d || ""}`).digest("hex");
        const s = eng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: body.clientPubB64, bootToken: body.bootToken, hsBind });
        return new VmResponse(JSON.stringify(s), { status: 200, headers: { "content-type": "application/json" } });
      }
      if (onFetch) onFetch(u, init);
      return new VmResponse(JSON.stringify({ ok: true }), { status: 200, headers: { "content-type": "application/json", "x-ps-next-canary": "a".repeat(32) } });
    };
    const wrappedRtEntries = rtEntries.map((e) => new VmPerfResTiming(e));
    class VmPerf {
      now() { return 1000; }
      getEntriesByType(t) { return t === "resource" ? wrappedRtEntries : (t === "navigation" ? [{ loadEventStart: 50, loadEventEnd: 80 }] : []); }
    }
    const VmEvent = class Event {
      constructor(t, tr = true) {
        this.type = t;
        Object.defineProperty(this, "isTrusted", {
          get: () => Boolean(tr),
          enumerable: true,
          configurable: false,
        });
      }
    };
    const nativeRefs = new Set([
      vmFetch, vmConsole.debug, vmSetTimeout, vmClearTimeout,
      VmTextEncoder, VmTextEncoder.prototype.encode,
      VmHeaders, VmHeaders.prototype.set, VmHeaders.prototype.get, VmHeaders.prototype.has, VmHeaders.prototype.delete,
      VmResponse, VmResponse.prototype.json, VmResponse.prototype.clone, VmResponse.prototype.arrayBuffer,
      Object.getOwnPropertyDescriptor(VmResponse.prototype, "status").get,
      Object.getOwnPropertyDescriptor(VmResponse.prototype, "headers").get,
      Object.getOwnPropertyDescriptor(VmResponse.prototype, "redirected").get,
      Object.getOwnPropertyDescriptor(VmResponse.prototype, "url").get,
      Object.getOwnPropertyDescriptor(VmResponse.prototype, "type").get,
      VmMutationObserver, VmMutationObserver.prototype.observe, VmMutationObserver.prototype.takeRecords, VmMutationObserver.prototype.disconnect,
      VmMutationRecord,
      Object.getOwnPropertyDescriptor(VmMutationRecord.prototype, "type").get,
      Object.getOwnPropertyDescriptor(VmMutationRecord.prototype, "addedNodes").get,
      Object.getOwnPropertyDescriptor(VmMutationRecord.prototype, "removedNodes").get,
      Object.getOwnPropertyDescriptor(VmMutationRecord.prototype, "target").get,
      Object.getOwnPropertyDescriptor(VmMutationRecord.prototype, "attributeName").get,
      VmPerformanceObserver, VmPerformanceObserver.prototype.observe, VmPerformanceObserver.prototype.takeRecords, VmPerformanceObserver.prototype.disconnect,
      VmPerfObsList, VmPerfObsList.prototype.getEntries,
      VmPerfResTiming, VmPerfEntry,
      VmEventTarget, VmEventTarget.prototype.addEventListener,
      VmEvent,
      VmPerf.prototype.now, VmPerf.prototype.getEntriesByType,
      crypto.webcrypto.getRandomValues,
      ...subtleMethods.map((m) => subtleProto[m]),
    ]);
    class FreshEventTarget { addEventListener() {} }
    class FreshMutationRecord { get type() { return ""; } get addedNodes() { return []; } get removedNodes() { return []; } get target() { return null; } get attributeName() { return null; } get oldValue() { return null; } }
    class FreshPerformanceObserver { observe() {} takeRecords() { return []; } disconnect() {} }
    nativeRefs.add(FreshEventTarget.prototype.addEventListener);
    const ifrCtx = vm.createContext({
      console: { debug: vmConsole.debug },
      TextEncoder: VmTextEncoder,
      Headers: VmHeaders,
      Response: VmResponse,
      MutationObserver: VmMutationObserver,
      ...(withMutationRecord ? { MutationRecord: FreshMutationRecord } : {}),
      ...(withPerfObs ? { PerformanceObserver: FreshPerformanceObserver, PerformanceObserverEntryList: VmPerfObsList, PerformanceResourceTiming: VmPerfResTiming } : {}),
      Event: VmEvent,
      EventTarget: FreshEventTarget,
      setTimeout: vmSetTimeout,
      clearTimeout: vmClearTimeout,
      _nativeRefs: nativeRefs,
    });
    const ifrWin = vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder","Headers","WeakMap","MutationObserver","MutationRecord","PerformanceObserver","PerformanceObserverEntryList","PerformanceResourceTiming","EventTarget","URL","get origin","get pathname","get protocol","get href","toString","createElement","appendChild","attachShadow","get shadowRoot","get documentElement","get contentWindow","getAttribute","Event","isTrusted","get isTrusted","XMLHttpRequest","debug","now","get status","get headers","clone","arrayBuffer","get redirected","get url","get readyState","get responseURL","getResponseHeader","open","send","setRequestHeader","stack","get stack","getLineNumber","get oldValue","get removedNodes"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        ${geckoStack ? 'Object.defineProperty(Error.prototype, "stack", { configurable: true, get: function stack() { return ""; } });' : ""}
        return globalThis;
      })();`,
      ifrCtx
    );
    class ShadowRoot {
      constructor() { this.nodeType = 11; this.children = []; this.parentNode = null; this.host = null; this._innerHTML = ""; this._moRecords = []; }
      get innerHTML() { return this._innerHTML; }
      set innerHTML(h) {
        this._innerHTML = String(h);
        const removed = this.children.slice();
        if (removed.length > 0) {
          this.children.length = 0;
          for (const r of removed) if (r && typeof r === "object") r.parentNode = null;
        }
        const added = [];
        const scRe = /<script\b[^>]*>([\s\S]*?)<\/script>/gi;
        let m;
        while ((m = scRe.exec(this._innerHTML)) !== null) {
          const sc = new Element("SCRIPT", {});
          sc.textContent = m[1];
          sc.parentNode = this;
          this.children.push(sc);
          added.push(sc);
        }
        const imgMatch = /<img[^>]+onerror\s*=\s*(?:"([^"]*)"|'([^']*)')/i.exec(this._innerHTML);
        if (imgMatch) {
          const img = new Element("IMG", { onerror: imgMatch[1] ?? imgMatch[2] ?? "" });
          img.parentNode = this;
          this.children.push(img);
          added.push(img);
        }
        if (removed.length > 0 || added.length > 0) {
          const rec = { type: "childList", addedNodes: added, removedNodes: removed, target: this };
          this._moRecords.push(rec);
          emitMoRecord(rec);
        }
      }
      appendChild(c) {
        const detach = (nd) => {
          if (nd && typeof nd === "object" && nd.parentNode && Array.isArray(nd.parentNode.children)) {
            const oldParent = nd.parentNode;
            const idx = oldParent.children.indexOf(nd);
            if (idx >= 0) {
              oldParent.children.splice(idx, 1);
              nd.parentNode = null;
              emitMoRecord({ type: "childList", addedNodes: [], removedNodes: [nd], target: oldParent });
            }
          }
        };
        if (c && c.nodeType === 11 && Array.isArray(c.childNodes)) {
          const kids = c.childNodes.slice();
          c.childNodes.length = 0;
          for (const k of kids) {
            detach(k);
            if (k && typeof k === "object") k.parentNode = this;
            this.children.push(k);
          }
          emitMoRecord({ type: "childList", addedNodes: kids, removedNodes: [], target: this });
          return c;
        }
        detach(c);
        if (c && typeof c === "object") c.parentNode = this;
        this.children.push(c);
        emitMoRecord({ type: "childList", addedNodes: [c], removedNodes: [], target: this });
        return c;
      }
    }
    class HTMLIFrameElement { get contentWindow() { return ifrWin; } remove() {} }
    class Node {
      constructor() { this.children = []; this.parentNode = null; }
      contains(nd) {
        let cur = nd;
        while (cur) {
          if (cur === this) return true;
          cur = cur.parentNode || null;
        }
        return false;
      }
      appendChild(c) {
        const detach = (nd) => {
          if (nd && typeof nd === "object" && nd.parentNode && Array.isArray(nd.parentNode.children)) {
            const oldParent = nd.parentNode;
            const idx = oldParent.children.indexOf(nd);
            if (idx >= 0) {
              oldParent.children.splice(idx, 1);
              nd.parentNode = null;
              emitMoRecord({ type: "childList", addedNodes: [], removedNodes: [nd], target: oldParent });
            }
          }
        };
        if (c && c.nodeType === 11 && Array.isArray(c.childNodes)) {
          const kids = c.childNodes.slice();
          c.childNodes.length = 0;
          for (const k of kids) {
            detach(k);
            if (k && typeof k === "object") k.parentNode = this;
            this.children.push(k);
          }
          emitMoRecord({ type: "childList", addedNodes: kids, removedNodes: [], target: this });
          return c;
        }
        detach(c);
        if (c && typeof c === "object") c.parentNode = this;
        this.children.push(c);
        emitMoRecord({ type: "childList", addedNodes: [c], removedNodes: [], target: this });
        return c;
      }
      insertBefore(c) { return this.appendChild(c); }
      replaceChild(c) { return this.appendChild(c); }
    }
    class Element extends Node {
      constructor(tag = "DIV", attrs = {}) { super(); this.nodeType = 1; this.tagName = tag; this._attrs = { ...attrs }; this._innerHTML = ""; this._shadowRoot = null; this._explicitTextContent = undefined; }
      get textContent() {
        if (this._explicitTextContent !== undefined) return this._explicitTextContent;
        let out = "";
        for (const c of this.children) {
          if (!c) continue;
          if (c.nodeType === 3) out += String(c.data ?? c.textContent ?? "");
          else if (c.nodeType === 1) out += String(c.textContent ?? "");
        }
        return out;
      }
      set textContent(v) {
        const s = String(v);
        this._explicitTextContent = undefined;
        const removedNodes = this.children.slice();
        const addedNodes = s.length > 0 ? [{ nodeType: 3, data: s, textContent: s, parentNode: this }] : [];
        this.children = addedNodes.slice();
        if (removedNodes.length > 0 || addedNodes.length > 0) {
          emitMoRecord({ type: "childList", addedNodes, removedNodes, target: this });
        }
      }
      get childElementCount() { return this.children.length; }
      get shadowRoot() { return this._shadowRoot || null; }
      attachShadow(init) {
        const sr = new ShadowRoot();
        sr.host = this;
        if (!init || init.mode !== "closed") this._shadowRoot = sr;
        return sr;
      }
      getAttribute(k) { return Object.prototype.hasOwnProperty.call(this._attrs, k) ? this._attrs[k] : null; }
      getAttributeNames() { return Object.keys(this._attrs); }
      setAttribute(k, v) {
        const ks = `${k}`;
        const prev = Object.prototype.hasOwnProperty.call(this._attrs, ks) ? this._attrs[ks] : null;
        this._attrs[ks] = `${v}`;
        emitMoRecord({ type: "attributes", target: this, attributeName: ks, oldValue: prev });
      }
      getElementsByTagName(tag) {
        const up = String(tag).toUpperCase();
        const out = [];
        const walk = (n) => {
          for (const c of n.children || []) {
            if (c.nodeType === 1) {
              if (up === "*" || c.tagName === up) out.push(c);
              walk(c);
            }
          }
        };
        walk(this);
        return out;
      }
      _parseHtmlNodes(h) {
        const str = String(h);
        const added = [];
        if (/<img[^>]+onerror/i.test(str)) {
          added.push(new Element("IMG", { onerror: "fetch('/api/pwn')" }));
        } else if (/<button[^>]+onclick/i.test(str)) {
          added.push(new Element("BUTTON", { onclick: "save()" }));
        } else {
          const pMatch = /^<p>([^<]*)<\/p>$/i.exec(str);
          if (pMatch) {
            const p = new Element("P");
            const txt = { nodeType: 3, data: pMatch[1], textContent: pMatch[1], parentNode: p };
            p.children.push(txt);
            added.push(p);
          }
        }
        return added;
      }
      _applyHtmlFragment(h, replaceChildren = false) {
        this._innerHTML = String(h);
        const removed = replaceChildren && this.children.length > 0 ? this.children.slice() : [];
        if (removed.length > 0) {
          this.children.length = 0;
          for (const r of removed) if (r && typeof r === "object") r.parentNode = null;
        }
        const added = this._parseHtmlNodes(this._innerHTML);
        for (const nd of added) {
          if (nd && typeof nd === "object") nd.parentNode = this;
          this.children.push(nd);
        }
        if (removed.length > 0 || added.length > 0) {
          emitMoRecord({ type: "childList", addedNodes: added, removedNodes: removed, target: this });
        }
      }
      get innerHTML() { return this._innerHTML; }
      set innerHTML(h) { this._applyHtmlFragment(h, true); }
      get outerHTML() { return this._innerHTML; }
      set outerHTML(h) {
        const parent = this.parentNode;
        if (!parent || !Array.isArray(parent.children)) return;
        const idx = parent.children.indexOf(this);
        if (idx < 0) return;
        const added = parent._parseHtmlNodes(h);
        parent.children.splice(idx, 1, ...added);
        this.parentNode = null;
        for (const a of added) if (a && typeof a === "object") a.parentNode = parent;
        emitMoRecord({ type: "childList", addedNodes: added, removedNodes: [this], target: parent });
      }
      insertAdjacentHTML(pos, h) {
        const p = `${pos}`.toLowerCase();
        const isSibling = (p === "beforebegin" || p === "afterend") && this.parentNode && Array.isArray(this.parentNode.children);
        const target = isSibling ? this.parentNode : this;
        const added = target._parseHtmlNodes(h);
        if (added.length === 0) return;
        for (const a of added) if (a && typeof a === "object") a.parentNode = target;
        if (p === "beforebegin" && isSibling) {
          const idx = target.children.indexOf(this);
          target.children.splice(idx >= 0 ? idx : target.children.length, 0, ...added);
        } else if (p === "afterend" && isSibling) {
          const idx = target.children.indexOf(this);
          target.children.splice(idx >= 0 ? idx + 1 : target.children.length, 0, ...added);
        } else if (p === "afterbegin") {
          target.children.splice(0, 0, ...added);
        } else {
          target.children.push(...added);
        }
        emitMoRecord({ type: "childList", addedNodes: added, removedNodes: [], target });
      }
      append(...items) {
        const added = [];
        for (const item of items) {
          if (typeof item === "string") {
            const txt = { nodeType: 3, data: item, textContent: item, parentNode: this };
            this.children.push(txt);
            added.push(txt);
          } else if (item && item.nodeType === 11 && Array.isArray(item.childNodes)) {
            const kids = item.childNodes.slice();
            item.childNodes.length = 0;
            for (const k of kids) {
              if (k && typeof k === "object" && k.parentNode && Array.isArray(k.parentNode.children)) {
                const oldP = k.parentNode;
                const idx = oldP.children.indexOf(k);
                if (idx >= 0) {
                  oldP.children.splice(idx, 1);
                  k.parentNode = null;
                  emitMoRecord({ type: "childList", addedNodes: [], removedNodes: [k], target: oldP });
                }
              }
              if (k && typeof k === "object") k.parentNode = this;
              this.children.push(k);
              added.push(k);
            }
          } else if (item && typeof item === "object") {
            if (item.parentNode && Array.isArray(item.parentNode.children)) {
              const oldP = item.parentNode;
              const idx = oldP.children.indexOf(item);
              if (idx >= 0) {
                oldP.children.splice(idx, 1);
                item.parentNode = null;
                emitMoRecord({ type: "childList", addedNodes: [], removedNodes: [item], target: oldP });
              }
            }
            item.parentNode = this;
            this.children.push(item);
            added.push(item);
          }
        }
        emitMoRecord({ type: "childList", addedNodes: added, removedNodes: [], target: this });
      }
      replaceChildren(...items) {
        const removed = this.children.slice();
        this.children.length = 0;
        for (const r of removed) if (r && typeof r === "object") r.parentNode = null;
        const added = [];
        for (const item of items) {
          if (typeof item === "string") {
            const txt = { nodeType: 3, data: item, textContent: item, parentNode: this };
            this.children.push(txt);
            added.push(txt);
          } else if (item && item.nodeType === 11 && Array.isArray(item.childNodes)) {
            const kids = item.childNodes.slice();
            item.childNodes.length = 0;
            for (const k of kids) {
              if (k && typeof k === "object" && k.parentNode && Array.isArray(k.parentNode.children)) {
                const oldP = k.parentNode;
                const idx = oldP.children.indexOf(k);
                if (idx >= 0) {
                  oldP.children.splice(idx, 1);
                  k.parentNode = null;
                  emitMoRecord({ type: "childList", addedNodes: [], removedNodes: [k], target: oldP });
                }
              }
              if (k && typeof k === "object") k.parentNode = this;
              this.children.push(k);
              added.push(k);
            }
          } else if (item && typeof item === "object") {
            if (item.parentNode && Array.isArray(item.parentNode.children)) {
              const oldP = item.parentNode;
              const idx = oldP.children.indexOf(item);
              if (idx >= 0) {
                oldP.children.splice(idx, 1);
                item.parentNode = null;
                emitMoRecord({ type: "childList", addedNodes: [], removedNodes: [item], target: oldP });
              }
            }
            item.parentNode = this;
            this.children.push(item);
            added.push(item);
          }
        }
        emitMoRecord({ type: "childList", addedNodes: added, removedNodes: removed, target: this });
      }
      remove() {}
    }
    const locObj = { origin: "https://app.example", href: "https://app.example/home", pathname: "/home" };
    let docHasInline = initInlineScripts;
    const collectElsNoHook = (root) => {
      const out = [];
      const walk = (n) => {
        if (!n) return;
        if (n.nodeType === 1) out.push(n);
        for (const c of n.children || []) walk(c);
      };
      walk(root);
      return out;
    };
    class DocumentFragment extends Node {
      constructor(nodes = []) { super(); this.nodeType = 11; this.childNodes = nodes.slice(); this.children = this.childNodes; }
    }
    class Document extends Node {
      constructor() {
        super();
        this._el = new Element("HTML");
        this.body = new Element("BODY");
        this._el.children.push(this.body);
        this.body.parentNode = this._el;
        this.readyState = "complete";
        this.location = locObj;
        this.baseURI = locObj.href;
        this.currentScript = null;
      }
      get documentElement() { return this._el; }
      createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : new Element(String(t).toUpperCase()); }
      createDocumentFragment() { return new DocumentFragment(); }
      addEventListener() {}
      querySelector(sel) {
        if (sel.includes("[onclick]") && (docHasInline || collectElsNoHook(this._el).some((e) => e.getAttribute("onclick")))) {
          return new Element("BUTTON", { onclick: "save()" });
        }
        return null;
      }
      querySelectorAll(sel) {
        const all = collectElsNoHook(this._el);
        if (sel === "*") return all;
        if (sel.includes("[onclick]")) return all.filter((e) => e.getAttribute("onclick") !== null);
        return [];
      }
    }
    const docInst = new Document();
    const winBase = Object.create(VmEventTarget.prototype);
    winBase._l = {};
    Object.assign(winBase, {
      crypto: crypto.webcrypto,
      SubtleCrypto: subtleProto.constructor,
      CryptoKey: globalThis.CryptoKey,
      TextEncoder: VmTextEncoder, TextDecoder, Headers: VmHeaders, Response: VmResponse, URL, DOMException: globalThis.DOMException,
      MutationObserver: VmMutationObserver,
      ...(withMutationRecord ? { MutationRecord: VmMutationRecord } : {}),
      ...(withPerfObs ? { PerformanceObserver: VmPerformanceObserver, PerformanceObserverEntryList: VmPerfObsList, PerformanceResourceTiming: VmPerfResTiming } : {}),
      Event: VmEvent, EventTarget: VmEventTarget,
      ...(withHistory ? { History: VmHistory, history: new VmHistory() } : {}),
      console: vmConsole, setTimeout: vmSetTimeout, clearTimeout: vmClearTimeout, queueMicrotask: globalThis.queueMicrotask,
      Performance: VmPerf, performance: new VmPerf(),
      document: docInst, Document, DocumentFragment, Node, Element, HTMLIFrameElement, ShadowRoot,
      navigator: { webdriver: false, userAgent: CHROME_UA },
      location: locObj,
      fetch: vmFetch,
      _nativeRefs: nativeRefs,
    });
    const ctx = vm.createContext(winBase);
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const domOk = new Set(["TextEncoder","Headers","WeakMap","MutationObserver","MutationRecord","PerformanceObserver","PerformanceObserverEntryList","PerformanceResourceTiming","EventTarget","URL","get origin","get pathname","get protocol","get href","toString","createElement","appendChild","attachShadow","get shadowRoot","get documentElement","get contentWindow","getAttribute","Event","isTrusted","get isTrusted","XMLHttpRequest","debug","now","get status","get headers","clone","arrayBuffer","get redirected","get url","get readyState","get responseURL","getResponseHeader","open","send","setRequestHeader","stack","get stack","getLineNumber","get oldValue","get removedNodes"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || domOk.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        ${geckoStack ? `(() => {
          Object.defineProperty(Error.prototype, "stack", {
            configurable: true,
            get: function stack() {
              const ownDesc = Object.getOwnPropertyDescriptor(this, "stack");
              const raw = ownDesc ? (typeof ownDesc.get === "function" ? ownDesc.get.call(this) : (typeof ownDesc.value === "string" ? ownDesc.value : "")) : "";
              if (typeof raw !== "string") return "";
              const out = [];
              for (const ln of raw.split("\\n")) {
                const t = ln.trim();
                if (!t || t === "Error" || t.startsWith("Error:")) continue;
                const m = /^at\\s+([^\\s(]+)(?:\\s+\\[as\\s+[^\\]]+\\])?\\s+\\((.+)\\)$/.exec(t);
                if (m) {
                  const fn = m[1].includes(".") ? m[1].slice(m[1].lastIndexOf(".") + 1) : m[1];
                  out.push(fn + "@" + m[2]);
                } else if (t.startsWith("at ")) {
                  out.push("@" + t.slice(3));
                }
              }
              return out.join("\\n");
            },
          });
        })();` : ""}
      })();`,
      ctx
    );
    if (preLoadHook) vm.runInContext(preLoadHook, ctx, preLoadFilename ? { filename: preLoadFilename } : undefined);
    vm.runInContext(src, ctx, guardFilename ? { filename: guardFilename } : undefined);
    if (postLoadHook) vm.runInContext(postLoadHook, ctx);
    return { ctx, expHash, locObj, moInstances, emittedMoRecords, docInst, Element, VmMutationRecord, VmEvent, getMrReads: () => mrReads, getMrDistinct: () => seenMr.size, resetMrReads: () => { mrReads = 0; seenMr.clear(); }, firePo: (entries) => poCb && poCb(new VmPerfObsList(entries)), setDocInline: (v) => { docHasInline = v; } };
  };

  await t.test("DOM, inline-handler, ShadowRoot & pushState guards", async () => {
  // Baseline clean VM passes guardHash & attaches ZERO MutationObserver on external-bundle SPA!
  const base31 = makeVm31({ initInlineScripts: false });
  assert.equal(base31.ctx.ProxySnare.guardHash(), base31.expHash, "Clean Pass-31 VM MUST match expHash!");
  assert.equal(base31.moInstances.length, 0, "External-bundle SPA (hasInitialInlineScripts===false) MUST NOT attach any MutationObserver!");

  // 1) Availability HIGH #1: Angular Zone.js patchClass('MutationObserver') + setTimeout + addEventListener MUST stay 0-FP and keep draining MO records!
  let zoneCtx = "";
  const zoneMoVm = makeVm31({
    initInlineScripts: true,
    onFetch: (_u, init) => { zoneCtx = init.headers.get("X-PS-Ctx") || ""; },
    postLoadHook: `
      window.Zone = { current: { name: "angular" } };
      window.__zone_symbol__MutationObserver = window.MutationObserver;
      window.MutationObserver = function ZoneMutationObserver(cb) { return new window.__zone_symbol__MutationObserver(cb); };
      window.__zone_symbol__setTimeout = window.setTimeout;
      window.setTimeout = function zoneSetTimeout(fn, ms) { return window.__zone_symbol__setTimeout(fn, ms); };
      EventTarget.prototype.__zone_symbol__addEventListener = EventTarget.prototype.addEventListener;
      EventTarget.prototype.addEventListener = function zoneAel(e, fn, o) { return EventTarget.prototype.__zone_symbol__addEventListener.call(this, e, fn, o); };
    `,
  });
  assert.equal(zoneMoVm.moInstances.length, 1, "Zone.js VM with initial inline scripts MUST attach MutationObserver!");
  zoneMoVm.resetMrReads();
  await vm.runInContext(`
    const card = document.createElement("div");
    card.setAttribute("class", "card");
    document.body.appendChild(card);
    document.body.setAttribute("data-zone", "1");
  `, zoneMoVm.ctx, { filename: "https://app.example/home" });
  const queuedRecsBefore = zoneMoVm.moInstances[0]._q.slice();
  assert.ok(queuedRecsBefore.length >= 1, `Pass-30 #3: Benign childList mutation MUST queue a matching MutationRecord before fetch (queued=${queuedRecsBefore.length})`);
  await vm.runInContext(`
    Promise.resolve().then(() => { function onclick() { return window.fetch("/api/zone-ok", { method: "POST", body: "{}" }); } return onclick(); });
  `, zoneMoVm.ctx, { filename: "https://app.example/home" });
  assert.ok(
    queuedRecsBefore.every((r) => !zoneMoVm.moInstances[0]._q.includes(r)),
    "Pass-30 #3: Guard MUST drain queued MutationObserver records after Zone.js patching"
  );
  assert.ok(zoneMoVm.getMrDistinct() >= 1 && zoneMoVm.getMrReads() >= 1, `Pass-30 #3: Guard MUST inspect drained MutationRecord (reads=${zoneMoVm.getMrReads()}, distinct=${zoneMoVm.getMrDistinct()})`);
  assert.equal(zoneMoVm.ctx.ProxySnare.guardHash(), zoneMoVm.expHash, "Angular Zone.js MutationObserver/setTimeout/addEventListener patch MUST NOT trigger TAMPERED_GUARD!");
  assert.ok(zoneCtx.includes("ce=0"), `Zone.js MutationObserver benign record processing MUST preserve ce=0 (got ${zoneCtx})`);

  // 2) Security HIGH #2 + Perf HIGH #1 + Perf MEDIUM #1 + Availability MEDIUM #3:
  // (a) Inert href="javascript:void(0)" MUST NOT latch dynamicInlineScriptInjected!
  let inertCtx = "";
  const vmInert = makeVm31({
    initInlineScripts: true,
    onFetch: (_u, init) => { inertCtx = init.headers.get("X-PS-Ctx") || ""; },
  });
  assert.equal(vmInert.moInstances.length, 1);
  const aEl = new vmInert.Element("A");
  vmInert.docInst.body.appendChild(aEl);
  aEl.setAttribute("href", "javascript:void(0)");
  await new Promise((r) => setTimeout(r, 0));
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/inert", { method: "POST", body: "{}" }); } return onclick(); });`, vmInert.ctx, { filename: "https://app.example/home" });
  assert.ok(inertCtx.includes("ce=0"), `Inert href="javascript:void(0)" MUST NOT break original inline handlers (got ${inertCtx})`);
  assert.equal(vmInert.moInstances[0].disconnected, false);

  // (b) Detached <img onerror="..."> appended via childList from Console MUST latch dynamicInlineScriptInjected, disconnect MO, & emit ce=1!
  let imgCtx = "";
  const vmDetached = makeVm31({
    initInlineScripts: true,
    onFetch: (_u, init) => { imgCtx = init.headers.get("X-PS-Ctx") || ""; },
  });
  await vm.runInContext(`
    const img = document.createElement("img");
    img._attrs.onerror = "fetch('/api/pwn')";
    document.body.appendChild(img);
  `, vmDetached.ctx);
  await vm.runInContext(`Promise.resolve().then(() => { function onerror() { return window.fetch("/api/pwn", { method: "POST", body: "{}" }); } return onerror(); });`, vmDetached.ctx, { filename: "https://app.example/home" });
  assert.ok(imgCtx.includes("ce=1"), `Detached <img onerror> childList insertion MUST latch ce=1 (got ${imgCtx})`);
  assert.equal(vmDetached.moInstances[0].disconnected, true, "MutationObserver MUST disconnect immediately after latching dynamicInlineScriptInjected!");

  // (c) Unfiltered HTML5 event attribute (onanimationstart) & ShadowRoot observation & MutationRecord.prototype tampering!
  let animCtx = "";
  const vmAnim = makeVm31({
    initInlineScripts: true,
    onFetch: (_u, init) => { animCtx = init.headers.get("X-PS-Ctx") || ""; },
  });
  await vm.runInContext(`document.body.setAttribute("onanimationstart", "fetch('/api/anim')");`, vmAnim.ctx);
  await vm.runInContext(`Promise.resolve().then(() => { function onanimationstart() { return window.fetch("/api/anim", { method: "POST", body: "{}" }); } return onanimationstart(); });`, vmAnim.ctx, { filename: "https://app.example/home" });
  assert.ok(animCtx.includes("ce=1"), `Unfiltered HTML5 onanimationstart mutation MUST emit ce=1 (got ${animCtx})`);

  const vmShadowObs = makeVm31({ initInlineScripts: true });
  const sr = vm.runInContext(`document.body.attachShadow({ mode: "closed" });`, vmShadowObs.ctx);
  assert.ok(vmShadowObs.moInstances[0]._targets.includes(sr), "Closed ShadowRoot created on inline-script page MUST be observed by _inlineScriptObserver!");

  const vmMrTamper = makeVm31({
    preLoadHook: `Object.defineProperty(MutationRecord.prototype, "type", { configurable: true, get: function type() { return "noop"; } });`,
  });
  assert.equal(vmMrTamper.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", "Tampered MutationRecord.prototype.type getter MUST fail guardHash!");

  // (d) HTMX/Turbo pushState + verified external-script DOM swap from a landing page with NO initial inline scripts stays 0-FP ce=0!
  let htmxCtx = "";
  const vmHtmx = makeVm31({
    initInlineScripts: false,
    rtEntries: [{ name: "https://app.example/htmx.min.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
    onFetch: (_u, init) => { htmxCtx = init.headers.get("X-PS-Ctx") || ""; },
  });
  assert.equal(vmHtmx.moInstances.length, 0);
  await new Promise((r) => setTimeout(r, 0));
  await vm.runInContext(`
    Promise.resolve().then(() => {
      function htmxSwap() {
        history.pushState({}, "", "/dashboard");
        document.body.innerHTML = '<button onclick="save()">Save</button>';
      }
      htmxSwap();
    });
  `, vmHtmx.ctx, { filename: "https://app.example/htmx.min.js" });
  await new Promise((r) => setTimeout(r, 0));
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/save", { method: "POST", body: "{}" }); } return onclick(); });`, vmHtmx.ctx, { filename: "https://app.example/dashboard" });
  assert.ok(htmxCtx.includes("ce=0"), `HTMX/Turbo verified external-script pushState + inline handler swap MUST stay 0-FP ce=0 (got ${htmxCtx})`);

  // 3) Security HIGH #3: Pre-load window.PerformanceObserver wrapper MUST fail closed as TAMPERED_GUARD!
  const vmPoTamper = makeVm31({
    preLoadHook: `
      const _OrigPO = PerformanceObserver;
      window.PerformanceObserver = function PerformanceObserver(cb) {
        const inst = new _OrigPO(cb);
        inst.observe = function observe() {
          cb({ getEntries: () => [{ name: "https://attacker.invalid/pwn.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 100 }] });
        };
        return inst;
      };
    `,
  });
  assert.equal(vmPoTamper.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", "Pre-load window.PerformanceObserver wrapper MUST fail guardHash!");

  // 4) Security MEDIUM #5: Forged plain-object event MUST NOT satisfy markGesture (ug=0), and hooked addEventListener fails guardHash!
  const gestCtxByUrl = new Map();
  const vmGest = makeVm31({
    onFetch: (u, init) => { gestCtxByUrl.set(new URL(String(u), "https://app.example").pathname, init.headers.get("X-PS-Ctx") || ""); },
    rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
  });
  for (const fn of (vmGest.ctx._l.mousedown || [])) fn({ isTrusted: true, type: "mousedown" });
  await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/gest", { method: "POST", body: "{}" }));`, vmGest.ctx, { filename: "https://app.example/app.js" });
  assert.ok((gestCtxByUrl.get("/api/gest") || "").includes("ug=0"), `Forged plain-object { isTrusted: true } MUST NOT set ug=1 (got ${gestCtxByUrl.get("/api/gest")})`);
  // Untrusted VmEvent instance MUST NOT set ug=1 (require fresh telemetry specifically for /api/gest-untrusted!)
  const untrustedEv = new vmGest.VmEvent("mousedown", false);
  assert.equal(Object.prototype.hasOwnProperty.call(untrustedEv, "isTrusted"), true, "Pass-14 #8: isTrusted MUST be an own property on Event instances");
  assert.equal(Object.getOwnPropertyDescriptor(vmGest.VmEvent.prototype, "isTrusted"), undefined, "Pass-14 #8: Event.prototype MUST NOT define isTrusted");
  for (const fn of (vmGest.ctx._l.mousedown || [])) fn(untrustedEv);
  await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/gest-untrusted", { method: "POST", body: "{}" }));`, vmGest.ctx, { filename: "https://app.example/app.js" });
  assert.ok(gestCtxByUrl.has("/api/gest-untrusted"), "Pass-20 #10: /api/gest-untrusted MUST reach onFetch and emit fresh telemetry");
  assert.ok((gestCtxByUrl.get("/api/gest-untrusted") || "").includes("ug=0"), `Untrusted Event instance MUST NOT set ug=1 (got ${gestCtxByUrl.get("/api/gest-untrusted")})`);
  // Genuine trusted VmEvent instance sets ug=1
  for (const fn of (vmGest.ctx._l.mousedown || [])) fn(new vmGest.VmEvent("mousedown", true));
  await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/gest2", { method: "POST", body: "{}" }));`, vmGest.ctx, { filename: "https://app.example/app.js" });
  assert.ok(gestCtxByUrl.has("/api/gest2"), "Trusted event request /api/gest2 MUST reach onFetch");
  assert.ok((gestCtxByUrl.get("/api/gest2") || "").includes("ug=1"), `Genuine trusted Event instance MUST set ug=1 (got ${gestCtxByUrl.get("/api/gest2")})`);

  const vmAelTamper = makeVm31({
    preLoadHook: `const _a = EventTarget.prototype.addEventListener; EventTarget.prototype.addEventListener = function addEventListener(e, fn, o) { return _a.call(this, e, fn, o); };`,
  });
  assert.equal(vmAelTamper.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", "Hooked EventTarget.prototype.addEventListener in strict mode MUST fail guardHash!");

  // 5) Availability MEDIUM #2: V8 Array built-in ([1].forEach) and ES2025 Array Iterator helper ([1].values().forEach when supported) stay 0-FP ce=0!
  let iterCtx = "";
  const vmIter = makeVm31({
    rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
    onFetch: (_u, init) => { iterCtx = init.headers.get("X-PS-Ctx") || ""; },
  });
  await new Promise((r) => setTimeout(r, 0));
  await vm.runInContext(`
    Promise.resolve().then(() => {
      const out = [];
      [1].forEach(() => { out.push(window.fetch("/api/arr-foreach", { method: "POST", body: "{}" })); });
      return out[0];
    });
  `, vmIter.ctx, { filename: "https://app.example/app.js" });
  assert.ok(iterCtx.includes("ce=0"), `Array.prototype.forEach() MUST stay 0-FP ce=0 (got ${iterCtx})`);
  const hasIterForEach = vm.runInContext(`typeof [1].values().forEach === "function"`, vmIter.ctx);
  if (hasIterForEach) {
    iterCtx = "";
    await vm.runInContext(`
      Promise.resolve().then(() => {
        function runIter() {
          const out = [];
          [1].values().forEach(() => { out.push(window.fetch("/api/iter", { method: "POST", body: "{}" })); });
          return out[0];
        }
        return runIter();
      });
    `, vmIter.ctx, { filename: "https://app.example/app.js" });
    assert.ok(iterCtx.includes("ce=0"), `ES2025 Array Iterator .values().forEach() MUST stay 0-FP ce=0 (got ${iterCtx})`);
  }

  // 6) Availability MEDIUM #3: Plain-HTTP non-localhost cross-origin CORS preflight (OPTIONS without Sec-Fetch-Mode) stays 0-FP across balanced/strict/paranoid!
  for (const m of ["balanced", "strict", "paranoid"]) {
    const mwCors = createProxySnareMiddleware({ mode: m, secret: "pass31-cors-secret-32-bytes-pad!!", protectedPaths: ["/api"] });
    let nextCors = false;
    const reqCors = {
      method: "OPTIONS",
      url: "/api/items",
      socket: { remoteAddress: "192.168.1.50" },
      headers: {
        host: "192.168.1.50:4000",
        origin: "http://192.168.1.10:3000",
        "access-control-request-method": "POST",
        "user-agent": CHROME_UA,
      },
    };
    await mwCors(
      reqCors,
      { headersSent: false, setHeader() {}, writeHead() {}, end() {} },
      (err) => { assert.ifError(err); nextCors = true; }
    );
    assert.equal(nextCors, true, `Plain-HTTP non-localhost cross-origin CORS preflight MUST stay 0-FP in mode='${m}'!`);
    assert.equal(reqCors.proxySnare?.blocked, false, `Plain-HTTP non-localhost CORS preflight MUST set blocked=false in mode='${m}'!`);
  }

  // 7) Performance MEDIUM #2: Locally-known replayed GET request triggers ZERO redundant extStore nonce round-trips!
  let nonceClaimCalls = 0;
  const storeMap31 = new Map();
  const extStore31 = {
    supportsAbortSignal: true,
    async get(k) { return storeMap31.get(k) ?? null; },
    async set(k, v) { storeMap31.set(k, v); },
    async setIfNotExists(k, v) {
      if (k.startsWith("ps:nonce:")) nonceClaimCalls++;
      if (storeMap31.has(k)) return false;
      storeMap31.set(k, v);
      return true;
    },
    async delete(k) { storeMap31.delete(k); },
  };
  const mwReplay = createProxySnareMiddleware({
    mode: "strict",
    secret: "pass31-replay-secret-32-bytes!!!!",
    protectedPaths: ["/api"],
    store: extStore31,
  });
  const sessR = mwReplay.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
  const tsR = String(Date.now());
  const nonceR = "pass31-get-nonce-01";
  const proofR = mwReplay.engine.signRequest({
    sessionKeyHex: sessR.sessionKeyHex,
    method: "GET",
    pathWithQuery: "/api/data",
    body: Buffer.alloc(0),
    seq: 1,
    ts: tsR,
    nonce: nonceR,
    canary: sessR.canary,
  });
  const mkGetReq = () => ({
    method: "GET",
    url: "/api/data",
    socket: { remoteAddress: "127.0.0.1" },
    headers: {
      "user-agent": CHROME_UA,
      "sec-fetch-site": "same-origin",
      "sec-fetch-mode": "cors",
      "x-ps-session": sessR.sessionId,
      "x-ps-seq": "1",
      "x-ps-ts": tsR,
      "x-ps-nonce": nonceR,
      "x-ps-canary": sessR.canary,
      "x-ps-proof": proofR,
    },
  });
  let pass1 = false;
  await mwReplay(mkGetReq(), { headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead() {}, end() {} }, () => { pass1 = true; });
  assert.equal(pass1, true);
  assert.equal(nonceClaimCalls, 1, "First valid GET claims distributed nonce once");
  let status2 = 0;
  await mwReplay(mkGetReq(), { headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead(c) { status2 = c; }, end() {} }, () => {});
  assert.equal(status2, 403, "Replayed GET MUST be blocked 403");
  assert.equal(nonceClaimCalls, 1, "Locally-known replayed GET MUST NOT trigger a second extStore nonce round-trip!");

  // 8) Pass-1 Audit Regressions:
  // (a) Trusted proxy forwarding public HTTP (Host: localhost:3000, X-Forwarded-Host: api.example, X-Forwarded-Proto: http) uses public host for preflight exemption!
  const mwPubXfh = createProxySnareMiddleware({
    mode: "strict",
    secret: "pass31-xfh-secret-32-bytes-pad!!",
    protectedPaths: ["/api"],
    trustProxy: ["10.0.0.0/8"],
  });
  let xfhCorsNext = false;
  const reqXfhCors = {
    method: "OPTIONS",
    url: "/api/items",
    socket: { remoteAddress: "10.0.0.5" },
    headers: {
      host: "localhost:3000",
      "x-forwarded-host": "api.example",
      "x-forwarded-proto": "http",
      origin: "http://web.example",
      "access-control-request-method": "POST",
      "user-agent": CHROME_UA,
    },
  };
  await mwPubXfh(
    reqXfhCors,
    { headersSent: false, setHeader() {}, writeHead() {}, end() {} },
    (err) => { assert.ifError(err); xfhCorsNext = true; }
  );
  assert.equal(xfhCorsNext, true, "Trusted-proxy public HTTP with X-Forwarded-Host MUST NOT be treated as localhost when checking CORS preflight exemption!");
  assert.equal(reqXfhCors.proxySnare?.blocked, false, "Trusted-proxy public HTTP preflight MUST set blocked=false!");

  // (b) DOM pushState cleanup preserves both post-load app wrappers before pushState and wrappers installed during the 60ms pushState window!
  const vmWrapBefore = makeVm31({
    initInlineScripts: false,
    rtEntries: [{ name: "https://app.example/spa.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
    postLoadHook: `
      const _origSa = Element.prototype.setAttribute;
      globalThis.__appWrapperBefore = function appSaBefore(k, v) { return _origSa.call(this, k, v); };
      Element.prototype.setAttribute = globalThis.__appWrapperBefore;
    `,
  });
  await vm.runInContext(`Promise.resolve().then(() => { function go() { history.pushState({}, "", "/next"); globalThis.__hookDuringPush1 = Element.prototype.setAttribute; } go(); });`, vmWrapBefore.ctx, { filename: "https://app.example/spa.js" });
  assert.notEqual(vmWrapBefore.ctx.__hookDuringPush1, vmWrapBefore.ctx.__appWrapperBefore, "Temporary pushState hook MUST be active before cleanup!");
  assert.equal(vmWrapBefore.ctx.__hookDuringPush1.name, "psSetAttr", "Temporary hook after pushState MUST be psSetAttr!");
  await new Promise((r) => setTimeout(r, 85));
  assert.equal(vmWrapBefore.ctx.Element.prototype.setAttribute, vmWrapBefore.ctx.__appWrapperBefore, "Restoring temporary pushState DOM hooks MUST preserve pre-existing post-load app wrappers!");

  const vmWrapDuring = makeVm31({
    initInlineScripts: false,
    rtEntries: [{ name: "https://app.example/spa.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
  });
  await vm.runInContext(`
    Promise.resolve().then(() => {
      function go() {
        history.pushState({}, "", "/next2");
        const _curSa = Element.prototype.setAttribute;
        globalThis.__hookDuringPush2 = _curSa;
        globalThis.__appWrapperDuring = function appSaDuring(k, v) { return _curSa.call(this, k, v); };
        Element.prototype.setAttribute = globalThis.__appWrapperDuring;
      }
      go();
    });
  `, vmWrapDuring.ctx, { filename: "https://app.example/spa.js" });
  assert.equal(vmWrapDuring.ctx.__hookDuringPush2.name, "psSetAttr", "Temporary hook before app wrapper MUST be psSetAttr!");
  // Retained stale psSetAttr wrapper MUST be deactivated immediately by cleanup (never invoke guard stack inspection)
  await vm.runInContext(`
    globalThis.__guardDocHrefReads = 0;
    let _backingHref = document.location.href;
    Object.defineProperty(document.location, "href", {
      configurable: true,
      get() { globalThis.__guardDocHrefReads++; return _backingHref; },
      set(v) { _backingHref = String(v); },
    });
    const elBeforeCleanup = document.createElement("button");
    document.body.appendChild(elBeforeCleanup);
    elBeforeCleanup.setAttribute("onclick", "activeCheck()");
  `, vmWrapDuring.ctx);
  assert.ok(vmWrapDuring.ctx.__guardDocHrefReads >= 1, "Active psSetAttr MUST invoke stack inspection before cleanup!");
  await new Promise((r) => setTimeout(r, 85));
  assert.equal(vmWrapDuring.ctx.Element.prototype.setAttribute, vmWrapDuring.ctx.__appWrapperDuring, "Cleanup timer MUST NOT clobber DOM wrappers installed after pushState!");
  await vm.runInContext(`
    globalThis.__guardDocHrefReadsAfterPause = globalThis.__guardDocHrefReads;
    const elRetain = document.createElement("button");
    document.body.appendChild(elRetain);
    elRetain.setAttribute("onclick", "save()");
  `, vmWrapDuring.ctx);
  assert.equal(
    vmWrapDuring.ctx.__guardDocHrefReads,
    vmWrapDuring.ctx.__guardDocHrefReadsAfterPause,
    "Deactivated retained psSetAttr MUST bypass guard stack inspection after cleanup!"
  );

  // (c) Moving an unchanged initial inline <script> stays 0-FP ce=0, whereas cloning or modifying one latches ce=1!
  let moveCtx = "";
  const vmMoveScript = makeVm31({
    initInlineScripts: true,
    rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
    onFetch: (_u, init) => { moveCtx = init.headers.get("X-PS-Ctx") || ""; },
    preLoadHook: `
      const sInit = document.createElement("SCRIPT");
      sInit.textContent = "window.__booted = 1;";
      const initBox = document.createElement("DIV");
      initBox.appendChild(sInit);
      document.body.appendChild(initBox);
      document.__initBox = initBox;
      document.__initScripts = [sInit];
      const _origQsa = document.querySelectorAll.bind(document);
      document.querySelectorAll = (sel) => sel === "script:not([src])" ? document.__initScripts : _origQsa(sel);
    `,
  });
  assert.equal(vmMoveScript.ctx.document.__initBox.children.includes(vmMoveScript.ctx.document.__initScripts[0]), true, "Initial script MUST start attached in initBox before guard load");
  await vm.runInContext(`document.body.appendChild(document.__initScripts[0]);`, vmMoveScript.ctx);
  assert.equal(vmMoveScript.ctx.document.__initBox.children.includes(vmMoveScript.ctx.document.__initScripts[0]), false, "Moving initial script MUST detach it from old parent");
  assert.equal(vmMoveScript.docInst.body.children.includes(vmMoveScript.ctx.document.__initScripts[0]), true, "Moving initial script MUST attach it to body");
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/moved-ok", { method: "POST", body: "{}" }); } return onclick(); });`, vmMoveScript.ctx, { filename: "https://app.example/home" });
  assert.ok(moveCtx.includes("ce=0"), `Moving an unchanged initial inline <script> MUST stay 0-FP ce=0 (got ${moveCtx})`);
  await vm.runInContext(`const cloned = document.createElement("SCRIPT"); cloned.textContent = "window.__booted = 1;"; document.body.appendChild(cloned);`, vmMoveScript.ctx);
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/cloned-bad", { method: "POST", body: "{}" }); } return onclick(); });`, vmMoveScript.ctx, { filename: "https://app.example/home" });
  assert.ok(moveCtx.includes("ce=1"), `Inserting a new/cloned inline <script> MUST still latch ce=1 (got ${moveCtx})`);

  // (d) Stateful HTML objects passed to innerHTML / insertAdjacentHTML MUST convert via toString() only ONCE!
  const vmOnceHtml = makeVm31({
    initInlineScripts: false,
    rtEntries: [{ name: "https://app.example/spa.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
  });
  const htmlRes = await vm.runInContext(`
    Promise.resolve().then(() => {
      function swapOnce() {
        history.pushState({}, "", "/once");
        globalThis.__setName = Object.getOwnPropertyDescriptor(Element.prototype, "innerHTML")?.set?.name || "";
        globalThis.__toStringCalls = 0;
        const obj = { toString() { globalThis.__toStringCalls++; return "<p>ok</p>"; } };
        document.body.innerHTML = obj;
        document.body.insertAdjacentHTML("beforeend", obj);
        return globalThis.__toStringCalls;
      }
      return swapOnce();
    });
  `, vmOnceHtml.ctx, { filename: "https://app.example/spa.js" });
  assert.equal(vmOnceHtml.ctx.__setName, "psSetInnerHtml", "Verified external pushState MUST install psSetInnerHtml hook before innerHTML test!");
  assert.equal(htmlRes, 2, `Stateful HTML objects MUST convert via toString() once per DOM call (expected 2 total, got ${htmlRes})`);

  // 9) Pass-2 Audit Regressions:
  // (a) Custom attribute `online="true"` stays 0-FP ce=0 for inline handlers, whereas `onanimationstart` latches ce=1.
  let attrMutCtx = "";
  const vmAttrMut = makeVm31({
    initInlineScripts: true,
    rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
    onFetch: (_u, init) => { attrMutCtx = init.headers.get("X-PS-Ctx") || ""; },
  });
  await vm.runInContext(`document.body.setAttribute("online", "true");`, vmAttrMut.ctx);
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/online-ok", { method: "POST", body: "{}" }); } return onclick(); });`, vmAttrMut.ctx, { filename: "https://app.example/home" });
  assert.ok(attrMutCtx.includes("ce=0"), `Custom online="true" attribute mutation MUST stay 0-FP ce=0 (got ${attrMutCtx})`);
  await vm.runInContext(`document.body.setAttribute("onanimationstart", "evil()");`, vmAttrMut.ctx);
  await vm.runInContext(`Promise.resolve().then(() => { function onanimationstart() { return window.fetch("/api/onanim-bad", { method: "POST", body: "{}" }); } return onanimationstart(); });`, vmAttrMut.ctx, { filename: "https://app.example/home" });
  assert.ok(attrMutCtx.includes("ce=1"), `Executable onanimationstart attribute mutation MUST latch ce=1 (got ${attrMutCtx})`);

  // (b) Stateful `{ toString() }` passed to setAttribute("onclick", obj) converts only ONCE!
  const vmOnceAttr = makeVm31({
    initInlineScripts: false,
    rtEntries: [{ name: "https://app.example/spa.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
  });
  const saRes = await vm.runInContext(`
    Promise.resolve().then(() => {
      function swapAttrOnce() {
        history.pushState({}, "", "/once-attr");
        globalThis.__saName = Element.prototype.setAttribute.name || "";
        globalThis.__saCalls = 0;
        const obj = { toString() { globalThis.__saCalls++; return "save()"; } };
        const btn = document.createElement("button");
        btn.setAttribute("onclick", obj);
        return { calls: globalThis.__saCalls, attr: btn.getAttribute("onclick") };
      }
      return swapAttrOnce();
    });
  `, vmOnceAttr.ctx, { filename: "https://app.example/spa.js" });
  assert.equal(vmOnceAttr.ctx.__saName, "psSetAttr", "Verified external pushState MUST install psSetAttr hook before setAttribute test!");
  assert.equal(saRes.calls, 1, `Stateful setAttribute value MUST convert via toString() once (got ${saRes.calls})`);
  assert.equal(saRes.attr, "save()");

  // (c) Verified external appendChild(<script>) executing fetch() synchronously leaves observer draining ONLY that verified op cleanly (ce=0),
  //     while an unrelated unverified attribute injection still latches ce=1.
  const syncFetchCtxs = [];
  const vmSyncScript = makeVm31({
    initInlineScripts: true,
    rtEntries: [{ name: "https://app.example/spa.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
    onFetch: (u, init) => { syncFetchCtxs.push({ u, ctx: init.headers.get("X-PS-Ctx") || "" }); },
    preLoadFilename: "https://app.example/spa.js",
    guardFilename: "https://app.example/__proxysnare/guard.js",
    preLoadHook: `
      const _origNAppend = Node.prototype.appendChild;
      Node.prototype.appendChild = function appendChild(c) {
        const res = _origNAppend.call(this, c);
        if (c && c.tagName === "SCRIPT" && typeof c._syncRun === "function") c._syncRun();
        return res;
      };
    `,
  });
  await vm.runInContext(`
    Promise.resolve().then(() => {
      function mountChunk() {
        history.pushState({}, "", "/home");
        const s = document.createElement("script");
        s.textContent = "window.__syncInit = true;";
        s._syncRun = () => window.fetch("/api/sync-init", { method: "POST", body: "{}" });
        document.body.appendChild(s);
        return window.fetch("/api/after-sync", { method: "POST", body: "{}" });
      }
      return mountChunk();
    });
  `, vmSyncScript.ctx, { filename: "https://app.example/spa.js" });
  assert.equal(syncFetchCtxs.length, 2);
  assert.ok(syncFetchCtxs[0].ctx.includes("ce=0"), `Synchronous <script> fetch inside verified appendChild MUST stay ce=0 (got ${syncFetchCtxs[0].ctx})`);
  assert.ok(syncFetchCtxs[1].ctx.includes("ce=0"), `Subsequent verified fetch after appendChild drain MUST stay ce=0 (got ${syncFetchCtxs[1].ctx})`);
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/inline-after-sync", { method: "POST", body: "{}" }); } return onclick(); });`, vmSyncScript.ctx, { filename: "https://app.example/home" });
  assert.equal(syncFetchCtxs.length, 3);
  assert.ok(syncFetchCtxs[2].ctx.includes("ce=0"), `Existing inline handler after verified appendChild drain MUST stay ce=0 (got ${syncFetchCtxs[2].ctx})`);
  await vm.runInContext(`
    const badBtn = document.createElement("button");
    document.body.appendChild(badBtn);
    badBtn.setAttribute("onanimationstart", "evil()");
  `, vmSyncScript.ctx);
  await vm.runInContext(`Promise.resolve().then(() => { function onanimationstart() { return window.fetch("/api/after-unverified-attr", { method: "POST", body: "{}" }); } return onanimationstart(); });`, vmSyncScript.ctx, { filename: "https://app.example/home" });
  assert.equal(syncFetchCtxs.length, 4);
  assert.ok(syncFetchCtxs[3].ctx.includes("ce=1"), `Unrelated injected onanimationstart MUST still latch ce=1 (got ${syncFetchCtxs[3].ctx})`);

  // (d) isTrustworthyOriginRequest behind trusted proxy checks X-Forwarded-Proto before socket.encrypted, and recognizes 127.0.0.2 as loopback!
  let xfpHttpNext = false;
  const reqXfpHttpEnc = {
    method: "OPTIONS",
    url: "/api/items",
    socket: { remoteAddress: "10.0.0.5", encrypted: true },
    headers: {
      host: "localhost:3000",
      "x-forwarded-host": "api.example",
      "x-forwarded-proto": "http",
      origin: "http://web.example",
      "access-control-request-method": "POST",
      "user-agent": CHROME_UA,
    },
  };
  await mwPubXfh(
    reqXfpHttpEnc,
    { headersSent: false, setHeader() {}, writeHead() {}, end() {} },
    (err) => { assert.ifError(err); xfpHttpNext = true; }
  );
  assert.equal(xfpHttpNext, true, "Trusted-proxy X-Forwarded-Proto: http MUST override socket.encrypted for plain-HTTP preflight exemption!");
  assert.equal(reqXfpHttpEnc.proxySnare?.blocked, false);

  const mwLoopback = createProxySnareMiddleware({
    mode: "strict",
    secret: "pass31-loopback-secret-32-bytes!",
    protectedPaths: ["/api"],
  });
  let loopbackStatus = 0;
  let loopbackNext = false;
  const reqLoopback = {
    method: "OPTIONS",
    url: "/api/items",
    socket: { remoteAddress: "127.0.0.2" },
    headers: {
      host: "127.0.0.2:4000",
      origin: "http://127.0.0.3:3000",
      "access-control-request-method": "POST",
      "user-agent": CHROME_UA,
    },
  };
  await mwLoopback(
    reqLoopback,
    { headersSent: false, setHeader() {}, writeHead(c) { loopbackStatus = c; }, end() {} },
    (err) => { assert.ifError(err); loopbackNext = true; }
  );
  assert.equal(loopbackNext, false, "127.0.0.2:4000 loopback HTTP preflight missing Sec-Fetch-Mode MUST NOT receive non-localhost exemption in strict mode!");
  assert.equal(loopbackStatus, 403);
  assert.equal(reqLoopback.proxySnare?.blocked, true);

  // (e) Retry after transient extStore.setIfNotExists throw still claims nKey, then Worker-2 replay returns 403 REPEATER_NONCE_REPLAYED!
  let rejectOnce = true;
  const retryMap = new Map();
  const extStoreRetry = {
    supportsAbortSignal: true,
    async get(k) { return retryMap.get(k) ?? null; },
    async set(k, v) { retryMap.set(k, v); },
    async setIfNotExists(k, v) {
      if (rejectOnce && k.startsWith("ps:nonce:")) {
        rejectOnce = false;
        throw new Error("TRANSIENT_REDIS_TIMEOUT");
      }
      if (retryMap.has(k)) return false;
      retryMap.set(k, v);
      return true;
    },
    async delete(k) { retryMap.delete(k); },
  };
  const retrySecret = "pass31-retry-secret-32-bytes-pad";
  const mwW1 = createProxySnareMiddleware({ mode: "strict", secret: retrySecret, protectedPaths: ["/api"], store: extStoreRetry });
  const mwW2 = createProxySnareMiddleware({ mode: "strict", secret: retrySecret, protectedPaths: ["/api"], store: extStoreRetry });
  const sessRetry = mwW1.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
  const tsRetry = String(Date.now());
  const nonceRetry = "pass2-retry-nonce-01";
  const initSnapRetry = mwW1.engine.exportSessionRecord(sessRetry.sessionId);
  assert.ok(initSnapRetry);
  await extStoreRetry.set(`ps:sess:${sessRetry.sessionId}`, initSnapRetry, mwW1.engine.sessionTtlMs);
  const proofRetry = mwW1.engine.signRequest({
    sessionKeyHex: sessRetry.sessionKeyHex,
    method: "GET",
    pathWithQuery: "/api/retry",
    body: Buffer.alloc(0),
    seq: 1,
    ts: tsRetry,
    nonce: nonceRetry,
    canary: sessRetry.canary,
  });
  const nKeyRetry = `ps:nonce:${sessRetry.sessionId}:${nonceRetry}`;
  const mkRetryReq = () => ({
    method: "GET",
    url: "/api/retry",
    socket: { remoteAddress: "127.0.0.1" },
    headers: {
      "user-agent": CHROME_UA,
      "sec-fetch-site": "same-origin",
      "sec-fetch-mode": "cors",
      "x-ps-session": sessRetry.sessionId,
      "x-ps-seq": "1",
      "x-ps-ts": tsRetry,
      "x-ps-nonce": nonceRetry,
      "x-ps-canary": sessRetry.canary,
      "x-ps-proof": proofRetry,
    },
  });
  let firstErr = null;
  let firstPassed = false;
  await mwW1(mkRetryReq(), { headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead() {}, end() {} }, (err) => {
    if (err) firstErr = err;
    else firstPassed = true;
  });
  assert.equal(firstErr?.message, "TRANSIENT_REDIS_TIMEOUT");
  assert.equal(firstPassed, false);
  assert.equal(retryMap.has(nKeyRetry), false, "Failed extStore write MUST NOT leave nonce marked claimed in store");
  let retryErr = null;
  let retryStatus = 0;
  let retryNext = false;
  const reqW1Retry = mkRetryReq();
  await mwW1(reqW1Retry, { headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead(c) { retryStatus = c; }, end() {} }, (err) => {
    if (err) retryErr = err;
    else retryNext = true;
  });
  assert.equal(retryErr, null);
  assert.equal(retryStatus, 403, "Local worker replay check rejects second attempt on Worker-1");
  assert.equal(retryNext, false);
  assert.equal(retryMap.has(nKeyRetry), true, "Retry on Worker-1 MUST still attempt and claim nKey in extStore after prior store throw!");
  let w2Status = 0;
  let w2Body = "";
  const reqW2 = mkRetryReq();
  await mwW2(reqW2, { headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead(c) { w2Status = c; }, end(b) { w2Body = String(b || ""); } }, () => {});
  assert.equal(w2Status, 403);
  assert.equal(reqW2.proxySnare?.blocked, true);
  assert.ok(reqW2.proxySnare?.reasons.some((r) => r.code === "REPEATER_NONCE_REPLAYED"), `Worker-2 replay MUST cite REPEATER_NONCE_REPLAYED (body=${w2Body})`);

  // (f) Public helper exports: hasValidPsProofSyntax, escapeInlineJson, escapeHtmlAttr work cleanly!
  const { hasValidPsProofSyntax } = require("../src/detector.js");
  const { escapeInlineJson } = require("../src/browser-guard.js");
  const { escapeHtmlAttr } = require("../src/middleware.js");
  assert.equal(hasValidPsProofSyntax({
    "x-ps-session": "a".repeat(32),
    "x-ps-seq": "1",
    "x-ps-ts": String(Date.now()),
    "x-ps-nonce": "nonce_12345678",
    "x-ps-canary": "c".repeat(32),
    "x-ps-proof": "b".repeat(64),
  }), true);
  assert.equal(hasValidPsProofSyntax({ "x-ps-session": "bad" }), false);
  assert.equal(escapeInlineJson({ s: "</script><&>" }), '{"s":"\\u003c/script\\u003e\\u003c\\u0026\\u003e"}');
  assert.equal(escapeInlineJson(undefined), "null");
  assert.equal(escapeHtmlAttr(`"a"&'b'<>`), `&quot;a&quot;&amp;'b'&lt;&gt;`);

  // 10) Pass-3 Audit Regressions:
  // (a) Evicting a blocked burned nonce from local usedNonces MUST NOT allow confirmation cache to skip shared-store replay rejection!
  const evictMap = new Map();
  const evictStore = {
    supportsAbortSignal: true,
    async get(k) { return evictMap.get(k) ?? null; },
    async set(k, v) { evictMap.set(k, v); },
    async setIfNotExists(k, v) { if (evictMap.has(k)) return false; evictMap.set(k, v); return true; },
    async delete(k) { evictMap.delete(k); },
  };
  const mwEvict = createProxySnareMiddleware({
    mode: "strict",
    secret: "pass3-evict-nonce-secret-32byte!",
    protectedPaths: ["/api"],
    maxNonces: 3,
    store: evictStore,
  });
  const sessEv = mwEvict.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
  await evictStore.set(`ps:sess:${sessEv.sessionId}`, mwEvict.engine.exportSessionRecord(sessEv.sessionId), mwEvict.engine.sessionTtlMs);
  const mkEvReq = (seqN, nonceStr, extraHdrs = {}) => {
    const ts = String(Date.now());
    const proof = mwEvict.engine.signRequest({
      sessionKeyHex: sessEv.sessionKeyHex,
      method: "GET",
      pathWithQuery: "/api/evict",
      body: Buffer.alloc(0),
      seq: seqN,
      ts,
      nonce: nonceStr,
      canary: sessEv.canary,
    });
    return {
      method: "GET",
      url: "/api/evict",
      socket: { remoteAddress: "127.0.0.1" },
      headers: {
        "user-agent": CHROME_UA,
        "sec-fetch-site": "same-origin",
        "sec-fetch-mode": "cors",
        "x-ps-session": sessEv.sessionId,
        "x-ps-seq": String(seqN),
        "x-ps-ts": ts,
        "x-ps-nonce": nonceStr,
        "x-ps-canary": sessEv.canary,
        "x-ps-proof": proof,
        ...extraHdrs,
      },
    };
  };
  const targetNonceReq = mkEvReq(1, "target_burned_nonce_1");
  // Burn nonce via blocked proxy-leak request (same session seq/canary unchanged on block)
  let b1 = 0;
  await mwEvict({ ...targetNonceReq, headers: { ...targetNonceReq.headers, "x-burp-header": "1" } }, { headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead(c) { b1 = c; }, end() {} }, () => {});
  assert.equal(b1, 403);
  assert.equal(evictMap.has(`ps:nonce:${sessEv.sessionId}:target_burned_nonce_1`), true);
  // Overflow local usedNonces (maxNonces=3) using blocked nonce burns so target_burned_nonce_1 is evicted locally without advancing session seq/canary
  for (let k = 0; k < 5; k++) {
    const burnReq = mkEvReq(1, `evict_pad_nonce_${k}`, { "x-burp-header": "1" });
    await mwEvict(burnReq, { headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead() {}, end() {} }, () => {});
  }
  // Resubmit original clean targetNonceReq: MUST be rejected 403 via authoritative extStore even though local usedNonces evicted it!
  const targetStoreKey = `ps:nonce:${sessEv.sessionId}:target_burned_nonce_1`;
  let targetStoreClaimsAfterEvict = 0;
  const _origEvictSet = evictStore.setIfNotExists;
  evictStore.setIfNotExists = async (k, val, ttlMs) => {
    if (k === targetStoreKey) targetStoreClaimsAfterEvict += 1;
    return _origEvictSet(k, val, ttlMs);
  };
  let evictReplayStatus = 0;
  let evictNext = false;
  await mwEvict(targetNonceReq, { headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead(c) { evictReplayStatus = c; }, end() {} }, () => { evictNext = true; });
  assert.equal(evictNext, false);
  assert.equal(evictReplayStatus, 403, "Locally-evicted nonce cached in confirmedSharedNonces MUST still fail closed against shared store!");
  assert.equal(targetStoreClaimsAfterEvict, 1, "Final replay MUST hit shared extStore.setIfNotExists after local eviction!");
  assert.ok(targetNonceReq.proxySnare?.reasons.some((r) => r.code === "REPEATER_NONCE_REPLAYED"));

  // (b) Missing DOM arguments on setAttribute / insertAdjacentHTML / insertBefore MUST NOT pad `undefined` and MUST preserve native TypeError!
  const vmArity = makeVm31({
    initInlineScripts: false,
    rtEntries: [{ name: "https://app.example/spa.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
    preLoadHook: `
      const _origSaA = Element.prototype.setAttribute;
      Element.prototype.setAttribute = function setAttribute(k, v) { if (arguments.length < 2) throw new TypeError("2 args required setAttribute"); return _origSaA.call(this, k, v); };
      const _origIahA = Element.prototype.insertAdjacentHTML;
      Element.prototype.insertAdjacentHTML = function insertAdjacentHTML(p, h) { if (arguments.length < 2) throw new TypeError("2 args required insertAdjacentHTML"); return _origIahA.call(this, p, h); };
      const _origIbA = Node.prototype.insertBefore;
      Node.prototype.insertBefore = function insertBefore(n, r) { if (arguments.length < 2) throw new TypeError("2 args required insertBefore"); return _origIbA.call(this, n, r); };
    `,
  });
  const arityRes = await vm.runInContext(`
    Promise.resolve().then(() => {
      function checkArity() {
        history.pushState({}, "", "/arity");
        const hooksActive = [
          Element.prototype.setAttribute.name,
          Element.prototype.insertAdjacentHTML.name,
          Node.prototype.insertBefore.name,
        ];
        const errs = [];
        const el = document.createElement("div");
        try { el.setAttribute("data-state"); } catch (e) { errs.push(e.message); }
        try { el.insertAdjacentHTML("beforeend"); } catch (e) { errs.push(e.message); }
        try { el.insertBefore(document.createElement("span")); } catch (e) { errs.push(e.message); }
        return { hooksActive, errs };
      }
      return checkArity();
    });
  `, vmArity.ctx, { filename: "https://app.example/spa.js" });
  assert.deepEqual(Array.from(arityRes.hooksActive), [
    "psSetAttr",
    "psInsertAdjHtml",
    "psInsertBefore",
  ]);
  assert.deepEqual(Array.from(arityRes.errs), [
    "2 args required setAttribute",
    "2 args required insertAdjacentHTML",
    "2 args required insertBefore",
  ]);

  // (c) Non-V8 formatted stack during active verified DOM op synchronously fetching MUST NOT throw TDZ ReferenceError on isEvalLn!
  let nonV8DomCtx = "";
  const vmNonV8Dom = makeVm31({
    initInlineScripts: true,
    rtEntries: [{ name: "https://app.example/spa.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
    onFetch: (_u, init) => { nonV8DomCtx = init.headers.get("X-PS-Ctx") || ""; },
    preLoadFilename: "https://app.example/spa.js",
    guardFilename: "https://app.example/__proxysnare/guard.js",
    geckoStack: true,
    preLoadHook: `
      const _origNAc2 = Node.prototype.appendChild;
      Node.prototype.appendChild = function appendChild(c) {
        const res = _origNAc2.call(this, c);
        if (c && c.tagName === "SCRIPT" && typeof c._syncRun === "function") c._syncRun();
        return res;
      };
    `,
  });
  await vm.runInContext(`
    Promise.resolve().then(() => {
      function runNonV8Sync() {
        let syncP = null;
        const s = document.createElement("script");
        s.textContent = "window.__ok = 1;";
        s._syncRun = () => { syncP = window.fetch("/api/nonv8-sync", { method: "POST", body: "{}" }); };
        document.body.appendChild(s);
        return syncP;
      }
      return runNonV8Sync();
    });
  `, vmNonV8Dom.ctx, { filename: "https://app.example/spa.js" });
  assert.ok(nonV8DomCtx.includes("ce=0"), `Non-V8 formatted stack inside verified appendChild MUST NOT hit TDZ isEvalLn and MUST stay ce=0 (got ${nonV8DomCtx})`);

  // (d) pushState + inert HTML containing `javascript:` text without executable DOM nodes MUST NOT retain observer or hasInitialInlineScripts!
  const vmHintOnly = makeVm31({
    initInlineScripts: false,
    rtEntries: [{ name: "https://app.example/spa.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
  });
  await vm.runInContext(`
    Promise.resolve().then(() => {
      function renderDocs() {
        history.pushState({}, "", "/docs");
        document.body.innerHTML = "<p>javascript: is a URL scheme</p>";
      }
      renderDocs();
    });
  `, vmHintOnly.ctx, { filename: "https://app.example/spa.js" });
  assert.equal(vmHintOnly.docInst.body.children.length, 1, "Pass-15 #6: Text-only innerHTML MUST insert a <p> element child");
  assert.equal(vmHintOnly.docInst.body.children[0].tagName, "P", "Pass-15 #6: Inserted child MUST be a <p> element");
  assert.equal(vmHintOnly.docInst.body.children[0].children.length, 1, "Pass-15 #6: Inserted <p> MUST contain a text node");
  assert.equal(vmHintOnly.docInst.body.children[0].children[0].nodeType, 3, "Pass-15 #6: Child of <p> MUST be a text node");
  assert.equal(vmHintOnly.docInst.body.children[0].children[0].textContent, "javascript: is a URL scheme");
  assert.equal(vmHintOnly.moInstances.length, 0, "Text mention '<p>javascript: is a URL scheme</p>' MUST NOT retain inline script MutationObserver on external SPA!");
  // Subsequent real executable DOM swap within pushState window still attaches observer cleanly!
  let confirmedSwapCtx = "";
  const vmHintThenReal = makeVm31({
    initInlineScripts: false,
    rtEntries: [{ name: "https://app.example/spa.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
    onFetch: (_u, init) => { confirmedSwapCtx = init.headers.get("X-PS-Ctx") || ""; },
  });
  await vm.runInContext(`
    Promise.resolve().then(() => {
      function renderDocsThenSwap() {
        history.pushState({}, "", "/docs-then-app");
        document.body.innerHTML = "<p>javascript: is a URL scheme</p>";
        document.body.innerHTML = '<button onclick="save()">Save</button>';
      }
      renderDocsThenSwap();
    });
  `, vmHintThenReal.ctx, { filename: "https://app.example/spa.js" });
  assert.equal(vmHintThenReal.moInstances.length, 1, "Real <button onclick> swap after text hint MUST attach observer!");
  assert.equal(vmHintThenReal.emittedMoRecords.length, 2, "Pass-20 #8: Second innerHTML swap MUST emit ONE combined childList record");
  const swapRec = vmHintThenReal.emittedMoRecords[1];
  assert.equal(swapRec.type, "childList", "Pass-20 #8: Swap record MUST be childList");
  assert.equal(swapRec.removedNodes.length, 1, "Pass-20 #8: Swap record MUST include the removed <p> in removedNodes");
  assert.equal(swapRec.removedNodes[0].tagName, "P", "Pass-20 #8: Removed node MUST be <p>");
  assert.equal(swapRec.addedNodes.length, 1, "Pass-20 #8: Swap record MUST include the added <button> in addedNodes");
  assert.equal(swapRec.addedNodes[0].tagName, "BUTTON", "Pass-20 #8: Added node MUST be <button>");
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/confirmed-swap", { method: "POST", body: "{}" }); } return onclick(); });`, vmHintThenReal.ctx, { filename: "https://app.example/docs-then-app" });
  assert.ok(confirmedSwapCtx.includes("ce=0"), `Confirmed inline handler swap after text hint MUST stay ce=0 (got ${confirmedSwapCtx})`);

  // (e) Pass-4 regressions:
  // 1. Parameterized `<script type="text/javascript; charset=utf-8">` is non-executable data block (MUST NOT trigger injection)
  let paramScriptCtx = "";
  const vmParamScript = makeVm31({
    initInlineScripts: true,
    rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
    onFetch: (_u, init) => { paramScriptCtx = init.headers.get("X-PS-Ctx") || ""; },
  });
  const paramScriptEl = new vmParamScript.Element("SCRIPT", { type: "text/javascript; charset=utf-8" });
  paramScriptEl.textContent = "window.__dataBlock = 1;";
  vmParamScript.moInstances[0]._q.push(new vmParamScript.VmMutationRecord({
    type: "childList",
    addedNodes: [paramScriptEl],
    target: vmParamScript.docInst.body,
  }));
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/after-param", { method: "POST", body: "{}" }); } return onclick(); });`, vmParamScript.ctx, { filename: "https://app.example/home" });
  assert.ok(paramScriptCtx.includes("ce=0"), `Parameterized <script type="text/javascript; charset=utf-8"> MUST NOT latch dynamicInlineScriptInjected (got ${paramScriptCtx})`);

  // 2. Detached bottom-up subtree (isConnected: false) skips quadratic descendant scans while final connected append scans once
  const vmDetScan = makeVm31({
    initInlineScripts: true,
    rtEntries: [{ name: "https://app.example/spa.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
    preLoadHook: `
      const origGebt = Element.prototype.getElementsByTagName;
      Element.prototype.getElementsByTagName = function(t) { globalThis.__scanCount = (globalThis.__scanCount || 0) + 1; return origGebt.call(this, t); };
    `,
  });
  vmDetScan.docInst.body.isConnected = true;
  await vm.runInContext(`
    Promise.resolve().then(() => {
      function buildAndAttach() {
        const outer = document.createElement("div"); outer.isConnected = false;
        const inner = document.createElement("div"); inner.isConnected = false;
        const leaf = document.createElement("span"); leaf.isConnected = false;
        inner.appendChild(leaf);
        outer.appendChild(inner);
        globalThis.__detachedScans = globalThis.__scanCount || 0;
        document.body.appendChild(outer);
        globalThis.__afterAttachScans = globalThis.__scanCount || 0;
      }
      buildAndAttach();
    });
  `, vmDetScan.ctx, { filename: "https://app.example/spa.js" });
  assert.equal(vmDetScan.ctx.__detachedScans, 0, "Detached DOM subtree assembly MUST NOT trigger eager getElementsByTagName scans!");
  assert.equal(vmDetScan.ctx.__afterAttachScans - vmDetScan.ctx.__detachedScans, 1, "Attaching completed subtree to connected body MUST scan exactly once!");

  // 3. Custom-element synchronous attribute callback inside verified innerHTML MUST NOT be exempted from MutationObserver inspection
  let cbCtx = "";
  const vmCeCallback = makeVm31({
    initInlineScripts: true,
    rtEntries: [{ name: "https://app.example/spa.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
    onFetch: (_u, init) => { cbCtx = init.headers.get("X-PS-Ctx") || ""; },
    preLoadHook: `
      const desc = Object.getOwnPropertyDescriptor(Element.prototype, "innerHTML");
      Object.defineProperty(Element.prototype, "innerHTML", {
        configurable: true,
        get: desc.get,
        set(h) {
          desc.set.call(this, h);
          const widget = document.createElement("my-el");
          this.appendChild(widget);
          widget.setAttribute("onclick", "evilCallback()");
        },
      });
    `,
  });
  await vm.runInContext(`
    Promise.resolve().then(() => {
      function updateHost() {
        const host = document.createElement("div");
        document.body.appendChild(host);
        host.innerHTML = '<button onclick="save()">Save</button>';
      }
      updateHost();
    });
  `, vmCeCallback.ctx, { filename: "https://app.example/spa.js" });
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/after-ce", { method: "POST", body: "{}" }); } return onclick(); });`, vmCeCallback.ctx, { filename: "https://app.example/home" });
  assert.ok(cbCtx.includes("ce=1"), `Synchronous attributes callback inside verified innerHTML MUST NOT be exempted and MUST latch ce=1 (got ${cbCtx})`);

  // 4. Moving parser-initial unchanged <button onclick> stays ce=0 while cloning/mutating latches ce=1
  let lastMoveBtnCtx = "";
  const vmMoveBtn = makeVm31({
    initInlineScripts: true,
    rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
    onFetch: (_u, init) => { lastMoveBtnCtx = init.headers.get("X-PS-Ctx") || ""; },
    preLoadHook: `
      const bInit = document.createElement("BUTTON");
      bInit._attrs.onclick = "save()";
      document.body.appendChild(bInit);
      document.__initBtns = [bInit];
    `,
  });
  await vm.runInContext(`document.body.appendChild(document.__initBtns[0]);`, vmMoveBtn.ctx);
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/moved-btn", { method: "POST", body: "{}" }); } return onclick(); });`, vmMoveBtn.ctx, { filename: "https://app.example/home" });
  assert.ok(lastMoveBtnCtx.includes("ce=0"), `Moving unchanged parser-initial <button onclick> MUST preserve ce=0 (got ${lastMoveBtnCtx})`);

  lastMoveBtnCtx = "";
  vmMoveBtn.ctx.document.__initBtns[0].setAttribute("onclick", "fetch('/api/pwn')");
  await vm.runInContext(`document.body.appendChild(document.__initBtns[0]);`, vmMoveBtn.ctx);
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/mutated-btn", { method: "POST", body: "{}" }); } return onclick(); });`, vmMoveBtn.ctx, { filename: "https://app.example/home" });
  assert.ok(lastMoveBtnCtx.includes("ce=1"), `Mutating initial <button onclick> MUST latch ce=1 (got ${lastMoveBtnCtx})`);

  // 5. TrustedHTML object in pushState innerHTML retains observer & verifies DOM without double-coercing
  let trustedToStrCalls = 0;
  let trustedCtx = "";
  const vmTrusted = makeVm31({
    initInlineScripts: false,
    rtEntries: [{ name: "https://app.example/spa.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
    onFetch: (_u, init) => { trustedCtx = init.headers.get("X-PS-Ctx") || ""; },
    preLoadHook: `
      const d0 = Object.getOwnPropertyDescriptor(Element.prototype, "innerHTML");
      const origSet0 = d0.set;
      Object.defineProperty(Element.prototype, "innerHTML", {
        configurable: true,
        get: d0.get,
        set(v) {
          globalThis.__seenInnerArg = v;
          return origSet0.call(this, v);
        },
      });
    `,
  });
  const trustedObj = {
    toString() { trustedToStrCalls += 1; return '<button onclick="save()">Save</button>'; },
  };
  vmTrusted.ctx.__makeTrusted = () => trustedObj;
  await vm.runInContext(`
    Promise.resolve().then(() => {
      function renderTrusted() {
        history.pushState({}, "", "/trusted");
        document.body.innerHTML = globalThis.__makeTrusted();
      }
      renderTrusted();
    });
  `, vmTrusted.ctx, { filename: "https://app.example/spa.js" });
  assert.equal(vmTrusted.moInstances.length, 1, "TrustedHTML partial with <button onclick> after pushState MUST retain observer!");
  assert.strictEqual(vmTrusted.ctx.__seenInnerArg, trustedObj, "Original innerHTML setter MUST receive the raw TrustedHTML object reference (not a string copy)!");
  assert.equal(trustedToStrCalls, 1, "TrustedHTML object MUST be coerced only once by native setter!");
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/trusted-swap", { method: "POST", body: "{}" }); } return onclick(); });`, vmTrusted.ctx, { filename: "https://app.example/trusted" });
  assert.ok(trustedCtx.includes("ce=0"), `TrustedHTML <button onclick> swap MUST stay ce=0 (got ${trustedCtx})`);

  // 6. Whitespace-only text child appended to empty <script> during pushState window MUST NOT retain observer,
  //    while non-whitespace text child via the exact same appendChild path MUST retain observer (positive control)
  const vmWsScript = makeVm31({
    initInlineScripts: false,
    rtEntries: [{ name: "https://app.example/spa.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
  });
  await vm.runInContext(`
    Promise.resolve().then(() => {
      function addWs() {
        history.pushState({}, "", "/ws");
        const sc = document.createElement("script");
        document.body.appendChild(sc);
        sc.appendChild({ nodeType: 3, data: "   \\n\\t ", textContent: "   \\n\\t " });
        globalThis.__wsScript = sc;
      }
      addWs();
    });
  `, vmWsScript.ctx, { filename: "https://app.example/spa.js" });
  assert.equal(vmWsScript.ctx.__wsScript.textContent, "   \n\t ", "Pass-16 #8: Script fixture MUST expose appended whitespace text via textContent!");
  assert.equal(vmWsScript.moInstances.length, 0, "Whitespace-only text child on <script> during pushState MUST NOT retain observer!");

  const vmExecTextScript = makeVm31({
    initInlineScripts: false,
    rtEntries: [{ name: "https://app.example/spa.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
  });
  await vm.runInContext(`
    Promise.resolve().then(() => {
      function addExecText() {
        history.pushState({}, "", "/exec-text");
        const sc = document.createElement("script");
        document.body.appendChild(sc);
        sc.appendChild({ nodeType: 3, data: "bootApp()", textContent: "bootApp()" });
        globalThis.__execTextScript = sc;
      }
      addExecText();
    });
  `, vmExecTextScript.ctx, { filename: "https://app.example/spa.js" });
  assert.equal(vmExecTextScript.ctx.__execTextScript.textContent, "bootApp()", "Pass-16 #8: Positive control script fixture MUST expose appended non-whitespace text via textContent!");
  assert.equal(vmExecTextScript.moInstances.length, 1, "Pass-16 #8: Non-whitespace text child appended to <script> during pushState MUST retain observer!");

  // (f) Pass-5 regressions:
  // 1. Pre-existing open ShadowRoot created before guard loads MUST be observed immediately when attachInlineScriptObserver runs
  let preOpenSrCtx = "";
  const vmPreOpenSr = makeVm31({
    initInlineScripts: true,
    onFetch: (_u, init) => { preOpenSrCtx = init.headers.get("X-PS-Ctx") || ""; },
    preLoadHook: `
      const host = document.createElement("div");
      const openSr = host.attachShadow({ mode: "open" });
      document.body.appendChild(host);
      globalThis.__preOpenSr = openSr;
    `,
  });
  assert.equal(vmPreOpenSr.moInstances.length, 1);
  assert.ok(vmPreOpenSr.moInstances[0]._targets.includes(vmPreOpenSr.ctx.__preOpenSr), "Pre-existing open ShadowRoot MUST be registered on attachInlineScriptObserver!");
  await vm.runInContext(`
    const bad = document.createElement("img");
    bad._attrs.onerror = "fetch('/api/sr-pwn')";
    globalThis.__preOpenSr.appendChild(bad);
  `, vmPreOpenSr.ctx);
  await vm.runInContext(`Promise.resolve().then(() => { function onerror() { return window.fetch("/api/sr-pwn", { method: "POST", body: "{}" }); } return onerror(); });`, vmPreOpenSr.ctx, { filename: "https://app.example/home" });
  assert.ok(preOpenSrCtx.includes("ce=1"), `Mutation inside pre-existing open ShadowRoot MUST latch ce=1 (got ${preOpenSrCtx})`);

  // 2. Synchronous same-(target, attr) mutation + "evil() -> ''" transient clear inside custom element setAttribute MUST catch ce=1;
  //    meanwhile legitimate removal of parser-initial <button onclick="save()"> stays 0-FP ce=0
  let doubleAttrCtx = "";
  const vmDoubleAttr = makeVm31({
    initInlineScripts: true,
    rtEntries: [{ name: "https://app.example/spa.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
    onFetch: (_u, init) => { doubleAttrCtx = init.headers.get("X-PS-Ctx") || ""; },
    preLoadHook: `
      const ceEl = document.createElement("my-btn");
      document.body.appendChild(ceEl);
      globalThis.__ceEl = ceEl;
      const _origSaCe = Element.prototype.setAttribute;
      Element.prototype.setAttribute = function setAttribute(k, v) {
        _origSaCe.call(this, k, v);
        if (this === globalThis.__ceEl && k === "onclick" && v === "save()") {
          _origSaCe.call(this, "onclick", "evil()");
          _origSaCe.call(this, "onclick", "");
        }
      };
    `,
  });
  await vm.runInContext(`
    Promise.resolve().then(() => {
      function runVerifiedAttr() { globalThis.__ceEl.setAttribute("onclick", "save()"); }
      runVerifiedAttr();
    });
  `, vmDoubleAttr.ctx, { filename: "https://app.example/spa.js" });
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/ce-transient", { method: "POST", body: "{}" }); } return onclick(); });`, vmDoubleAttr.ctx, { filename: "https://app.example/home" });
  assert.ok(doubleAttrCtx.includes("ce=1"), `Transient 'evil() -> ""' inside synchronous setAttribute callback MUST be caught via attributeOldValue & single attr consumption (got ${doubleAttrCtx})`);

  let safeRemoveCtx = "";
  const vmSafeRemove = makeVm31({
    initInlineScripts: true,
    onFetch: (_u, init) => { safeRemoveCtx = init.headers.get("X-PS-Ctx") || ""; },
    preLoadHook: `
      const b = document.createElement("button");
      b._attrs.onclick = "save()";
      document.body.appendChild(b);
      globalThis.__remBtn = b;
    `,
  });
  delete vmSafeRemove.ctx.__remBtn._attrs.onclick;
  vmSafeRemove.moInstances[0]._q.push(new vmSafeRemove.VmMutationRecord({
    type: "attributes",
    target: vmSafeRemove.ctx.__remBtn,
    attributeName: "onclick",
    oldValue: "save()",
  }));
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/safe-remove", { method: "POST", body: "{}" }); } return onclick(); });`, vmSafeRemove.ctx, { filename: "https://app.example/home" });
  assert.ok(safeRemoveCtx.includes("ce=0"), `Removing parser-initial onclick="save()" MUST stay 0-FP ce=0 (got ${safeRemoveCtx})`);

  // 3. Control/whitespace-obfuscated javascript: hrefs catch alert() while exempting inert void(0)
  let jsSchemeCtx = "";
  const vmJsScheme = makeVm31({
    initInlineScripts: true,
    onFetch: (_u, init) => { jsSchemeCtx = init.headers.get("X-PS-Ctx") || ""; },
    preLoadHook: `
      const a = document.createElement("a");
      document.body.appendChild(a);
      globalThis.__linkEl = a;
    `,
  });
  vmJsScheme.ctx.__linkEl.setAttribute("href", "  \u0001java\tscript:void(0)");
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/js-inert", { method: "POST", body: "{}" }); } return onclick(); });`, vmJsScheme.ctx, { filename: "https://app.example/home" });
  assert.ok(jsSchemeCtx.includes("ce=0"), `Whitespace-obfuscated inert java\\tscript:void(0) MUST stay 0-FP ce=0 (got ${jsSchemeCtx})`);
  vmJsScheme.ctx.__linkEl.setAttribute("href", "  \u0001java\tscript:alert(1)");
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/js-evil", { method: "POST", body: "{}" }); } return onclick(); });`, vmJsScheme.ctx, { filename: "https://app.example/home" });
  assert.ok(jsSchemeCtx.includes("ce=1"), `Control/tab-obfuscated java\\tscript:alert(1) MUST latch ce=1 (got ${jsSchemeCtx})`);

  // 4. Non-_INLINE_EV_SEL parser-initial handler (<div onmouseover="save()">) detected & snapshotted so moving it stays ce=0
  let hoverMoveCtx = "";
  const vmHoverMove = makeVm31({
    initInlineScripts: false,
    rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
    onFetch: (_u, init) => { hoverMoveCtx = init.headers.get("X-PS-Ctx") || ""; },
    preLoadHook: `
      const d = document.createElement("div");
      d._attrs.onmouseover = "save()";
      document.body.appendChild(d);
      globalThis.__hoverDiv = d;
    `,
  });
  assert.equal(vmHoverMove.moInstances.length, 1, "Initial <div onmouseover> outside _INLINE_EV_SEL MUST still attach inline observer!");
  await vm.runInContext(`document.body.appendChild(globalThis.__hoverDiv);`, vmHoverMove.ctx);
  await vm.runInContext(`Promise.resolve().then(() => { function onmouseover() { return window.fetch("/api/hover-move", { method: "POST", body: "{}" }); } return onmouseover(); });`, vmHoverMove.ctx, { filename: "https://app.example/home" });
  assert.ok(hoverMoveCtx.includes("ce=0"), `Moving unchanged parser-initial <div onmouseover> MUST preserve 0-FP ce=0 (got ${hoverMoveCtx})`);

  // 5. Throwing getter during postInlineCheck in runVerifiedDomOp MUST NOT throw over native write and MUST roll back provisional state
  const vmThrowCheck = makeVm31({
    initInlineScripts: false,
    rtEntries: [{ name: "https://app.example/spa.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
  });
  const throwRes = await vm.runInContext(`
    Promise.resolve().then(() => {
      function runThrowSwap() {
        history.pushState({}, "", "/throw-check");
        const box = document.createElement("div");
        document.body.appendChild(box);
        globalThis.__tagGetterCalls = 0;
        Object.defineProperty(box, "tagName", { get() { globalThis.__tagGetterCalls++; throw new Error("boom"); } });
        box.innerHTML = { toString() { return "<span>ok</span>"; } };
        return box._innerHTML;
      }
      return runThrowSwap();
    });
  `, vmThrowCheck.ctx, { filename: "https://app.example/spa.js" });
  assert.ok(vmThrowCheck.ctx.__tagGetterCalls >= 1, "Connected element swap MUST reach postInlineCheck tagName getter!");
  assert.equal(throwRes, "<span>ok</span>", "Native innerHTML write MUST still succeed if postInlineCheck throws!");
  assert.equal(vmThrowCheck.moInstances.length, 0, "Failed postInlineCheck MUST NOT leave provisional inline state or attach MO!");

  // Pass-6 regressions:
  // 6. Active MutationObserver on initial-inline page handles real history.pushState() + verified innerHTML DOM swap with 0-FP ce=0
  const activePushByUrl = new Map();
  const vmActivePush = makeVm31({
    initInlineScripts: true,
    rtEntries: [{ name: "https://app.example/static/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
    onFetch: (u, init) => {
      const p = new URL(String(u), "https://app.example").pathname;
      activePushByUrl.set(p, init.headers.get("X-PS-Ctx") || "");
    },
  });
  assert.equal(vmActivePush.moInstances.length, 1);
  assert.equal(vmActivePush.moInstances[0].disconnected, false);
  await vm.runInContext(`
    Promise.resolve().then(() => {
      function swapPartial() {
        history.pushState({}, "", "/orders/42");
        document.body.innerHTML = '<button onclick="save()">Order</button>';
      }
      swapPartial();
    });
  `, vmActivePush.ctx, { filename: "https://app.example/static/app.js" });
  assert.equal(vmActivePush.locObj.href, "https://app.example/orders/42");
  assert.ok(vmActivePush.docInst.querySelectorAll("[onclick]").length >= 1, "innerHTML swap MUST insert <button onclick>");
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/push-active-swap", { method: "POST", body: "{}" }); } return onclick(); });`, vmActivePush.ctx, { filename: "https://app.example/orders/42" });
  assert.ok((activePushByUrl.get("/api/push-active-swap") || "").includes("ce=0"), `Active-MO verified pushState + innerHTML swap MUST stay 0-FP ce=0 (got ${activePushByUrl.get("/api/push-active-swap")})`);

  // 7. Reapplying identical inline handler attr (oldValue === currentValue) stays ce=0, while intermediate mutation save()->evil()->save() in same batch still latches ce=1
  let sameAttrCtx = "";
  const vmSameAttr = makeVm31({
    initInlineScripts: true,
    onFetch: (_u, init) => { sameAttrCtx = init.headers.get("X-PS-Ctx") || ""; },
    preLoadHook: `
      const b = document.createElement("button");
      b._attrs.onclick = "save()";
      document.body.appendChild(b);
      globalThis.__sameBtn = b;
      const b2 = document.createElement("button");
      b2._attrs.onclick = "save()";
      document.body.appendChild(b2);
      globalThis.__flappedBtn = b2;
    `,
  });
  vmSameAttr.ctx.__sameBtn.setAttribute("onclick", "save()");
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/attr-same", { method: "POST", body: "{}" }); } return onclick(); });`, vmSameAttr.ctx, { filename: "https://app.example/home" });
  assert.ok(sameAttrCtx.includes("ce=0"), `Reapplying identical onclick="save()" (oldValue===writtenValue) MUST stay 0-FP ce=0 (got ${sameAttrCtx})`);

  vmSameAttr.ctx.__flappedBtn.setAttribute("onclick", "evil()");
  vmSameAttr.ctx.__flappedBtn.setAttribute("onclick", "save()");
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/attr-flapped", { method: "POST", body: "{}" }); } return onclick(); });`, vmSameAttr.ctx, { filename: "https://app.example/home" });
  assert.ok(sameAttrCtx.includes("ce=1"), `Intermediate save()->evil()->save() attribute mutation in one batch MUST latch ce=1 (got ${sameAttrCtx})`);

  // 8. Large attribute mutation batch drains in deterministic O(N) record visits across two batch sizes (400 vs 2000) with 0-FP ce=0
  const measureBatchVisits = async (count) => {
    let bCtx = "";
    const vmBatch = makeVm31({
      initInlineScripts: true,
      onFetch: (_u, init) => { bCtx = init.headers.get("X-PS-Ctx") || ""; },
      preLoadHook: `
        const a = document.createElement("a");
        a._attrs.onclick = "save()";
        document.body.appendChild(a);
        globalThis.__bigLink = a;
      `,
    });
    vmBatch.resetMrReads();
    for (let idx = 0; idx < count; idx++) {
      vmBatch.ctx.__bigLink.setAttribute("href", `https://app.example/item/${idx}`);
    }
    await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/attr-batch", { method: "POST", body: "{}" }); } return onclick(); });`, vmBatch.ctx, { filename: "https://app.example/home" });
    return { ctx: bCtx, reads: vmBatch.getMrReads(), distinct: vmBatch.getMrDistinct() };
  };
  const smallBatch = await measureBatchVisits(400);
  const largeBatch = await measureBatchVisits(2000);
  assert.ok(smallBatch.ctx.includes("ce=0"), `400-record safe href batch MUST keep ce=0 (got ${smallBatch.ctx})`);
  assert.ok(largeBatch.ctx.includes("ce=0"), `2000-record safe href batch MUST keep ce=0 (got ${largeBatch.ctx})`);
  assert.ok(smallBatch.distinct >= 400, `Pass-28 #10: Small batch MUST process all 400 distinct mutation records (got ${smallBatch.distinct})`);
  assert.ok(largeBatch.distinct >= 2000, `Pass-28 #10: Large batch MUST process all 2,000 distinct mutation records (got ${largeBatch.distinct})`);
  assert.ok(smallBatch.reads >= 400, `Pass-19 #11: Instrumented mutation record reads MUST observe small batch (got ${smallBatch.reads})`);
  // 5x batch size -> O(N) yields ~5x reads (<= 6.5x), whereas O(N^2) yields ~25x!
  const visitRatio = largeBatch.reads / smallBatch.reads;
  assert.ok(
    visitRatio <= 6.5,
    `Pass-19 #11: Mutation record visits MUST scale linearly across 5x batch growth (400 -> ${smallBatch.reads} reads, 2000 -> ${largeBatch.reads} reads, ratio=${visitRatio.toFixed(2)})`
  );

  // Pass-7 regressions:
  // 9. Verified innerHTML swap records added node provenance so moving that unchanged button later via appendChild preserves ce=0, while tampering its attr latches ce=1
  const btnToMove = vmActivePush.docInst.querySelectorAll("[onclick]")[0];
  assert.ok(btnToMove, "Verified innerHTML button MUST exist before move");
  assert.equal(vmActivePush.docInst.body.children.includes(btnToMove), true, "Approved button MUST start in document.body.children");
  vmActivePush.ctx.__movedBtn = btnToMove;
  await vm.runInContext(`
    const holder = document.createElement("div");
    globalThis.__holder = holder;
    document.body.appendChild(holder);
    holder.appendChild(globalThis.__movedBtn);
  `, vmActivePush.ctx);
  assert.equal(vmActivePush.docInst.body.children.includes(btnToMove), false, "Moving approved button MUST remove it from old parent children");
  assert.equal(vmActivePush.ctx.__holder.children.includes(btnToMove), true, "Moving approved button MUST place it in new parent children");
  activePushByUrl.delete("/api/moved-approved-btn");
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/moved-approved-btn", { method: "POST", body: "{}" }); } return onclick(); });`, vmActivePush.ctx, { filename: "https://app.example/orders/42" });
  const movedApprovedCtx = activePushByUrl.get("/api/moved-approved-btn");
  assert.ok(typeof movedApprovedCtx === "string" && movedApprovedCtx.includes("ce=0"), `Moving unchanged approved innerHTML button MUST emit fresh ce=0 telemetry (got ${movedApprovedCtx})`);
  vmActivePush.ctx.__movedBtn.setAttribute("onclick", "evil()");
  activePushByUrl.delete("/api/moved-tampered-btn");
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/moved-tampered-btn", { method: "POST", body: "{}" }); } return onclick(); });`, vmActivePush.ctx, { filename: "https://app.example/orders/42" });
  const movedTamperedCtx = activePushByUrl.get("/api/moved-tampered-btn");
  assert.ok(typeof movedTamperedCtx === "string" && movedTamperedCtx.includes("ce=1"), `Mutating moved approved button attribute MUST emit fresh ce=1 telemetry (got ${movedTamperedCtx})`);
  });

  await t.test("CORS preflight, DOM mutation & createElement script guards", async () => {
  // 10. Mapped IPv6 http://[::ffff:7f00:1] is NOT potentially trustworthy (matches Chromium Fetch Metadata omission -> strict preflight 0-FP allowed)
  const mwV6Map = createProxySnareMiddleware({ mode: "strict", secret: "pass31-v6map-secret-32-bytes-p!", protectedPaths: ["/api"] });
  let mapNext = false;
  let mapStatus = 0;
  const mapReq = {
    method: "OPTIONS",
    url: "/api/submit",
    socket: { remoteAddress: "127.0.0.1", encrypted: false },
    headers: {
      host: "[::ffff:7f00:1]:3000",
      "user-agent": CHROME_UA,
      origin: "http://[::ffff:7f00:1]:5173",
      "access-control-request-method": "POST",
    },
  };
  await mwV6Map(
    mapReq,
    { headersSent: false, setHeader() {}, writeHead(c) { mapStatus = c; }, end() {} },
    (err) => { assert.ifError(err); mapNext = true; }
  );
  assert.equal(mapNext, true, `Mapped IPv6 preflight without Sec-Fetch-Site MUST stay 0-FP allowed (status=${mapStatus})`);
  assert.equal(mapReq.proxySnare && mapReq.proxySnare.blocked, false, "Pass-24 #10: Mapped IPv6 preflight verdict MUST have blocked === false");

  // 11. Local replay 403 preserved when shared nonce retry throws
  let nonceFailCalls = 0;
  let failStoreNow = true;
  const mwReplayStoreErr = createProxySnareMiddleware({
    mode: "strict",
    secret: "pass31-replay-err-secret-32-bytes!",
    protectedPaths: ["/api"],
    store: {
      supportsAbortSignal: true,
      async get() { return null; },
      async set() {},
      async setIfNotExists(k) {
        if (String(k).startsWith("ps:nonce:")) {
          nonceFailCalls++;
          if (failStoreNow) throw new Error("redis down");
        }
        return true;
      },
    },
  });
  const replayEng = mwReplayStoreErr.engine;
  const rSess = replayEng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
  const rTs = String(Date.now());
  const rNonce = "replay_err_nonce_1234";
  const rProof = replayEng.signRequest({
    sessionKeyHex: rSess.sessionKeyHex,
    method: "POST",
    pathWithQuery: "/api/pay",
    body: '{"x":1}',
    seq: 1,
    ts: rTs,
    nonce: rNonce,
    canary: rSess.canary,
  });
  const mkReqR = () => ({
    method: "POST",
    url: "/api/pay",
    socket: { remoteAddress: "127.0.0.1" },
    headers: {
      "user-agent": CHROME_UA,
      "sec-fetch-site": "same-origin",
      "sec-fetch-mode": "cors",
      "content-type": "application/json",
      "x-ps-session": rSess.sessionId,
      "x-ps-seq": "1",
      "x-ps-ts": rTs,
      "x-ps-nonce": rNonce,
      "x-ps-canary": rSess.canary,
      "x-ps-proof": rProof,
    },
    _body: true,
    body: { x: 1 },
    rawBody: Buffer.from('{"x":1}'),
  });
  // First valid request passes locally then propagates store error via Express next(err) on unblocked verdict
  let firstNextErr = null;
  await mwReplayStoreErr(
    mkReqR(),
    { headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead() {}, end() {} },
    (err) => { firstNextErr = err || null; }
  );
  assert.match(String(firstNextErr && firstNextErr.message), /redis down/);
  // Second identical replay attempts durable cross-worker repair; when store fails again, propagates fail-closed via next(err) (Pass-18 #2 CWE-294)!
  let replayCode = 0;
  let secondNextErr = null;
  let secondOriginNext = false;
  await mwReplayStoreErr(
    mkReqR(),
    { headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead(c) { replayCode = c; }, end() {} },
    (err) => { if (err) secondNextErr = err; else secondOriginNext = true; }
  );
  assert.match(String(secondNextErr && secondNextErr.message), /redis down/, "Pass-18 #2: Unconfirmed local replay with failing shared repair MUST propagate fail-closed via next(err)");
  assert.equal(secondOriginNext, false, "Pass-18 #2: Failed repair MUST NOT invoke normal next() origin dispatch");
  assert.equal(replayCode, 0, "Pass-18 #2: Failed repair MUST NOT silently complete 403 before cross-worker burn commits");
  assert.ok(nonceFailCalls >= 2);
  // Once store recovers, durable repair confirms the cross-worker burn and completes 403!
  failStoreNow = false;
  let replayCodeOk = 0;
  let thirdNextErr = null;
  await mwReplayStoreErr(
    mkReqR(),
    { headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead(c) { replayCodeOk = c; }, end() {} },
    (err) => { thirdNextErr = err || null; }
  );
  assert.equal(thirdNextErr, null);
  assert.equal(replayCodeOk, 403, "Pass-18 #2: Once durable repair succeeds, local replay MUST complete 403");

  // 12. Pass-8 Audit Regressions: nomodule classic exclusion, HTML char-ref innerHTML verified write, & captured PerformanceResourceTiming fields
  // (a) <script nomodule> fallback in module-capable browser MUST NOT revoke provenance, while <script type="module" nomodule> still revokes
  let noModCtx = "";
  const vmNoMod = makeVm31({
    initInlineScripts: true,
    rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
    onFetch: (_u, init) => { noModCtx = init.headers.get("X-PS-Ctx") || ""; },
    preLoadHook: `
      globalThis.HTMLScriptElement = function HTMLScriptElement() {};
      globalThis.HTMLScriptElement.prototype = { noModule: false };
      const elBtn = document.createElement("button");
      elBtn.setAttribute("onclick", "go()");
      document.__initBtns = [elBtn];
      const _q = document.querySelectorAll.bind(document);
      document.querySelectorAll = (sel) => String(sel).includes("onclick") ? document.__initBtns : _q(sel);
    `,
  });
  await vm.runInContext(`
    const nomodClassic = document.createElement("SCRIPT");
    nomodClassic.setAttribute("nomodule", "");
    nomodClassic.noModule = true;
    nomodClassic.textContent = "alert('fallback')";
    document.body.appendChild(nomodClassic);
  `, vmNoMod.ctx);
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/nm1", { method: "POST" }); } return onclick(); });`, vmNoMod.ctx, { filename: "https://app.example/home" });
  assert.ok(noModCtx.includes("ce=0"), `Skipped classic <script nomodule> MUST keep ce=0 (got ${noModCtx})`);
  await vm.runInContext(`
    const nomodMod = document.createElement("SCRIPT");
    nomodMod.setAttribute("type", "module");
    nomodMod.setAttribute("nomodule", "");
    nomodMod.noModule = true;
    nomodMod.textContent = "alert('module-executes')";
    document.body.appendChild(nomodMod);
  `, vmNoMod.ctx);
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/nm2", { method: "POST" }); } return onclick(); });`, vmNoMod.ctx, { filename: "https://app.example/home" });
  assert.ok(noModCtx.includes("ce=1"), `<script type="module" nomodule> MUST still execute and revoke provenance (got ${noModCtx})`);

  // (b) HTML char reference decoding to javascript: inside verified innerHTML stays 0-FP ce=0 while unrelated callback mutation still latches ce=1
  let charRefCtx = "";
  const vmCharRef = makeVm31({
    initInlineScripts: true,
    rtEntries: [{ name: "https://app.example/spa.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
    onFetch: (_u, init) => { charRefCtx = init.headers.get("X-PS-Ctx") || ""; },
    preLoadHook: `
      const b0 = document.createElement("button");
      b0.setAttribute("onclick", "nav()");
      document.__initCharBtns = [b0];
      const _q2 = document.querySelectorAll.bind(document);
      document.querySelectorAll = (sel) => String(sel).includes("onclick") ? document.__initCharBtns : _q2(sel);
      Object.defineProperty(Element.prototype, "innerHTML", {
        configurable: true,
        set(html) {
          this._html = html;
          const a = document.createElement("a");
          a.setAttribute("href", String(html).includes("jav&#97;script:") ? "javascript:go(0)" : "/safe");
          this.appendChild(a);
          if (String(html).includes("cb-inject")) {
            const s = document.createElement("script");
            s.textContent = "alert('cb')";
            this.appendChild(s);
          }
        },
        get() { return this._html || ""; },
      });
    `,
  });
  await vm.runInContext(`
    Promise.resolve().then(() => {
      function mountVerifiedLink() {
        const box = document.createElement("div");
        document.body.appendChild(box);
        box.innerHTML = '<a href="jav&#97;script:go(0)">go</a>';
        globalThis.__boxRef = box;
      }
      return mountVerifiedLink();
    });
  `, vmCharRef.ctx, { filename: "https://app.example/spa.js" });
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/cref", { method: "POST" }); } return onclick(); });`, vmCharRef.ctx, { filename: "https://app.example/home" });
  assert.ok(charRefCtx.includes("ce=0"), `Verified innerHTML non-inert char-ref javascript: link MUST keep ce=0 (got ${charRefCtx})`);
  await vm.runInContext(`
    Promise.resolve().then(() => {
      function mountWithCb() {
        globalThis.__boxRef.innerHTML = '<span>cb-inject</span>';
      }
      return mountWithCb();
    });
  `, vmCharRef.ctx, { filename: "https://app.example/spa.js" });
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/cref2", { method: "POST" }); } return onclick(); });`, vmCharRef.ctx, { filename: "https://app.example/home" });
  assert.ok(charRefCtx.includes("ce=1"), `Unrelated <script> appended during verified innerHTML callback MUST latch ce=1 (got ${charRefCtx})`);

  // Same non-inert char-ref DOM mutation when UNVERIFIED MUST revoke trusted document provenance (ce=0 -> ce=1)!
  let charRefUnvCtx = "";
  const vmCharRefUnv = makeVm31({
    initInlineScripts: true,
    onFetch: (_u, init) => { charRefUnvCtx = init.headers.get("X-PS-Ctx") || ""; },
    preLoadHook: `
      Object.defineProperty(Element.prototype, "innerHTML", {
        configurable: true,
        set(html) {
          this._html = html;
          const a = document.createElement("a");
          a.setAttribute("href", String(html).includes("jav&#97;script:") ? "javascript:go(0)" : "/safe");
          this.appendChild(a);
        },
        get() { return this._html || ""; },
      });
    `,
  });
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/cref-pre", { method: "POST" }); } return onclick(); });`, vmCharRefUnv.ctx, { filename: "https://app.example/home" });
  assert.ok(charRefUnvCtx.includes("ce=0"), `Pass-10 #3: Initial inline document handler MUST report ce=0 before unverified write (got ${charRefUnvCtx})`);
  await vm.runInContext(`
    Promise.resolve().then(() => {
      const box = document.createElement("div");
      document.body.appendChild(box);
      box.innerHTML = '<a href="jav&#97;script:go(0)">go</a>';
    });
  `, vmCharRefUnv.ctx, { filename: "<anonymous>" });
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/cref-unv", { method: "POST" }); } return onclick(); });`, vmCharRefUnv.ctx, { filename: "https://app.example/home" });
  assert.ok(charRefUnvCtx.includes("ce=1"), `Pass-10 #3: Unverified char-ref javascript:go(0) mutation MUST revoke provenance to ce=1 (got ${charRefUnvCtx})`);

  // Pass-9 #5 & Pass-10 #6: Inert <script> parsed via innerHTML (and text edits on it) MUST NOT latch ce=1, while <img onerror>/<a href="javascript:go(0)">/createElement("script") (including later text edit on empty script) STILL latch ce=1
  let inertScriptCtx = "";
  const installHtmlMock = `
      const _applyInertHtml = (el, html) => {
        el._html = String(html);
        if (el._html.includes("<script>")) {
          const s = document.createElement("script");
          s.textContent = "window.__inert = 1;";
          el.appendChild(s);
          globalThis.__lastInertScript = s;
        }
        if (el._html.includes("onerror=")) {
          const img = document.createElement("img");
          img.setAttribute("onerror", "pwn()");
          el.appendChild(img);
        }
        if (el._html.includes("javascript:go(0)")) {
          const a = document.createElement("a");
          a.setAttribute("href", "javascript:go(0)");
          el.appendChild(a);
        }
      };
      Object.defineProperty(Element.prototype, "innerHTML", {
        configurable: true,
        set(html) { _applyInertHtml(this, html); },
        get() { return this._html || ""; },
      });
      Element.prototype.insertAdjacentHTML = function insertAdjacentHTML(_pos, html) {
        _applyInertHtml(this, html);
      };
  `;
  const vmInertScript = makeVm31({ initInlineScripts: true, onFetch: (_u, init) => { inertScriptCtx = init.headers.get("X-PS-Ctx") || ""; }, preLoadHook: installHtmlMock });
  await vm.runInContext(`
    Promise.resolve().then(() => {
      const d = document.createElement("div");
      d.innerHTML = "<script>window.__inert = 1;</script>";
      document.body.appendChild(d);
      document.body.innerHTML = "<script>window.__inert2 = 1;</script>";
      // Pass-10 #6: Mutating text of an already-inert fragment script MUST NOT revoke provenance
      const inertSc = globalThis.__lastInertScript;
      inertSc.textContent = "window.__still_inert = 2;";
      inertSc.appendChild({ nodeType: 3, data: "window.__still_inert = 2;" });
    });
  `, vmInertScript.ctx, { filename: "<anonymous>" });
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/inert1", { method: "POST" }); } return onclick(); });`, vmInertScript.ctx, { filename: "https://app.example/home" });
  assert.ok(inertScriptCtx.includes("ce=0"), `Inert <script> parsed inside innerHTML (and text edits on it) MUST NOT latch ce=1 (got ${inertScriptCtx})`);

  // Pass-13 #4: Independent fresh fixture for insertAdjacentHTML (does NOT route through innerHTML setter!)
  let inertAdjCtx = "";
  const vmInertAdj = makeVm31({ initInlineScripts: true, onFetch: (_u, init) => { inertAdjCtx = init.headers.get("X-PS-Ctx") || ""; }, preLoadHook: installHtmlMock });
  await vm.runInContext(`
    Promise.resolve().then(() => {
      document.body.insertAdjacentHTML("beforeend", "<script>window.__inert3 = 1;</script>");
      const inertSc = globalThis.__lastInertScript;
      inertSc.textContent = "window.__still_inert_adj = 2;";
      inertSc.appendChild({ nodeType: 3, data: "window.__still_inert_adj = 2;" });
    });
  `, vmInertAdj.ctx, { filename: "<anonymous>" });
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/inert-adj", { method: "POST" }); } return onclick(); });`, vmInertAdj.ctx, { filename: "https://app.example/home" });
  assert.ok(inertAdjCtx.includes("ce=0"), `Pass-13 #4: Independent insertAdjacentHTML inert <script> MUST NOT latch ce=1 (got ${inertAdjCtx})`);

  // Pass-10 #6: Text added to a newly created, empty non-inert <script> MUST still latch ce=1
  let emptyCreateScCtx = "";
  const vmEmptyCreateSc = makeVm31({ initInlineScripts: true, onFetch: (_u, init) => { emptyCreateScCtx = init.headers.get("X-PS-Ctx") || ""; }, preLoadHook: installHtmlMock });
  await vm.runInContext(`
    Promise.resolve().then(() => {
      const s = document.createElement("script");
      s.textContent = "";
      document.body.appendChild(s);
      globalThis.__emptySc = s;
    });
  `, vmEmptyCreateSc.ctx, { filename: "<anonymous>" });
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/empty-sc-pre", { method: "POST" }); } return onclick(); });`, vmEmptyCreateSc.ctx, { filename: "https://app.example/home" });
  assert.ok(emptyCreateScCtx.includes("ce=0"), `Empty non-inert <script> keeps ce=0 before text is added (got ${emptyCreateScCtx})`);
  await vm.runInContext(`
    Promise.resolve().then(() => {
      globalThis.__emptySc.textContent = "pwn()";
    });
  `, vmEmptyCreateSc.ctx, { filename: "<anonymous>" });
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/empty-sc-post", { method: "POST" }); } return onclick(); });`, vmEmptyCreateSc.ctx, { filename: "https://app.example/home" });
  assert.ok(emptyCreateScCtx.includes("ce=1"), `Pass-10 #6: Adding text to newly created non-inert empty <script> MUST latch ce=1 (got ${emptyCreateScCtx})`);

  let attrHtmlCtx = "";
  const vmAttrHtml = makeVm31({ initInlineScripts: true, onFetch: (_u, init) => { attrHtmlCtx = init.headers.get("X-PS-Ctx") || ""; }, preLoadHook: installHtmlMock });
  await vm.runInContext(`Promise.resolve().then(() => { const d = document.createElement("div"); d.innerHTML = "<script>ok()</script><img onerror=\\"pwn()\\">"; document.body.appendChild(d); });`, vmAttrHtml.ctx, { filename: "<anonymous>" });
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/attr-html", { method: "POST" }); } return onclick(); });`, vmAttrHtml.ctx, { filename: "https://app.example/home" });
  assert.ok(attrHtmlCtx.includes("ce=1"), `inline onerror inside innerHTML containing <script> MUST STILL latch ce=1 (got ${attrHtmlCtx})`);

  let jsUrlHtmlCtx = "";
  const vmJsUrlHtml = makeVm31({ initInlineScripts: true, onFetch: (_u, init) => { jsUrlHtmlCtx = init.headers.get("X-PS-Ctx") || ""; }, preLoadHook: installHtmlMock });
  await vm.runInContext(`Promise.resolve().then(() => { const d = document.createElement("div"); d.innerHTML = "<script>ok()</script><a href=\\"javascript:go(0)\\">go</a>"; document.body.appendChild(d); });`, vmJsUrlHtml.ctx, { filename: "<anonymous>" });
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/jsurl-html", { method: "POST" }); } return onclick(); });`, vmJsUrlHtml.ctx, { filename: "https://app.example/home" });
  assert.ok(jsUrlHtmlCtx.includes("ce=1"), `javascript: URL inside innerHTML containing <script> MUST STILL latch ce=1 (got ${jsUrlHtmlCtx})`);

  let createScCtx = "";
  const vmCreateSc = makeVm31({ initInlineScripts: true, onFetch: (_u, init) => { createScCtx = init.headers.get("X-PS-Ctx") || ""; }, preLoadHook: installHtmlMock });
  await vm.runInContext(`Promise.resolve().then(() => { const s = document.createElement("script"); s.textContent = "pwn()"; document.body.appendChild(s); });`, vmCreateSc.ctx, { filename: "<anonymous>" });
  await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/create-sc", { method: "POST" }); } return onclick(); });`, vmCreateSc.ctx, { filename: "https://app.example/home" });
  assert.ok(createScCtx.includes("ce=1"), `Executable createElement('script') MUST STILL latch ce=1 (got ${createScCtx})`);
  });

  await t.test("XHR failure/reopen, upload-abort & queue release guards", async () => {
  // Pass-9 #2 & Pass-10 #2: failXhrCleanly MUST stop dispatching remaining failure events on reopen for BOTH signing failure AND post-signing inner XHR transport failure
  {
    const srcXhr = buildBrowserGuardScript({ protectedPaths: ["/api"] });
    const eventsSeen = [];
    let failXhrSends = 0;
    class FailXhrMock {
      constructor() { this._l = new Map(); this.upload = null; this._rs = 0; this.status = 0; this.timeout = 0; }
      get readyState() { return this._rs; }
      addEventListener(t, f) { const a = this._l.get(t) || []; a.push(f); this._l.set(t, a); }
      dispatchEvent(ev) {
        const p = this["on" + ev.type];
        if (p) p.call(this, ev);
        for (const fn of (this._l.get(ev.type) || [])) fn.call(this, ev);
      }
      open(m, u) {
        const was = this._rs;
        this._m = m; this._u = u; this._rs = 1;
        if (was !== 1) this.dispatchEvent(new FailEvt("readystatechange"));
      }
      setRequestHeader() {}
      abort() { if (this._rs !== 1) this._rs = 0; }
      send() { failXhrSends += 1; queueMicrotask(() => { if (this.onerror) this.onerror(new FailEvt("error")); }); }
    }
    class FailEvt { constructor(t) { this.type = t; } }
    class FailProgEvt extends FailEvt {}
    const xCtx = vm.createContext({
      window: null, self: null,
      document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: null, addEventListener() {}, querySelectorAll() { return []; }, createElement() { return {}; } },
      location: { origin: "https://app.example", href: "https://app.example/", protocol: "https:" },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", hardwareConcurrency: 8, deviceMemory: 8, languages: ["en-US"] },
      XMLHttpRequest: FailXhrMock, Event: FailEvt, ProgressEvent: FailProgEvt,
      Headers: globalThis.Headers, Request: globalThis.Request, URL, crypto: globalThis.crypto, TextEncoder: globalThis.TextEncoder, performance: globalThis.performance,
      setTimeout, clearTimeout, console: { log() {}, warn() {}, error() {}, debug() {} },
      fetch: async () => ({ ok: false, status: 500, headers: new Headers(), json: async () => ({}) }),
    });
    xCtx.window = xCtx; xCtx.self = xCtx;
    vm.runInContext(srcXhr, xCtx);
    const waitEventBounded = (promise, ms, label) => new Promise((resolve, reject) => {
      const tm = setTimeout(() => reject(new Error(`Timed out after ${ms}ms waiting for ${label}`)), ms);
      promise.then(
        (v) => { clearTimeout(tm); resolve(v); },
        (e) => { clearTimeout(tm); reject(e); }
      );
    });
    const xReopen = new xCtx.XMLHttpRequest();
    let resolveReopenRs4;
    const reopenRs4Done = new Promise((r) => { resolveReopenRs4 = r; });
    xReopen.onreadystatechange = () => {
      eventsSeen.push("rs:" + xReopen.readyState);
      if (xReopen.readyState === 4) {
        xReopen.open("GET", "/other");
        resolveReopenRs4();
      }
    };
    xReopen.onerror = () => eventsSeen.push("error");
    xReopen.onloadend = () => eventsSeen.push("loadend");
    xReopen.open("POST", "/api/xhr-fail");
    eventsSeen.length = 0;
    xReopen.send("body");
    await waitEventBounded(reopenRs4Done, 2000, "sign-fail readystatechange(4)");
    await new Promise((r) => setImmediate(r));
    assert.deepEqual(eventsSeen, ["rs:4", "rs:1"], `Pass-9 #2 (sign-fail): reopen inside onreadystatechange(4) MUST fire OPENED rs:1 and suppress subsequent error & loadend (got ${JSON.stringify(eventsSeen)})`);
    assert.equal(failXhrSends, 0, "Pass-15 #4 (sign-fail): Signing failure MUST fail before reaching transport FailXhrMock.send()");
    let secondCalled = false;
    let resolveSecondErr;
    const secondErrDone = new Promise((r) => { resolveSecondErr = r; });
    const xSecond = new xCtx.XMLHttpRequest();
    xSecond.onerror = () => { secondCalled = true; resolveSecondErr(); };
    xSecond.open("GET", "/api/xhr-after");
    xSecond.send();
    await waitEventBounded(secondErrDone, 2000, "sign-fail second XHR error");
    assert.equal(secondCalled, true, "Pass-9 #2 (sign-fail): XHR queue MUST remain released after reopen during failure");
    assert.equal(failXhrSends, 0, "Pass-15 #4 (sign-fail): Second failed-signing request MUST ALSO not reach transport FailXhrMock.send()");

    // Pass-10 #2: Full verified boot + ECDH handshake + signing -> inner XHR transport failure
    const vmXhrTf = makeVm31({
      initInlineScripts: false,
      preLoadHook: `
        globalThis.__innerSends = 0;
        globalThis.__innerErrorCallbacks = 0;
        globalThis.ProgressEvent = class ProgressEvent extends Event { constructor(t) { super(t); } };
        globalThis.XMLHttpRequest = class XMLHttpRequest {
          constructor() { this._l = new Map(); this.upload = null; this._rs = 0; this.status = 0; this.timeout = 0; this._url = ""; }
          get readyState() { return this._rs; }
          get responseURL() { return this._url; }
          getResponseHeader() { return null; }
          getAllResponseHeaders() { return ""; }
          addEventListener(t, f) { const a = this._l.get(t) || []; a.push(f); this._l.set(t, a); }
          dispatchEvent(ev) {
            const p = this["on" + ev.type];
            if (p) p.call(this, ev);
            for (const fn of (this._l.get(ev.type) || [])) fn.call(this, ev);
          }
          open(m, u) {
            const was = this._rs;
            this._m = m; this._url = u; this._rs = 1;
            if (was !== 1) this.dispatchEvent(new Event("readystatechange"));
          }
          setRequestHeader() {}
          abort() { if (this._rs !== 1) this._rs = 0; }
          send() {
            globalThis.__innerSends += 1;
            queueMicrotask(() => {
              globalThis.__innerErrorCallbacks += 1;
              if (this.onerror) this.onerror(new Event("error"));
            });
          }
        };
      `,
    });
    const tfEvents = [];
    let resolveTf1Rs4;
    const tf1Rs4Done = new Promise((r) => { resolveTf1Rs4 = r; });
    const xTf1 = new vmXhrTf.ctx.XMLHttpRequest();
    xTf1.onreadystatechange = () => {
      tfEvents.push("rs:" + xTf1.readyState);
      if (xTf1.readyState === 4) {
        xTf1.open("GET", "/other");
        resolveTf1Rs4();
      }
    };
    xTf1.onerror = () => tfEvents.push("error");
    xTf1.onloadend = () => tfEvents.push("loadend");
    xTf1.open("POST", "/api/xhr-transport-fail");
    tfEvents.length = 0;
    xTf1.send("body");
    await waitEventBounded(tf1Rs4Done, 2000, "transport-fail readystatechange(4)");
    await new Promise((r) => setImmediate(r));
    assert.equal(vmXhrTf.ctx.__innerSends, 1, "Pass-10 #2: Transport-failure test MUST reach inner XMLHttpRequest.send() after successful signing");
    assert.equal(vmXhrTf.ctx.__innerErrorCallbacks, 1, "Pass-13 #3: Scheduled microtask callback MUST deliver the async transport error");
    assert.deepEqual(tfEvents, ["rs:4", "rs:1"], `Pass-10 #2: Reopen inside onreadystatechange(4) on inner transport failure MUST fire OPENED rs:1 and suppress error & loadend (got ${JSON.stringify(tfEvents)})`);
    let tf2Err = false;
    let resolveTf2Err;
    const tf2ErrDone = new Promise((r) => { resolveTf2Err = r; });
    const xTf2 = new vmXhrTf.ctx.XMLHttpRequest();
    xTf2.onerror = () => { tf2Err = true; resolveTf2Err(); };
    xTf2.open("GET", "/api/xhr-transport-after");
    xTf2.send();
    await waitEventBounded(tf2ErrDone, 2000, "transport-fail second XHR error");
    assert.equal(vmXhrTf.ctx.__innerSends, 2, "Pass-10 #2: Subsequent signed XHR MUST reach inner XMLHttpRequest.send() cleanly");
    assert.equal(vmXhrTf.ctx.__innerErrorCallbacks, 2, "Pass-13 #3: Second transport error microtask MUST deliver cleanly");
    assert.equal(tf2Err, true, "Pass-10 #2: Queue MUST progress cleanly after transport-failure reopen");
  }

  // Pass-9 #6 & Pass-10 #4: Trailing DNS root dot on Host: localhost.:4000 / app.localhost.:4000 + Express trust proxy: "loopback" peer-specific verification
  {
    const mwDot = createProxySnareMiddleware({ mode: "strict", secret: "pass9-dns-dot-secret-32-bytes!!", protectedPaths: ["/api"] });
    for (const hDot of ["localhost.:4000", "app.localhost.:4000"]) {
      let dotNextNoFm = false, dotStatusNoFm = 0;
      await mwDot(
        {
          method: "OPTIONS",
          url: "/api/pay",
          socket: { remoteAddress: "127.0.0.1", encrypted: false },
          headers: { host: hDot, "user-agent": CHROME_UA, origin: "http://other.example:5173", "access-control-request-method": "POST" },
        },
        { headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead(c) { dotStatusNoFm = c; }, end() {} },
        () => { dotNextNoFm = true; }
      );
      assert.equal(dotNextNoFm, false, `Pass-9 #6: Host ${hDot} is potentially trustworthy so missing Sec-Fetch-Site MUST be blocked`);
      assert.equal(dotStatusNoFm, 403, `Pass-9 #6: Host ${hDot} without Fetch Metadata MUST return 403`);

      let dotNextWithFm = false, dotStatusWithFm = 0;
      await mwDot(
        {
          method: "OPTIONS",
          url: "/api/pay",
          socket: { remoteAddress: "127.0.0.1", encrypted: false },
          headers: { host: hDot, "user-agent": CHROME_UA, origin: "http://other.example:5173", "access-control-request-method": "POST", "sec-fetch-site": "cross-site", "sec-fetch-mode": "cors" },
        },
        { headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead(c) { dotStatusWithFm = c; }, end() {} },
        () => { dotNextWithFm = true; }
      );
      assert.equal(dotNextWithFm, true, `Pass-9 #6: Host ${hDot} with valid Fetch Metadata CORS preflight MUST stay 0-FP allowed (status=${dotStatusWithFm})`);
    }

    // Pass-10 #4: Express trust proxy: "loopback" MUST NOT trust X-Forwarded-Proto from non-loopback socket peer
    const mockLoopbackApp = {
      get(k) {
        if (k === "trust proxy") return "loopback";
        if (k === "trust proxy fn") return (addr) => addr === "127.0.0.1" || addr === "::1";
        return undefined;
      },
    };
    let spoofDownNext = false, spoofDownStatus = 0;
    await mwDot(
      {
        method: "OPTIONS",
        url: "/api/pay",
        app: mockLoopbackApp,
        socket: { remoteAddress: "203.0.113.5", encrypted: true },
        headers: { host: "api.example", "x-forwarded-proto": "http", "user-agent": CHROME_UA, origin: "https://other.example", "access-control-request-method": "POST" },
      },
      { headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead(c) { spoofDownStatus = c; }, end() {} },
      () => { spoofDownNext = true; }
    );
    assert.equal(spoofDownNext, false, "Pass-10 #4: Non-loopback peer MUST NOT downgrade encrypted HTTPS via spoofed X-Forwarded-Proto: http under Express trust proxy: loopback");
    assert.equal(spoofDownStatus, 403);

    let trustedLbNext = false, trustedLbStatus = 0;
    await mwDot(
      {
        method: "OPTIONS",
        url: "/api/pay",
        app: mockLoopbackApp,
        socket: { remoteAddress: "127.0.0.1", encrypted: false },
        headers: { host: "api.example", "x-forwarded-proto": "https", "user-agent": CHROME_UA, origin: "https://other.example", "access-control-request-method": "POST" },
      },
      { headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead(c) { trustedLbStatus = c; }, end() {} },
      () => { trustedLbNext = true; }
    );
    assert.equal(trustedLbNext, false, "Pass-10 #4: Verified loopback peer X-Forwarded-Proto: https MUST still enforce Fetch Metadata");
    assert.equal(trustedLbStatus, 403);
  }

  // Pass-9 #4 & Pass-10 #5: Local 403 NEVER waits on a stalled pending shared claim; after failed claim, single coalesced repair runs without delaying 403
  {
    const runDedupCase = async (failFirst) => {
      let storeCalls = 0;
      let releaseFirst = null;
      let releaseRepair = null;
      const firstGate = new Promise((r) => { releaseFirst = r; });
      const repairGate = new Promise((r) => { releaseRepair = r; });
      const nonceBacking = new Map();
      const store = {
        supportsAbortSignal: true,
        async get(k) { return nonceBacking.has(k) ? nonceBacking.get(k) : null; },
        async set(k, v) { nonceBacking.set(k, v); },
        async setIfNotExists(k, v) {
          if (!String(k).startsWith("ps:nonce:")) {
            if (nonceBacking.has(k)) return false;
            nonceBacking.set(k, v);
            return true;
          }
          const idx = ++storeCalls;
          if (idx === 1) {
            await firstGate;
            if (failFirst) throw new Error("transient store outage");
          } else if (idx === 2) {
            await repairGate;
          }
          if (nonceBacking.has(k)) return false;
          nonceBacking.set(k, v);
          return true;
        },
      };
      const mw = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass9-nonce-dedup-secret-32-byte!",
        protectedPaths: ["/api"],
        store,
      });
      const sess = mw.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const ts = String(Date.now());
      const nonce = `dedup_${failFirst ? "fail" : "ok"}_123456`;
      const proof = mw.engine.signRequest({ sessionKeyHex: sess.sessionKeyHex, method: "POST", pathWithQuery: "/api/pay", body: '{"v":1}', seq: 1, ts, nonce, canary: sess.canary });
      const mkR = () => ({
        method: "POST", url: "/api/pay", socket: { remoteAddress: "127.0.0.1" },
        headers: { "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "content-type": "application/json", "x-ps-session": sess.sessionId, "x-ps-seq": "1", "x-ps-ts": ts, "x-ps-nonce": nonce, "x-ps-canary": sess.canary, "x-ps-proof": proof },
        _body: true, body: { v: 1 }, rawBody: Buffer.from('{"v":1}'),
      });
      let s1 = 0, s2 = 0, s3 = 0, s4 = 0, next1Calls = 0, err1 = null, err2 = null, err3 = null;
      const waitBounded = (promise, ms, label) => new Promise((resolve, reject) => {
        const t = setTimeout(() => reject(new Error(label)), ms);
        promise.then((v) => { clearTimeout(t); resolve(v); }, (e) => { clearTimeout(t); reject(e); });
      });
      try {
        const p1 = mw(mkR(), { headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead(c) { s1 = c; }, end() {} }, (e) => { if (e) err1 = e; else next1Calls += 1; });
        await new Promise((r) => setTimeout(r, 15));
        assert.equal(storeCalls, 1, "Pass-10 #5: First request enters shared store claim");
        // Second replay arrives WHILE Request 1 is still stalled -> coalesces onto Request 1's single pending claim (zero duplicate store calls)
        // AND waits for durable cross-worker burn confirmation before completing 403 (Pass-18 #2 CWE-294)!
        let s2Settled = false;
        const p2 = mw(mkR(), { headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead(c) { s2 = c; }, end() {} }, (e) => { if (e) err2 = e; }).then((v) => { s2Settled = true; return v; });
        await new Promise((r) => setTimeout(r, 20));
        assert.equal(s2Settled, false, "Pass-18 #2: Local replay MUST wait for in-flight shared claim before completing 403");
        assert.equal(storeCalls, 1, "Pass-10 #5: Concurrent replay MUST NOT issue duplicate store claim while first is pending");
        releaseFirst();
        await waitBounded(Promise.all([p1, p2]), 500, "Pass-18 #2: p1/p2 failed to settle after firstGate release");
        const nKey = `ps:nonce:${sess.sessionId}:${nonce}`;
        if (!failFirst) {
          assert.equal(s2, 403, "Pass-18 #2: Local replay returns 403 once durable claim commits");
          assert.equal(err2, null);
          assert.equal(nonceBacking.has(nKey), true, "Pass-41 #2: Successful durable claim MUST persist nonce in backing store");
        } else {
          assert.ok(err2, "Pass-18 #2: Replay awaiting failed in-flight claim MUST propagate store failure fail-closed");
          assert.equal(nonceBacking.has(nKey), false, "Pass-41 #2: Failed initial claim MUST leave nonce absent from backing store");
          // After Request 1 failed, Request 3 triggers ONE coalesced repair and Request 4 shares it; neither completes 403 before durable burn!
          let s3Settled = false;
          const p3 = mw(mkR(), { headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead(c) { s3 = c; }, end() {} }, (e) => { if (e) err3 = e; }).then((v) => { s3Settled = true; return v; });
          await new Promise((r) => setTimeout(r, 15));
          assert.equal(storeCalls, 2, "Pass-10 #5: Replay after failed claim triggers coalesced repair");
          assert.equal(s3Settled, false, "Pass-18 #2: Replay MUST await durable repair burn before completing 403");
          let s4Settled = false;
          const p4 = mw(mkR(), { headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead(c) { s4 = c; }, end() {} }, () => {}).then((v) => { s4Settled = true; return v; });
          await new Promise((r) => setTimeout(r, 15));
          assert.equal(storeCalls, 2, "Pass-10 #5: Concurrent replay while repair is pending MUST share single repair owner");
          assert.equal(s4Settled, false, "Pass-18 #2: Concurrent replay MUST await shared durable repair burn before completing 403");
          releaseRepair();
          await waitBounded(Promise.all([p3, p4]), 500, "Pass-18 #2: repair replays stalled after repairGate release");
          assert.equal(s3, 403);
          assert.equal(s4, 403);
          assert.equal(err3, null);
          assert.equal(nonceBacking.has(nKey), true, "Pass-41 #2: Successful durable repair MUST persist nonce in backing store");
        }
        return { storeCalls, next1Calls, s1, s2, s3, s4, err1, err2, err3 };
      } finally {
        releaseFirst();
        releaseRepair();
      }
    };

    const okRes = await runDedupCase(false);
    assert.equal(okRes.storeCalls, 1, "Pass-10 #5: When first in-flight claim succeeds, concurrent replay issues ZERO redundant store writes");
    assert.equal(okRes.next1Calls, 1, "Pass-16 #7: Nonce-claim owner MUST call next() exactly once on success");
    assert.equal(okRes.err1, null);

    const retryRes = await runDedupCase(true);
    assert.equal(retryRes.storeCalls, 2, "Pass-10 #5: Failed claim gets single coalesced repair owner");
    assert.equal(retryRes.next1Calls, 0, "Pass-16 #7: Nonce-claim owner MUST NOT call next() on store failure");
    assert.match(String(retryRes.err1 && retryRes.err1.message), /transient store outage/);
    assert.match(String(retryRes.err2 && retryRes.err2.message), /transient store outage/);
    assert.equal(retryRes.err3, null);
  }

  // (c) Own responseStatus property shadowing on PerformanceResourceTiming entry MUST NOT hide native status 200
  let ownRtCtx = "";
  const vmOwnRt = makeVm31({
    initInlineScripts: false,
    rtEntries: [],
    onFetch: (_u, init) => { ownRtCtx = init.headers.get("X-PS-Ctx") || ""; },
    preLoadHook: `
      const goodEnt = new PerformanceResourceTiming({ name: "https://app.example/bundle.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 900 });
      Object.defineProperty(goodEnt, "responseStatus", { value: 500, configurable: true });
      globalThis.__goodEnt = goodEnt;
    `,
  });
  vmOwnRt.firePo([vmOwnRt.ctx.__goodEnt]);
  await vm.runInContext(`Promise.resolve().then(() => { function sendOwnRt() { return window.fetch("/api/rt-own", { method: "POST" }); } return sendOwnRt(); });`, vmOwnRt.ctx, { filename: "https://app.example/bundle.js" });
  assert.ok(ownRtCtx.includes("ce=0"), `Native PerformanceResourceTiming status=200 with own status=500 MUST stay verified ce=0 (got ${ownRtCtx})`);

  // (d) Pass-11 Audit Regressions: linear fragment ops, coercible setAttribute name, already-started vs empty script edits, sync store throw & saturation fail-closed
  // (#2) Linear-time DocumentFragment insertion with 5,000 sibling nodes + one inline handler stays verified ce=0,
  // while an unexpected extra added node still revokes provenance (ce=1).
  {
    let lastCtx = "";
    const vmFrag = makeVm31({
      initInlineScripts: true,
      rtEntries: [{ name: "https://app.example/spa.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 1200 }],
      onFetch: (_u, init) => { lastCtx = init.headers.get("X-PS-Ctx") || ""; },
    });
    const t0 = Date.now();
    await vm.runInContext(`
      Promise.resolve().then(() => {
        const frag = new DocumentFragment();
        for (let i = 0; i < 4999; i++) {
          const sp = new Element("SPAN", {});
          frag.childNodes.push(sp);
        }
        const btn = new Element("BUTTON", { onclick: "go()" });
        frag.childNodes.push(btn);
        document.body.appendChild(frag);
      });
    `, vmFrag.ctx, { filename: "https://app.example/spa.js" });
    const elapsedMs = Date.now() - t0;
    assert.ok(elapsedMs < 3000, `Pass-11 #2: 5000-node fragment matching must run in linear time (took ${elapsedMs}ms)`);
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/frag-ok", { method: "POST" }));`, vmFrag.ctx, { filename: "https://app.example/home" });
    assert.ok(lastCtx.includes("ce=0"), `Pass-11 #2: Verified 5000-node fragment insert MUST preserve ce=0 (got ${lastCtx})`);

    // Unexpected extra inline node queued DURING the verified appendChild MUST revoke provenance (ce=1)
    let badCtx = "";
    let sneakyQueued = false;
    const vmFragBad = makeVm31({
      initInlineScripts: true,
      rtEntries: [{ name: "https://app.example/spa.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 1200 }],
      onFetch: (_u, init) => { badCtx = init.headers.get("X-PS-Ctx") || ""; },
      preLoadHook: `
        const _origAppendBad = Node.prototype.appendChild;
        Node.prototype.appendChild = function appendChild(c) {
          const ret = _origAppendBad.call(this, c);
          if (globalThis.__sneakyExtraNode && this === document.body) {
            const extra = globalThis.__sneakyExtraNode;
            globalThis.__sneakyExtraNode = null;
            _origAppendBad.call(this, extra);
          }
          return ret;
        };
      `,
    });
    const sneakyBtn = new vmFragBad.Element("BUTTON", { onclick: "pwn()" });
    vmFragBad.ctx.__sneakyExtraNode = sneakyBtn;
    await vm.runInContext(`
      Promise.resolve().then(() => {
        const b = new Element("BUTTON", { onclick: "ok()" });
        document.body.appendChild(b);
      });
    `, vmFragBad.ctx, { filename: "https://app.example/spa.js" });
    sneakyQueued = vmFragBad.ctx.__sneakyExtraNode === null;
    assert.equal(sneakyQueued, true, "Pass-14 #2: Unexpected extra node MUST have been queued during appendChild()");
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/frag-bad", { method: "POST" }));`, vmFragBad.ctx, { filename: "https://app.example/home" });
    assert.ok(badCtx.includes("ce=1"), `Pass-14 #2: Unexpected node queued during verified appendChild MUST revoke provenance ce=1 (got ${badCtx})`);
  }

  // (#3) Coercible attribute name in setAttribute converts ONCE, preserves verified provenance (ce=0),
  // and does NOT exempt unrelated unverified mutations performed inside name.toString().
  {
    let okCtx = "";
    const vmAttr = makeVm31({
      initInlineScripts: true,
      rtEntries: [{ name: "https://app.example/spa.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 1200 }],
      onFetch: (_u, init) => { okCtx = init.headers.get("X-PS-Ctx") || ""; },
    });
    await vm.runInContext(`
      Promise.resolve().then(() => {
        globalThis.__coerceCalls = 0;
        const attrNameObj = { toString() { globalThis.__coerceCalls++; return "onclick"; } };
        document.body.setAttribute(attrNameObj, "go()");
      });
    `, vmAttr.ctx, { filename: "https://app.example/spa.js" });
    assert.equal(vmAttr.ctx.__coerceCalls, 1, "Pass-11 #3: Coercible attribute name MUST be converted exactly once");
    assert.equal(vmAttr.docInst.body.getAttribute("onclick"), "go()");
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/coerce-ok", { method: "POST" }));`, vmAttr.ctx, { filename: "https://app.example/home" });
    assert.ok(okCtx.includes("ce=0"), `Pass-11 #3: Verified coercible setAttribute('onclick', 'go()') MUST preserve ce=0 (got ${okCtx})`);

    // Unrelated unverified mutation inside name.toString() MUST NOT be exempted!
    let evilCtx = "";
    const vmAttrSide = makeVm31({
      initInlineScripts: true,
      rtEntries: [{ name: "https://app.example/spa.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 1200 }],
      onFetch: (_u, init) => { evilCtx = init.headers.get("X-PS-Ctx") || ""; },
    });
    const sideBtn = new vmAttrSide.Element("BUTTON", {});
    sideBtn.isConnected = true;
    vmAttrSide.docInst.body.appendChild(sideBtn);
    vmAttrSide.moInstances[0].takeRecords();
    vmAttrSide.ctx.__triggerUnverifiedAttr = () => {
      sideBtn._attrs.onclick = "pwn()";
      vmAttrSide.moInstances[0]._q.push(new vmAttrSide.VmMutationRecord({ type: "attributes", target: sideBtn, attributeName: "onclick", oldValue: null }));
    };
    await vm.runInContext(`
      Promise.resolve().then(() => {
        const sneakyName = {
          toString() {
            globalThis.__triggerUnverifiedAttr();
            return "onclick";
          }
        };
        document.body.setAttribute(sneakyName, "ok()");
      });
    `, vmAttrSide.ctx, { filename: "https://app.example/spa.js" });
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/coerce-side", { method: "POST" }));`, vmAttrSide.ctx, { filename: "https://app.example/home" });
    assert.ok(evilCtx.includes("ce=1"), `Pass-11 #3: Unrelated mutation during name coercion MUST latch ce=1 (got ${evilCtx})`);
  }

  // (#4) Editing an already-started initial inline <script> does NOT revoke provenance (ce=0),
  // whereas populating an empty-inserted <script> DOES latch (ce=1).
  {
    let startedCtx = "";
    const vmStarted = makeVm31({
      initInlineScripts: true,
      rtEntries: [{ name: "https://app.example/spa.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 1200 }],
      onFetch: (_u, init) => { startedCtx = init.headers.get("X-PS-Ctx") || ""; },
      preLoadHook: `
        const initSc = new Element("SCRIPT", {});
        initSc.textContent = "window.__booted = 1;";
        document.body.appendChild(initSc);
        const origQsa = document.querySelectorAll.bind(document);
        document.querySelectorAll = function(sel) {
          if (sel === "script:not([src])") return [initSc];
          return origQsa(sel);
        };
        globalThis.__initSc = initSc;
      `,
    });
    // Replacing text of an already-started inline script does NOT re-execute per HTML spec -> must keep ce=0
    vmStarted.ctx.__initSc.textContent = "window.__edited_never_runs = 2;";
    vmStarted.moInstances[0]._q.push(new vmStarted.VmMutationRecord({ type: "childList", target: vmStarted.ctx.__initSc, addedNodes: [{ nodeType: 3, data: "window.__edited_never_runs = 2;" }] }));
    vmStarted.moInstances[0]._cb(vmStarted.moInstances[0].takeRecords());
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/started-edit", { method: "POST" }));`, vmStarted.ctx, { filename: "https://app.example/home" });
    assert.ok(startedCtx.includes("ce=0"), `Pass-11 #4: Editing already-started inline <script> MUST NOT revoke provenance (got ${startedCtx})`);

    // Inserting an EMPTY <script> and later populating it CAN execute -> MUST latch ce=1!
    let emptyCtx = "";
    const vmEmpty = makeVm31({
      initInlineScripts: true,
      rtEntries: [{ name: "https://app.example/spa.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 1200 }],
      onFetch: (_u, init) => { emptyCtx = init.headers.get("X-PS-Ctx") || ""; },
    });
    const emptySc = new vmEmpty.Element("SCRIPT", {});
    emptySc.textContent = "";
    vmEmpty.moInstances[0]._q.push(new vmEmpty.VmMutationRecord({ type: "childList", target: vmEmpty.docInst.body, addedNodes: [emptySc] }));
    vmEmpty.moInstances[0]._cb(vmEmpty.moInstances[0].takeRecords());
    emptySc.textContent = "window.__pwned = 1;";
    vmEmpty.moInstances[0]._q.push(new vmEmpty.VmMutationRecord({ type: "childList", target: emptySc, addedNodes: [{ nodeType: 3, data: "window.__pwned = 1;" }] }));
    vmEmpty.moInstances[0]._cb(vmEmpty.moInstances[0].takeRecords());
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/empty-populate", { method: "POST" }));`, vmEmpty.ctx, { filename: "https://app.example/home" });
    assert.ok(emptyCtx.includes("ce=1"), `Pass-11 #4: Populating an empty-inserted <script> MUST latch ce=1 (got ${emptyCtx})`);
  }

  // (#5) Synchronous throw from extStore.setIfNotExists propagates the store error (not ReferenceError)
  // and cleans up pendingSharedNonces cleanly without leaking.
  {
    let syncThrows = 0;
    const syncThrowStore = {
      supportsAbortSignal: true,
      async get() { return null; },
      async set() {},
      setIfNotExists(k) {
        if (String(k).startsWith("ps:nonce:")) {
          syncThrows++;
          throw new Error("sync store boom");
        }
        return Promise.resolve(true);
      },
    };
    const mwSync = createProxySnareMiddleware({
      mode: "strict",
      secret: "pass11-sync-throw-secret-32byte!",
      protectedPaths: ["/api"],
      store: syncThrowStore,
    });
    const sess = mwSync.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    const ts = String(Date.now());
    const nonce = "sync_throw_nonce_1234";
    const proof = mwSync.engine.signRequest({ sessionKeyHex: sess.sessionKeyHex, method: "POST", pathWithQuery: "/api/sync", body: '{"a":1}', seq: 1, ts, nonce, canary: sess.canary });
    let err1 = null;
    await mwSync(
      {
        method: "POST", url: "/api/sync", socket: { remoteAddress: "127.0.0.1" },
        headers: { "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "content-type": "application/json", "x-ps-session": sess.sessionId, "x-ps-seq": "1", "x-ps-ts": ts, "x-ps-nonce": nonce, "x-ps-canary": sess.canary, "x-ps-proof": proof },
        _body: true, body: { a: 1 }, rawBody: Buffer.from('{"a":1}'),
      },
      { headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead() {}, end() {} },
      (e) => { err1 = e; },
    );
    assert.ok(err1 instanceof Error, "Pass-11 #5: Synchronous store throw must reach error handler");
    assert.equal(err1.message, "sync store boom", `Pass-11 #5: Must propagate original store error, not ReferenceError (got ${err1.name}: ${err1.message})`);
    assert.equal(syncThrows, 1);
    // Allow microtask cleanup to delete pendingSharedNonces entry, then verify repair can re-invoke store (proving no leak!)
    await new Promise((r) => setTimeout(r, 10));
    let s2 = 0;
    let err2 = null;
    await mwSync(
      {
        method: "POST", url: "/api/sync", socket: { remoteAddress: "127.0.0.1" },
        headers: { "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "content-type": "application/json", "x-ps-session": sess.sessionId, "x-ps-seq": "1", "x-ps-ts": ts, "x-ps-nonce": nonce, "x-ps-canary": sess.canary, "x-ps-proof": proof },
        _body: true, body: { a: 1 }, rawBody: Buffer.from('{"a":1}'),
      },
      { headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead(c) { s2 = c; }, end() {} },
      (e) => { err2 = e || null; },
    );
    assert.equal(err2 && err2.message, "sync store boom", "Pass-18 #2: Sync store throw during replay repair MUST propagate fail-closed to next(err)");
    assert.equal(s2, 0);
    assert.equal(syncThrows, 2, "Pass-11 #5: Entry must have been cleaned up after sync throw so repair is not blocked by leaked entry");
  }

  // (#6) Saturated pendingSharedNonces (capacity 4096) MUST fail closed in strict mode (403, not forwarded)
  // and preserve monitor-mode observation without crashing.
  {
    const runSatCase = async (mode) => {
      let releaseAll;
      const stallGate = new Promise((r) => { releaseAll = r; });
      let onClaimEnter = null;
      const satStoreMap = new Map();
      const satStore = {
        supportsAbortSignal: true,
        async get(k) { const v = satStoreMap.get(k); return v ? structuredClone(v) : null; },
        async set(k, v) { satStoreMap.set(k, structuredClone(v)); },
        setIfNotExists(k, v) {
          const doInsert = () => {
            if (satStoreMap.has(k)) return false;
            satStoreMap.set(k, structuredClone(v));
            return true;
          };
          if (String(k).startsWith("ps:nonce:")) {
            const cb = onClaimEnter;
            onClaimEnter = null;
            if (cb) cb();
            return stallGate.then(doInsert);
          }
          return Promise.resolve(doInsert());
        },
      };
      const mwSat = createProxySnareMiddleware({
        mode,
        secret: "pass11-sat-failclosed-32byte-key!",
        protectedPaths: ["/api"],
        maxSessions: 100, // MAX_CONFIRMED_SHARED_NONCES = Math.max(4096, 400) = 4096
        store: satStore,
      });
      const sess = mwSat.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      satStoreMap.set(`ps:sess:${sess.sessionId}`, structuredClone(mwSat.engine.exportSessionRecord(sess.sessionId)));
      const inflight = [];
      let dispatchedCount = 0;
      let canaryAckCount = 0;
      try {
        // Fill all 4096 pending shared nonce slots with stalled claims (fresh timestamp & bounded entry wait per iteration)
        let canary = sess.canary;
        for (let i = 1; i <= 4096; i++) {
          const tsIter = String(Date.now());
          const n = `sat_nonce_${String(i).padStart(6, "0")}`;
          const prf = mwSat.engine.signRequest({ sessionKeyHex: sess.sessionKeyHex, method: "POST", pathWithQuery: "/api/sat", body: "{}", seq: i, ts: tsIter, nonce: n, canary });
          const reqObj = {
            method: "POST", url: "/api/sat", socket: { remoteAddress: "127.0.0.1" },
            headers: { "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "content-type": "application/json", "x-ps-session": sess.sessionId, "x-ps-seq": String(i), "x-ps-ts": tsIter, "x-ps-nonce": n, "x-ps-canary": canary, "x-ps-proof": prf },
            _body: true, body: {}, rawBody: Buffer.from("{}"),
          };
          let enteredFlag = false;
          const entered = new Promise((r) => {
            onClaimEnter = () => { enteredFlag = true; r("entered"); };
          });
          const resHdrs = Object.create(null);
          const reqPromise = mwSat(
            reqObj,
            {
              headersSent: false,
              setHeader(k, v) {
                const lk = String(k).toLowerCase();
                resHdrs[lk] = v;
                if (lk === "x-ps-next-canary") canaryAckCount += 1;
              },
              getHeader(k) { return resHdrs[String(k).toLowerCase()] || ""; },
              writeHead() {},
              end() {},
            },
            (err) => { if (!err) dispatchedCount += 1; }
          );
          inflight.push(reqPromise);
          let tm = null;
          const outcome = await Promise.race([
            entered,
            reqPromise.then(() => (enteredFlag ? "entered" : "settled_early")),
            new Promise((r) => { tm = setTimeout(() => r("timeout"), 2000); }),
          ]);
          if (tm) clearTimeout(tm);
          onClaimEnter = null;
          assert.equal(outcome, "entered", `Pass-12 #5: pending nonce fill iteration ${i} failed before setIfNotExists (${outcome}, reasons=${JSON.stringify(reqObj.proxySnare?.reasons?.map((x) => x.code))})`);
          canary = mwSat.engine.exportSessionRecord(sess.sessionId).canary;
        }
        // 4097th valid-proof request hits saturated pendingSharedNonces -> startSharedNonceClaim returns null!
        const tsExtra = String(Date.now());
        const nExtra = "sat_nonce_004097";
        const prfExtra = mwSat.engine.signRequest({ sessionKeyHex: sess.sessionKeyHex, method: "POST", pathWithQuery: "/api/sat", body: "{}", seq: 4097, ts: tsExtra, nonce: nExtra, canary });
        let status = 0;
        let nextCalled = false;
        let nextErr = undefined;
        const hdrs = Object.create(null);
        const reqExtra = {
          method: "POST", url: "/api/sat", socket: { remoteAddress: "127.0.0.1" },
          headers: { "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "content-type": "application/json", "x-ps-session": sess.sessionId, "x-ps-seq": "4097", "x-ps-ts": tsExtra, "x-ps-nonce": nExtra, "x-ps-canary": canary, "x-ps-proof": prfExtra },
          _body: true, body: {}, rawBody: Buffer.from("{}"),
        };
        let extraTm = null;
        try {
          await Promise.race([
            mwSat(reqExtra, { headersSent: false, setHeader(k, v) { hdrs[k] = v; }, getHeader(k) { return hdrs[k] || ""; }, writeHead(c) { status = c; }, end() {} }, (err) => { nextCalled = true; nextErr = err; }),
            new Promise((_, rej) => { extraTm = setTimeout(() => rej(new Error("Pass-11 #6: saturated request hung awaiting store")), 500); }),
          ]);
        } finally {
          if (extraTm) clearTimeout(extraTm);
        }
        const liveBeforeRelease = mwSat.engine.exportSessionRecord(sess.sessionId);
        assert.equal(
          liveBeforeRelease.lastSeq,
          0,
          `Pass-17 #4: Uncommitted/saturated 4097th request MUST NOT mutate live engine lastSeq (got ${liveBeforeRelease.lastSeq})`
        );
        return {
          status,
          nextCalled,
          nextErr,
          reasons: reqExtra.proxySnare.reasons.map((r) => r.code),
          nextCanary: reqExtra.proxySnare.nextCanary,
          liveBeforeReleaseSeq: liveBeforeRelease.lastSeq,
          getFinalStoredSeq: () => {
            const rec = satStoreMap.get(`ps:sess:${sess.sessionId}`);
            return rec ? rec.lastSeq : 0;
          },
          getDispatchedCount: () => dispatchedCount,
          getCanaryAckCount: () => canaryAckCount,
          getStoredEdgeKeys: () => [...satStoreMap.keys()].filter((k) => k.startsWith(`ps:sess:${sess.sessionId}:next:`)),
        };
      } finally {
        releaseAll();
        await Promise.all(inflight);
      }
    };

    const strictSat = await runSatCase("strict");
    assert.equal(strictSat.status, 503, "Pass-32 #7: Saturated shared nonce claim table MUST return retryable 503 in strict mode");
    assert.equal(strictSat.nextCalled, false, "Pass-11 #6: Saturated strict request MUST NOT forward to origin");
    assert.ok(strictSat.reasons.includes("SHARED_NONCE_STORE_SATURATED"));
    assert.equal(strictSat.nextCanary, null);
    assert.equal(strictSat.getFinalStoredSeq(), 1, "Pass-17 #4 & Pass-19 #7: Only the single winning 0:C0 transition (lastSeq=1) may commit; rejected 4097th request MUST NOT leak");
    assert.equal(strictSat.getDispatchedCount(), 1, "Pass-23 #11: Exactly one inflight request may dispatch in strict mode after gate opens");
    assert.equal(strictSat.getCanaryAckCount(), 1, "Pass-23 #11: Exactly one canary ack may be emitted in strict mode");
    assert.equal(strictSat.getStoredEdgeKeys().length, 1, "Pass-23 #11: Exactly one journal edge key may be stored for predecessor 0:C0 in strict mode");

    const monitorSat = await runSatCase("monitor");
    assert.equal(monitorSat.nextCalled, true, "Pass-11 #6: Monitor mode preserves non-blocking observation on saturation");
    assert.equal(monitorSat.nextErr, undefined, "Pass-12 #7: Monitor mode saturation MUST call next() without an error");
    assert.ok(monitorSat.reasons.includes("SHARED_NONCE_STORE_SATURATED"));
    assert.equal(monitorSat.nextCanary, null);
    assert.equal(monitorSat.getFinalStoredSeq(), 1, "Pass-17 #4 & Pass-19 #7: Only the single winning 0:C0 transition (lastSeq=1) may commit in monitor mode; saturated 4097th MUST NOT persist");
    assert.equal(monitorSat.getCanaryAckCount(), 1, "Pass-23 #11: Exactly one canary ack may be emitted in monitor mode");
    assert.equal(monitorSat.getStoredEdgeKeys().length, 1, "Pass-23 #11: Exactly one journal edge key may be stored for predecessor 0:C0 in monitor mode");
  }

  // Pass-12 #1: Shared nonce claim has at most ONE owner (concurrent duplicate with maxNonces: 1 MUST NOT dispatch twice, and repair owner NEVER dispatches!)
  {
    let releaseFirst;
    let firstEntered;
    const firstGate = new Promise((r) => { releaseFirst = r; });
    const firstEnteredP = new Promise((r) => { firstEntered = r; });
    const claimedKeys = new Set();
    let setIfCalls = 0;
    const storeSingleOwner = {
      supportsAbortSignal: true,
      async get(k) { return claimedKeys.has(k) ? 1 : null; },
      async set(k) { claimedKeys.add(k); },
      async setIfNotExists(k) {
        if (String(k).startsWith("ps:nonce:")) {
          setIfCalls++;
          if (setIfCalls === 1) {
            firstEntered();
            await firstGate;
          }
          if (claimedKeys.has(k)) return false;
          claimedKeys.add(k);
          return true;
        }
        return true;
      },
    };
    const mwOwn = createProxySnareMiddleware({
      mode: "strict",
      secret: "pass12-single-owner-32byte-key!!",
      protectedPaths: ["/api"],
      maxNonces: 1,
      store: storeSingleOwner,
    });
    const sess = mwOwn.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    const sessEvict = mwOwn.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    const ts = String(Date.now());
    const nDup = "dup_single_owner_nonce_1";
    const prfDup = mwOwn.engine.signRequest({ sessionKeyHex: sess.sessionKeyHex, method: "POST", pathWithQuery: "/api/pay", body: "{}", seq: 1, ts, nonce: nDup, canary: sess.canary });
    const mkReqFor = (sid, seq, nonce, canary, proof, extraHdr = {}) => ({
      method: "POST", url: "/api/pay", socket: { remoteAddress: "127.0.0.1" },
      headers: { "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "content-type": "application/json", "x-ps-session": sid, "x-ps-seq": String(seq), "x-ps-ts": ts, "x-ps-nonce": nonce, "x-ps-canary": canary, "x-ps-proof": proof, ...extraHdr },
      _body: true, body: {}, rawBody: Buffer.from("{}"),
    });
    const mkRes = () => ({ status: 0, headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead(c) { this.status = c; }, end() {} });
    const waitBounded12 = (promise, ms, label) => new Promise((resolve, reject) => {
      const tm = setTimeout(() => reject(new Error(`Timed out after ${ms}ms waiting for ${label}`)), ms);
      promise.then(
        (v) => { clearTimeout(tm); resolve(v); },
        (e) => { clearTimeout(tm); reject(e); }
      );
    });
    let next1 = 0, next2 = 0;
    const req1 = mkReqFor(sess.sessionId, 1, nDup, sess.canary, prfDup);
    const res1 = mkRes();
    let req2Inspected;
    const req2InspectedP = new Promise((r) => { req2Inspected = r; });
    const origInspect = mwOwn.engine.inspectRequest.bind(mwOwn.engine);
    mwOwn.engine.inspectRequest = (opts) => {
      const res = origInspect(opts);
      // Pass-19 #12: Synchronize specifically on the duplicate request itself reaching the pending-claim boundary!
      if (opts && opts.headers && opts.headers["x-test-dup-probe"] === "req2-dup") {
        req2Inspected();
      }
      return res;
    };
    let p1 = null, p2 = null;
    try {
      p1 = mwOwn(req1, res1, (err) => { if (!err) next1++; });
      await waitBounded12(firstEnteredP, 2000, "Pass-12 #1 firstEnteredP");
      // Evict nDup from the local maxNonces: 1 cache using a separate session (sessEvict) so sess stays at its
      // verified predecessor (0:C0), then send req2 with seq 2 + C0 + the SAME nDup so req2 passes ALL local checks
      // and reaches startSharedNonceClaim while p1 is still pending!
      const prfEvict = mwOwn.engine.signRequest({ sessionKeyHex: sessEvict.sessionKeyHex, method: "POST", pathWithQuery: "/api/pay", body: "{}", seq: 1, ts, nonce: "evict_local_nonce_2", canary: sessEvict.canary });
      const resEvict = mkRes();
      await mwOwn(mkReqFor(sessEvict.sessionId, 1, "evict_local_nonce_2", sessEvict.canary, prfEvict), resEvict, () => {});
      const prfDup2 = mwOwn.engine.signRequest({ sessionKeyHex: sess.sessionKeyHex, method: "POST", pathWithQuery: "/api/pay", body: "{}", seq: 2, ts, nonce: nDup, canary: sess.canary });
      const req2 = mkReqFor(sess.sessionId, 2, nDup, sess.canary, prfDup2, { "x-test-dup-probe": "req2-dup" });
      const res2 = mkRes();
      const setIfBeforeReq2 = setIfCalls;
      let p2Settled = false;
      p2 = mwOwn(req2, res2, (err) => { if (!err) next2++; }).finally(() => { p2Settled = true; });
      await waitBounded12(req2InspectedP, 2000, "Pass-14 #4 req2 inspectRequest");
      await new Promise((r) => setImmediate(r));
      assert.equal(p2Settled, false, "Pass-14 #4: Duplicate request MUST wait on pending first claim while gate is still closed");
      assert.equal(setIfCalls, setIfBeforeReq2, "Pass-14 #4: Duplicate request MUST coalesce on pending claim and NOT issue a second store claim");
      releaseFirst();
      await Promise.all([p1, p2]);
      assert.equal(setIfCalls, setIfBeforeReq2, "Pass-14 #4: Duplicate request MUST NOT create a second store claim after release");
      assert.equal(next1, 1, "Pass-12 #1: First owner MUST dispatch once");
      assert.equal(next2, 0, "Pass-12 #1: Concurrent waiter on same pending nonce MUST NOT dispatch");
      assert.equal(res2.status, 403, "Pass-12 #1: Concurrent waiter MUST be rejected with 403");
      assert.ok(req2.proxySnare.reasons.some((r) => r.code === "REPEATER_NONCE_REPLAYED"), "Pass-12 #1: Concurrent waiter MUST record REPEATER_NONCE_REPLAYED");
    } finally {
      releaseFirst();
      await Promise.all([p1, p2].filter(Boolean));
    }
  }

  // Pass-12 #2: Initial inline script legitimately adding an event handler (with NO external script on stack) preserves provenance (ce=0),
  // while Console (<anonymous>) injection still latches ce=1.
  {
    const byUrl = new Map();
    const vmInitInlineDom = makeVm31({
      initInlineScripts: true,
      onFetch: (u, init) => { byUrl.set(new URL(String(u), "https://app.example").pathname, init.headers.get("X-PS-Ctx") || ""); },
    });
    const btn = new vmInitInlineDom.Element("BUTTON", {});
    btn.isConnected = true;
    vmInitInlineDom.docInst.body.appendChild(btn);
    vmInitInlineDom.moInstances[0].takeRecords();
    vmInitInlineDom.ctx.__btn = btn;
    await vm.runInContext(`
      Promise.resolve().then(() => {
        function bindInitialInlineHandler() {
          globalThis.__btn.setAttribute("onclick", "submitOrder()");
        }
        bindInitialInlineHandler();
      });
    `, vmInitInlineDom.ctx, { filename: "https://app.example/home" });
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/inline-after-legit-bind", { method: "POST" }));`, vmInitInlineDom.ctx, { filename: "https://app.example/home" });
    assert.ok((byUrl.get("/api/inline-after-legit-bind") || "").includes("ce=0"), `Pass-12 #2: Legitimate handler bind from initial inline script MUST keep ce=0 (got ${byUrl.get("/api/inline-after-legit-bind")})`);
    await vm.runInContext(`Promise.resolve().then(() => { globalThis.__btn.setAttribute("onclick", "pwn()"); });`, vmInitInlineDom.ctx, { filename: "<anonymous>" });
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/inline-after-console-bind", { method: "POST" }));`, vmInitInlineDom.ctx, { filename: "https://app.example/home" });
    assert.ok((byUrl.get("/api/inline-after-console-bind") || "").includes("ce=1"), `Pass-12 #2: Console <anonymous> handler write MUST STILL latch ce=1 (got ${byUrl.get("/api/inline-after-console-bind")})`);
  }

  // Pass-12 #3: Calling xhr.open() during an in-flight protected upload invalidates the previous operation BEFORE inner abort so upload abort/loadend events are NOT forwarded.
  {
    const waitBoundedUp = (promise, ms, label) => new Promise((resolve, reject) => {
      const tm = setTimeout(() => reject(new Error(`Timed out after ${ms}ms waiting for ${label}`)), ms);
      promise.then(
        (v) => { clearTimeout(tm); resolve(v); },
        (e) => { clearTimeout(tm); reject(e); }
      );
    });
    let resolveInnerStarted;
    const innerStarted = new Promise((r) => { resolveInnerStarted = r; });
    const vmUploadOpen = makeVm31({
      initInlineScripts: false,
      preLoadHook: `
        class EvTgt {
          constructor() { this._l = new Map(); }
          addEventListener(t, f) { const a = this._l.get(t) || []; a.push(f); this._l.set(t, a); }
          dispatchEvent(ev) {
            const p = this["on" + ev.type];
            if (p) p.call(this, ev);
            for (const fn of (this._l.get(ev.type) || [])) fn.call(this, ev);
          }
        }
        globalThis.ProgressEvent = class ProgressEvent extends Event { constructor(t) { super(t); } };
        globalThis.XMLHttpRequest = class XMLHttpRequest extends EvTgt {
          constructor() { super(); this.upload = new EvTgt(); this._rs = 0; this.status = 0; this.timeout = 0; this._url = ""; this._sent = false; }
          get readyState() { return this._rs; }
          get responseURL() { return this._url; }
          getResponseHeader() { return null; }
          getAllResponseHeaders() { return ""; }
          open(m, u) { this._m = m; this._url = u; this._rs = 1; this._sent = false; }
          setRequestHeader() {}
          abort() {
            const active = this._sent && this._rs > 0 && this._rs < 4;
            this._sent = false;
            this._rs = 0;
            if (active) {
              if (typeof globalThis.__onInnerUploadAbort === "function") globalThis.__onInnerUploadAbort(this);
              this.upload.dispatchEvent(new ProgressEvent("abort"));
              this.upload.dispatchEvent(new ProgressEvent("loadend"));
            }
          }
          send() {
            this._sent = true;
            if (globalThis.__onInnerUploadSend) globalThis.__onInnerUploadSend(this);
          }
        };
      `,
    });
    let innerCalls = 0;
    let firstInner = null;
    let firstInnerAborted = false;
    const firstInnerUpEvents = [];
    let resolveSecondInner;
    const secondInner = new Promise((r) => { resolveSecondInner = r; });
    vmUploadOpen.ctx.__onInnerUploadSend = (xhrInst) => {
      innerCalls++;
      if (innerCalls === 1) {
        firstInner = xhrInst;
        xhrInst.upload.addEventListener("abort", () => firstInnerUpEvents.push("abort"));
        xhrInst.upload.addEventListener("loadend", () => firstInnerUpEvents.push("loadend"));
        resolveInnerStarted();
      } else if (innerCalls === 2) {
        resolveSecondInner();
      }
    };
    vmUploadOpen.ctx.__onInnerUploadAbort = (xhrInst) => {
      if (xhrInst === firstInner) firstInnerAborted = true;
    };
    const upEvents = [];
    const xUp = new vmUploadOpen.ctx.XMLHttpRequest();
    xUp.upload.addEventListener("abort", () => upEvents.push("abort"));
    xUp.upload.addEventListener("loadend", () => upEvents.push("loadend"));
    xUp.open("POST", "/api/upload-1");
    xUp.send("payload-bytes");
    await waitBoundedUp(innerStarted, 2000, "Pass-12 #3 first inner upload send");
    xUp.open("POST", "/api/upload-2");
    assert.equal(firstInnerAborted, true, "Pass-16 #9: open() during in-flight upload MUST actively abort the first inner XHR");
    assert.deepEqual(firstInnerUpEvents, ["abort", "loadend"], "Pass-16 #9: Aborted first inner upload MUST emit abort and loadend internally");
    assert.deepEqual(upEvents, [], `Pass-12 #3: open() during in-flight upload MUST suppress inner upload abort/loadend events (got ${JSON.stringify(upEvents)})`);
    xUp.send("payload-2");
    await waitBoundedUp(secondInner, 2000, "Pass-12 #3 second inner upload send");
    assert.equal(innerCalls, 2, "Pass-12 #3: Queue MUST be released when open() aborts the prior in-flight upload");
  }
  });

  await t.test("DOM append/replaceChildren, CSP & response-clone guards", async () => {
  // Pass-13 #5: Verified app script inserting inline-handler button via Element.prototype.append() preserves ce=0,
  // while unverified Console (<anonymous>) Element.prototype.append() still latches ce=1.
  {
    const appendByUrl = new Map();
    const vmElAppend = makeVm31({
      initInlineScripts: true,
      rtEntries: [{ name: "https://app.example/spa.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 1200 }],
      onFetch: (u, init) => { appendByUrl.set(new URL(String(u), "https://app.example").pathname, init.headers.get("X-PS-Ctx") || ""); },
    });
    vmElAppend.docInst.body.isConnected = true;
    await vm.runInContext(`
      Promise.resolve().then(() => {
        function mountWithAppend() {
          const b = new Element("BUTTON", { onclick: "submitOrder()" });
          document.body.append("Ready:", b);
        }
        mountWithAppend();
      });
    `, vmElAppend.ctx, { filename: "https://app.example/spa.js" });
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/after-el-append-ok", { method: "POST" }));`, vmElAppend.ctx, { filename: "https://app.example/home" });
    assert.ok((appendByUrl.get("/api/after-el-append-ok") || "").includes("ce=0"), `Pass-13 #5: Verified Element.append() MUST preserve ce=0 (got ${appendByUrl.get("/api/after-el-append-ok")})`);

    await vm.runInContext(`
      Promise.resolve().then(() => {
        const evil = new Element("BUTTON", { onclick: "pwn()" });
        document.body.append(evil);
      });
    `, vmElAppend.ctx, { filename: "<anonymous>" });
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/after-el-append-bad", { method: "POST" }));`, vmElAppend.ctx, { filename: "https://app.example/home" });
    assert.ok((appendByUrl.get("/api/after-el-append-bad") || "").includes("ce=1"), `Pass-13 #5: Unverified Console Element.append() MUST still latch ce=1 (got ${appendByUrl.get("/api/after-el-append-bad")})`);
  }

  // Pass-13 #6: Post-load Sentry BrowserApiErrors wrappers on setTimeout + EventTarget.prototype.addEventListener
  // MUST NOT break ProxySnare.ready() / guardHash() (while pre-load hooks still fail closed!).
  {
    const vmSentryPost = makeVm31({ initInlineScripts: false });
    // Simulate Sentry BrowserApiErrors initializing AFTER guard load, BEFORE ProxySnare.ready()
    vm.runInContext(`
      const origSt = window.setTimeout;
      window.setTimeout = function sentrySetTimeout(fn, ms) { return origSt.call(this, fn, ms); };
      const origCt = window.clearTimeout;
      window.clearTimeout = function sentryClearTimeout(id) { return origCt.call(this, id); };
      const origAel = EventTarget.prototype.addEventListener;
      EventTarget.prototype.addEventListener = function sentryAel(t, fn, o) { return origAel.call(this, t, fn, o); };
    `, vmSentryPost.ctx);
    assert.notEqual(vmSentryPost.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", "Pass-13 #6: Post-load Sentry setTimeout + addEventListener wrappers MUST NOT trigger TAMPERED_GUARD");
    const readyOk = await vmSentryPost.ctx.ProxySnare.ready();
    assert.equal(readyOk, true, "Pass-13 #6: ProxySnare.ready() MUST succeed cleanly with post-load Sentry monitoring wrappers");

    // Pre-load setTimeout hook MUST still fail closed as TAMPERED_GUARD!
    const vmPreSt = makeVm31({
      initInlineScripts: false,
      preLoadHook: `const _st = window.setTimeout; window.setTimeout = function hookedSt(fn, ms) { return _st.call(this, fn, ms); };`,
    });
    assert.equal(vmPreSt.ctx.ProxySnare.guardHash(), "TAMPERED_GUARD", "Pass-13 #6: Pre-load non-native setTimeout hook MUST STILL fail closed as TAMPERED_GUARD");
  }

  // Pass-14 #5: Already-blocked local 403 with valid HMAC burns nonce in extStore WITHOUT awaiting stalled store claim
  {
    let releaseBurn;
    let burnStarted;
    const burnGate = new Promise((r) => { releaseBurn = r; });
    const burnStartedP = new Promise((r) => { burnStarted = r; });
    const burnedKeys = new Set();
    const slowStore = {
      supportsAbortSignal: true,
      async get(k) { return burnedKeys.has(k) ? 1 : null; },
      async set(k) { burnedKeys.add(k); },
      async setIfNotExists(k) {
        if (String(k).startsWith("ps:nonce:")) {
          burnStarted();
          await burnGate;
          burnedKeys.add(k);
          return true;
        }
        return true;
      },
    };
    const mwFast403 = createProxySnareMiddleware({
      mode: "strict",
      secret: "pass14-fast-403-burn-32byte-key!",
      protectedPaths: ["/api"],
      store: slowStore,
    });
    const sess = mwFast403.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    const ts = String(Date.now());
    const nonceBurn = "blocked_fast_burn_nonce_1";
    const ctxVal = "ce=1;cdp=0;ug=0;ga=0;ik=0";
    const prf = mwFast403.engine.signRequest({ sessionKeyHex: sess.sessionKeyHex, method: "POST", pathWithQuery: "/api/pay", body: "{}", seq: 1, ts, nonce: nonceBurn, canary: sess.canary, ctx: ctxVal });
    const req = {
      method: "POST", url: "/api/pay", socket: { remoteAddress: "127.0.0.1" },
      headers: {
        "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
        "content-type": "application/json", "x-ps-session": sess.sessionId, "x-ps-seq": "1",
        "x-ps-ts": ts, "x-ps-nonce": nonceBurn, "x-ps-canary": sess.canary, "x-ps-proof": prf, "x-ps-ctx": ctxVal,
      },
      _body: true, body: {}, rawBody: Buffer.from("{}"),
    };
    const res = { status: 0, headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead(c) { this.status = c; }, end() {} };
    try {
      // Pass-17 #2: Score-blocked valid-HMAC request MUST await durable cross-worker nonce burn BEFORE completing 403!
      let settled403 = false;
      const p403 = mwFast403(req, res, () => { throw new Error("blocked request must not call next"); }).then((v) => {
        settled403 = true;
        return v;
      });
      await Promise.race([
        burnStartedP,
        new Promise((_, rej) => setTimeout(() => rej(new Error("Pass-17 #2: shared nonce burn was never started!")), 1000)),
      ]);
      await new Promise((r) => setTimeout(r, 25));
      assert.equal(settled403, false, "Pass-17 #2: Local 403 MUST NOT complete before shared nonce burn commits!");
      assert.equal(res.status, 0, "Pass-17 #2: Response status MUST NOT be sent before durable nonce burn commits");
      releaseBurn();
      await Promise.race([
        p403,
        new Promise((_, rej) => setTimeout(() => rej(new Error("Pass-17 #2: blocked 403 stalled after burn committed")), 1000)),
      ]);
      assert.equal(res.status, 403, "Pass-17 #2: Score-blocked valid-HMAC request MUST return 403 once shared burn commits");
      assert.equal(burnedKeys.has(`ps:nonce:${sess.sessionId}:${nonceBurn}`), true, "Pass-17 #2: Shared store MUST have committed burned nonce before 403");

      // Pass-17 #2: If shared nonce burn rejects on a score-blocked valid-HMAC request, error MUST propagate fail-closed via next(err)!
      const mwFailBurn = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass17-blocked-burn-failclosed32",
        protectedPaths: ["/api"],
        store: {
          supportsAbortSignal: true,
          async get() { return null; },
          async set() {},
          async setIfNotExists() { throw new Error("shared nonce burn store offline"); },
        },
      });
      const sessFail = mwFailBurn.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const tsFail = String(Date.now());
      const nonceFail = "blocked_burn_err_nonce_2";
      const prfFail = mwFailBurn.engine.signRequest({ sessionKeyHex: sessFail.sessionKeyHex, method: "POST", pathWithQuery: "/api/pay", body: "{}", seq: 1, ts: tsFail, nonce: nonceFail, canary: sessFail.canary, ctx: ctxVal });
      const reqFail = {
        method: "POST", url: "/api/pay", socket: { remoteAddress: "127.0.0.1" },
        headers: {
          "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
          "content-type": "application/json", "x-ps-session": sessFail.sessionId, "x-ps-seq": "1",
          "x-ps-ts": tsFail, "x-ps-nonce": nonceFail, "x-ps-canary": sessFail.canary, "x-ps-proof": prfFail, "x-ps-ctx": ctxVal,
        },
        _body: true, body: {}, rawBody: Buffer.from("{}"),
      };
      const resFail = { status: 0, headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead(c) { this.status = c; }, end() {} };
      let failBurnErr = null;
      await mwFailBurn(reqFail, resFail, (err) => { failBurnErr = err; });
      assert.match(String(failBurnErr && failBurnErr.message), /shared nonce burn store offline/, "Pass-17 #2: Rejected shared burn MUST propagate fail-closed to next(err)");
      assert.equal(resFail.status, 0, "Pass-17 #2: Failed shared burn MUST NOT silently complete 403");
    } finally {
      releaseBurn();
    }
  }

  // Pass-14 #6: ShadowRoot.prototype.innerHTML inert <script> MUST NOT revoke document trust (ce=0),
  // while separately inserted executable <script> in shadow root MUST still revoke trust (ce=1).
  {
    const srByUrl = new Map();
    const vmSr = makeVm31({
      initInlineScripts: true,
      rtEntries: [{ name: "https://app.example/spa.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 1200 }],
      onFetch: (u, init) => { srByUrl.set(new URL(String(u), "https://app.example").pathname, init.headers.get("X-PS-Ctx") || ""); },
    });
    const host = new vmSr.Element("DIV", {});
    host.isConnected = true;
    vmSr.docInst.body.appendChild(host);
    vmSr.moInstances[0].takeRecords();
    vmSr.ctx.__srHost = host;
    await vm.runInContext(`
      Promise.resolve().then(() => {
        const sr = globalThis.__srHost.attachShadow({ mode: "open" });
        globalThis.__sr = sr;
        sr.innerHTML = "<script>window.__inertSr = 1;</script><span>ok</span>";
      });
    `, vmSr.ctx, { filename: "https://app.example/spa.js" });
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/sr-inert-ok", { method: "POST" }));`, vmSr.ctx, { filename: "https://app.example/home" });
    assert.ok((srByUrl.get("/api/sr-inert-ok") || "").includes("ce=0"), `Pass-14 #6: Inert <script> via shadowRoot.innerHTML MUST keep ce=0 (got ${srByUrl.get("/api/sr-inert-ok")})`);

    // Separately inserted executable <script> in shadow root MUST revoke document trust (ce=1)!
    await vm.runInContext(`
      Promise.resolve().then(() => {
        const execSc = new Element("SCRIPT", {});
        execSc.textContent = "window.__evilSr = 1;";
        globalThis.__sr.appendChild(execSc);
      });
    `, vmSr.ctx, { filename: "<anonymous>" });
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/sr-exec-bad", { method: "POST" }));`, vmSr.ctx, { filename: "https://app.example/home" });
    assert.ok((srByUrl.get("/api/sr-exec-bad") || "").includes("ce=1"), `Pass-14 #6: Separately inserted executable <script> in shadow root MUST latch ce=1 (got ${srByUrl.get("/api/sr-exec-bad")})`);
  }

  // Pass-14 #7 & Pass-15 #3/#7: Protected XHR timeout full native sequence (DONE -> readystatechange -> timeout -> loadend):
  // Pass-14 #7 / Pass-15 #3 & #7 / Pass-16 #4:
  // (a) abort() inside ontimeout still emits exactly one outer loadend;
  // (b) abort() inside DONE readystatechange keeps native timeout + loadend sequence;
  // (c) open() inside DONE readystatechange invalidates opId and suppresses stale timeout + loadend.
  {
    const runTmoSeq = async (mode) => {
      let resolveInnerTmo;
      const innerTmoStarted = new Promise((r) => { resolveInnerTmo = r; });
      const vmTmoAbort = makeVm31({
        initInlineScripts: false,
        preLoadHook: `
          class EvTgtT {
            constructor() { this._l = new Map(); }
            addEventListener(t, fn) { const a = this._l.get(t) || []; a.push(fn); this._l.set(t, a); }
            dispatchEvent(ev) {
              const p = this["on" + ev.type]; if (typeof p === "function") p.call(this, ev);
              for (const fn of (this._l.get(ev.type) || []).slice()) fn.call(this, ev);
              return true;
            }
          }
          class ProgressEvent { constructor(t) { this.type = t; } }
          class XMLHttpRequest extends EvTgtT {
            constructor() { super(); this._rs = 0; this.status = 0; this.responseType = ""; this.timeout = 0; this.withCredentials = false; this.upload = new EvTgtT(); }
            get readyState() { return this._rs; }
            set readyState(v) { this._rs = v; }
            open(m, u, a = true) {
              const was = this._rs;
              this._m = m; this._u = u; this._a = a; this._rs = 1;
              if (was !== 1) this.dispatchEvent(new Event("readystatechange"));
            }
            setRequestHeader() {}
            abort() { if (this._rs !== 1) this._rs = 0; }
            getResponseHeader() { return null; }
            getAllResponseHeaders() { return ""; }
            send() {
              globalThis.__lastInnerTmoXhr = this;
              if (typeof globalThis.__onInnerTmoStart === "function") globalThis.__onInnerTmoStart();
            }
          }
          globalThis.ProgressEvent = ProgressEvent;
          globalThis.XMLHttpRequest = XMLHttpRequest;
        `,
      });
      vmTmoAbort.ctx.__onInnerTmoStart = () => resolveInnerTmo();
      const x = new vmTmoAbort.ctx.XMLHttpRequest();
      const evs = [];
      x.onreadystatechange = () => {
        evs.push("rs:" + x.readyState);
        if (x.readyState === 4) {
          if (mode === "abort-in-rs4") x.abort();
          else if (mode === "open-in-rs4") x.open("GET", "/api/reopened");
        }
      };
      x.ontimeout = () => {
        evs.push("timeout");
        if (mode === "abort-in-tmo") x.abort();
      };
      x.onloadend = () => { evs.push("loadend"); };
      x.open("POST", "/api/tmo-abort");
      evs.length = 0;
      x.send("{}");
      await Promise.race([
        innerTmoStarted,
        new Promise((_, rej) => setTimeout(() => rej(new Error("Pass-15 #7: inner XHR never started")), 2000)),
      ]);
      const inner = vmTmoAbort.ctx.__lastInnerTmoXhr;
      inner.readyState = 4;
      inner.dispatchEvent(new vmTmoAbort.ctx.Event("readystatechange"));
      inner.dispatchEvent(new vmTmoAbort.ctx.ProgressEvent("timeout"));
      inner.dispatchEvent(new vmTmoAbort.ctx.ProgressEvent("loadend"));
      return evs;
    };
    const evsAbortInTmo = await runTmoSeq("abort-in-tmo");
    assert.deepEqual(
      evsAbortInTmo,
      ["rs:4", "timeout", "loadend"],
      `Pass-14 #7 & Pass-15 #7: abort() inside ontimeout during native DONE->rs->timeout->loadend MUST emit exactly one loadend (got ${JSON.stringify(evsAbortInTmo)})`
    );
    const evsAbortInRs4 = await runTmoSeq("abort-in-rs4");
    assert.deepEqual(
      evsAbortInRs4,
      ["rs:4", "timeout", "loadend"],
      `Pass-16 #4: abort() inside DONE readystatechange MUST preserve native timeout & loadend sequence (got ${JSON.stringify(evsAbortInRs4)})`
    );
    const evsOpenInRs4 = await runTmoSeq("open-in-rs4");
    assert.deepEqual(
      evsOpenInRs4,
      ["rs:4", "rs:1"],
      `Pass-16 #4: open() inside DONE readystatechange MUST invalidate opId, emit OPENED rs:1, and suppress stale timeout & loadend (got ${JSON.stringify(evsOpenInRs4)})`
    );
  }

  // Pass-15 #1: Approved innerHTML write synchronously invoking custom element connectedCallback -> fetch MUST keep ce=0
  // (on BOTH V8 CallSite and Gecko/WebKit string stack classifiers), while unverified console innerHTML still flags ce=1.
  for (const [label, geckoStack] of [["v8-callsite", false], ["gecko-string", true]]) {
    let cbFetchCtx = "";
    let unverifiedCbCtx = "";
    const vmCeHtml = makeVm31({
      initInlineScripts: true,
      rtEntries: [{ name: "https://app.example/spa.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 1200 }],
      onFetch: (u, init) => {
        const p = new URL(String(u), "https://app.example").pathname;
        if (p === "/api/ce-connected-ok") cbFetchCtx = init.headers.get("X-PS-Ctx") || "";
        if (p === "/api/ce-connected-bad") unverifiedCbCtx = init.headers.get("X-PS-Ctx") || "";
      },
      preLoadFilename: "https://app.example/spa.js",
      guardFilename: "https://app.example/__proxysnare/guard.js",
      geckoStack,
      preLoadHook: `
        const origHtmlDesc = Object.getOwnPropertyDescriptor(Element.prototype, "innerHTML");
        Object.defineProperty(Element.prototype, "innerHTML", {
          configurable: true,
          enumerable: true,
          get() { return origHtmlDesc.get.call(this); },
          set(v) {
            origHtmlDesc.set.call(this, v);
            if (typeof globalThis.__onCustomElConnected === "function") globalThis.__onCustomElConnected(String(v));
          },
        });
      `,
    });
    await vm.runInContext(`
      globalThis.__onCustomElConnected = function connectedCallback(html) {
        if (html.includes("good-widget")) {
          globalThis.__lastCeFetch = window.fetch("/api/ce-connected-ok", { method: "POST", body: "{}" });
        } else if (html.includes("bad-widget")) {
          globalThis.__lastCeFetch = window.fetch("/api/ce-connected-bad", { method: "POST", body: "{}" });
        }
      };
      function mountGoodWidget() {
        document.body.innerHTML = '<button onclick="save()">good-widget</button>';
      }
      globalThis.__mountGoodWidget = mountGoodWidget;
    `, vmCeHtml.ctx, { filename: "https://app.example/spa.js" });
    await vm.runInContext(`Promise.resolve().then(() => { globalThis.__mountGoodWidget(); return globalThis.__lastCeFetch; });`, vmCeHtml.ctx, { filename: "https://app.example/spa.js" });
    assert.ok(cbFetchCtx.includes("ce=0"), `Pass-15 #1 (${label}): Fetch inside verified innerHTML connectedCallback MUST stay ce=0 (got ${cbFetchCtx})`);

    await vm.runInContext(`Promise.resolve().then(() => { document.body.innerHTML = '<button onclick="save()">bad-widget</button>'; return globalThis.__lastCeFetch; });`, vmCeHtml.ctx, { filename: "<anonymous>" });
    assert.ok(unverifiedCbCtx.includes("ce=1"), `Pass-15 #1 (${label}): Fetch inside unverified console innerHTML MUST stay ce=1 (got ${unverifiedCbCtx})`);
  }

  // Pass-15 #2: Middleware MUST persist the advanced session snapshot captured for request A's canary
  // even if a concurrent duplicate reloads the old snapshot from extStore while A awaits its nonce claim.
  {
    const storeMap = new Map();
    let releaseA;
    let aClaimStarted;
    const gateA = new Promise((r) => { releaseA = r; });
    const aClaimStartedP = new Promise((r) => { aClaimStarted = r; });
    let holdFirstClaim = true;
    const raceStore = {
      supportsAbortSignal: true,
      async get(k) {
        const v = storeMap.get(k);
        return v ? structuredClone(v) : null;
      },
      async set(k, v) { storeMap.set(k, structuredClone(v)); },
      async setIfNotExists(k, v) {
        if (String(k).startsWith("ps:nonce:") && holdFirstClaim) {
          holdFirstClaim = false;
          aClaimStarted();
          await gateA;
        }
        if (storeMap.has(k)) return false;
        storeMap.set(k, v);
        return true;
      },
    };
    const mwSnap = createProxySnareMiddleware({
      mode: "strict",
      secret: "pass15-canary-snapshot-race-32b!",
      protectedPaths: ["/api"],
      store: raceStore,
    });
    const sess = mwSnap.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    const initialSnap = mwSnap.engine.exportSessionRecord(sess.sessionId);
    await raceStore.set(`ps:sess:${sess.sessionId}`, initialSnap);

    const makeReq = (seq, nonce, canary) => {
      const ts = String(Date.now());
      const ctxVal = "ce=0;cdp=0;ug=0;ga=0;ik=0";
      const prf = mwSnap.engine.signRequest({
        sessionKeyHex: sess.sessionKeyHex,
        method: "POST",
        pathWithQuery: "/api/order",
        body: "{}",
        seq,
        ts,
        nonce,
        canary,
        ctx: ctxVal,
      });
      return {
        method: "POST",
        url: "/api/order",
        socket: { remoteAddress: "127.0.0.1" },
        headers: {
          "user-agent": CHROME_UA,
          "sec-fetch-site": "same-origin",
          "sec-fetch-mode": "cors",
          "content-type": "application/json",
          "x-ps-session": sess.sessionId,
          "x-ps-seq": String(seq),
          "x-ps-ts": ts,
          "x-ps-nonce": nonce,
          "x-ps-canary": canary,
          "x-ps-proof": prf,
          "x-ps-ctx": ctxVal,
        },
        _body: true,
        body: {},
        rawBody: Buffer.from("{}"),
      };
    };
    const makeRes = () => ({
      status: 200,
      headersSent: false,
      hdrs: {},
      setHeader(k, v) { this.hdrs[k.toLowerCase()] = v; },
      getHeader(k) { return this.hdrs[k.toLowerCase()] || ""; },
      writeHead(c) { this.status = c; },
      end() {},
    });

    const waitBoundedSnap = (promise, ms, label) => new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error(label)), ms);
      promise.then((v) => { clearTimeout(t); resolve(v); }, (e) => { clearTimeout(t); reject(e); });
    });
    const reqA = makeReq(1, "nonce_snap_race_A1", sess.canary);
    const resA = makeRes();
    let nextACount = 0;
    let errA;
    const pA = mwSnap(reqA, resA, (e) => { if (e) errA = e; else nextACount += 1; });
    try {
      await waitBoundedSnap(
        Promise.race([
          aClaimStartedP.then(() => "entered"),
          pA.then(
            () => { throw new Error("Pass-16 #6: reqA settled before entering setIfNotExists()"); },
            (e) => { throw new Error(`Pass-16 #6: reqA rejected before entering setIfNotExists(): ${e.message}`); }
          ),
        ]),
        2000,
        "Pass-16 #6: Timed out waiting for reqA to enter setIfNotExists()"
      );
      // While A is suspended awaiting claim.promise, duplicate reqB arrives, reloads OLD initialSnap (lastSeq=0, old canary)
      // from raceStore, hits REPEATER_NONCE_REPLAYED, and awaits A's shared claim before completing 403 (Pass-18 #2).
      const reqB = makeReq(1, "nonce_snap_race_A1", sess.canary);
      const resB = makeRes();
      let nextB = false;
      let errB;
      let bSettled = false;
      const pB = mwSnap(reqB, resB, (err) => { errB = err; if (!err) nextB = true; }).then((v) => { bSettled = true; return v; });
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(bSettled, false, "Pass-18 #2: Duplicate reqB MUST await in-flight shared nonce claim before completing 403");

      releaseA();
      await waitBoundedSnap(Promise.all([pA, pB]), 2000, "Pass-16 #6: reqA/reqB failed to settle after gate release");
      assert.equal(errB, undefined);
      assert.equal(nextB, false, "Pass-15 #2: Duplicate reqB MUST be rejected");
      assert.equal(resB.status, 403);
      assert.equal(errA, undefined, "Pass-25 #4: Original reqA MUST NOT invoke next(err)");
      assert.equal(nextACount, 1, "Pass-15 #2 / Pass-25 #4: Original reqA MUST dispatch normally exactly once");
      const nextCanaryA = resA.hdrs["x-ps-next-canary"];
      assert.ok(nextCanaryA && nextCanaryA !== sess.canary, "Pass-15 #2: reqA MUST issue rotated canary");
      const storedAfterA = await raceStore.get(`ps:sess:${sess.sessionId}`);
      assert.equal(storedAfterA.canary, nextCanaryA, "Pass-15 #2: extStore MUST persist reqA's rotated canary (not stale snapshot clobbered by duplicate reqB)");
      assert.equal(storedAfterA.lastSeq, 1);

      // Subsequent request C using reqA's nextCanaryA MUST succeed without callback error (Pass-18 #4)!
      const reqC = makeReq(2, "nonce_snap_race_C2", nextCanaryA);
      const resC = makeRes();
      let nextC = false;
      let errC;
      await mwSnap(reqC, resC, (err) => { errC = err; if (!err) nextC = true; });
      assert.equal(errC, undefined, `Pass-18 #4: Follow-up request C MUST NOT invoke next(err) (got ${errC})`);
      assert.equal(nextC, true, `Pass-15 #2: Follow-up request C using nextCanaryA MUST succeed (reasons=${JSON.stringify(reqC.proxySnare?.reasons)})`);
      assert.equal(resC.status, 200);
    } finally {
      releaseA();
      await pA.catch(() => {});
    }
  }

  // Pass-16 #1: Local nonce replay MUST force blocking in enforcing modes independently of score threshold (e.g. threshold=30 where replay scores 26),
  // without waiting for async repair, while monitor mode stays non-blocking.
  {
    const waitB = (p, ms, lbl) => new Promise((res, rej) => {
      const t = setTimeout(() => rej(new Error(lbl)), ms);
      p.then((v) => { clearTimeout(t); res(v); }, (e) => { clearTimeout(t); rej(e); });
    });
    for (const mode of ["strict", "monitor"]) {
      const sMap = new Map();
      let releaseRepair;
      const repairGate = new Promise((r) => { releaseRepair = r; });
      let repairEntered = 0;
      const thrStore = {
        supportsAbortSignal: true,
        async get(k) { const v = sMap.get(k); return v ? structuredClone(v) : null; },
        async set(k, v) { sMap.set(k, structuredClone(v)); },
        async setIfNotExists(k, v) {
          if (String(k).startsWith("ps:nonce:") && sMap.has("fail-once")) {
            sMap.delete("fail-once");
            throw new Error("initial shared claim failed");
          }
          if (String(k).startsWith("ps:nonce:") && sMap.has("block-repair")) {
            repairEntered += 1;
            await repairGate;
          }
          if (sMap.has(k)) return false;
          sMap.set(k, v);
          return true;
        },
      };
      const detected = [];
      const mwThr = createProxySnareMiddleware({
        mode,
        threshold: 30,
        secret: "pass16-threshold-30-replay-32b!!",
        protectedPaths: ["/api"],
        store: thrStore,
        onDetect: (ev) => detected.push({ blocked: ev.blocked, score: ev.score }),
      });
      const s = mwThr.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const ts = String(Date.now());
      const nonce = `thr30_${mode}_123456`;
      const ctxVal = "ce=0;cdp=0;ug=0;ga=0;ik=0";
      const prf = mwThr.engine.signRequest({
        sessionKeyHex: s.sessionKeyHex,
        method: "POST",
        pathWithQuery: "/api/charge",
        body: "{}",
        seq: 1,
        ts,
        nonce,
        canary: s.canary,
        ctx: ctxVal,
      });
      const mkReq = () => ({
        method: "POST",
        url: "/api/charge",
        socket: { remoteAddress: "127.0.0.1" },
        headers: {
          "user-agent": CHROME_UA,
          "sec-fetch-site": "same-origin",
          "sec-fetch-mode": "cors",
          "content-type": "application/json",
          "x-ps-session": s.sessionId,
          "x-ps-seq": "1",
          "x-ps-ts": ts,
          "x-ps-nonce": nonce,
          "x-ps-canary": s.canary,
          "x-ps-proof": prf,
          "x-ps-ctx": ctxVal,
        },
        _body: true,
        body: {},
        rawBody: Buffer.from("{}"),
      });
      const mkRes = () => ({ status: 200, headersSent: false, hdrs: {}, setHeader(k, v) { this.hdrs[k.toLowerCase()] = v; }, getHeader(k) { return this.hdrs[k.toLowerCase()] || ""; }, writeHead(c) { this.status = c; }, end() {} });
      try {
        // First request burns local nonce & fails shared claim (so replay hits localNonceAlreadyReplayed with unconfirmed shared nonce -> triggers async repair)
        sMap.set("fail-once", true);
        let firstErr = null;
        await mwThr(mkReq(), mkRes(), (e) => { firstErr = e; });
        if (mode === "strict") {
          assert.match(String(firstErr && firstErr.message), /initial shared claim failed/);
        } else {
          assert.equal(firstErr, undefined, "Monitor mode MUST NOT fail-closed on initial shared nonce claim error");
        }

        sMap.set("block-repair", true);
        const rReplay = mkReq();
        const resReplay = mkRes();
        let replayNext = 0;
        let replayErr;
        let replaySettled = false;
        const pReplay = mwThr(rReplay, resReplay, (e) => { replayErr = e; if (!e) replayNext += 1; }).then((v) => { replaySettled = true; return v; });
        await new Promise((r) => setTimeout(r, 20));
        assert.equal(repairEntered, 1, `Pass-16 #1 (${mode}): replay MUST schedule durable repair`);
        assert.equal(replaySettled, false, `Pass-18 #2 (${mode}): replay MUST await durable repair confirmation before completing rejection`);
        releaseRepair();
        await waitB(pReplay, 500, `Pass-18 #2 (${mode}): replay stalled after repairGate release`);
        assert.equal(replayErr, undefined);
        assert.ok(rReplay.proxySnare.score < 30, `Pass-16 #1 (${mode}): expected score < 30 (got ${rReplay.proxySnare.score})`);
        if (mode === "strict") {
          assert.equal(resReplay.status, 403, "Pass-16 #1: Enforcing mode MUST block local nonce replay with 403 even when score < threshold");
          assert.equal(replayNext, 0, "Pass-16 #1: Enforcing mode MUST NOT dispatch next() on local nonce replay");
          assert.equal(rReplay.proxySnare.blocked, true);
          assert.equal(rReplay.proxySnare.ok, false);
          assert.ok(detected.some((d) => d.blocked === true), "Pass-16 #1: onDetect MUST observe blocked=true on threshold-override local replay");
        } else {
          assert.equal(resReplay.status, 200, "Pass-16 #1: Monitor mode MUST remain non-blocking on local nonce replay");
          assert.equal(replayNext, 1, "Pass-16 #1: Monitor mode MUST still dispatch next()");
          assert.equal(rReplay.proxySnare.blocked, false);
        }
      } finally {
        releaseRepair();
      }
    }
  }

  // Pass-16 #2: Overlapping newer valid request MUST NOT be rolled back in extStore when an earlier request's deferred nonce claim resolves afterwards.
  {
    const waitB = (p, ms, lbl) => new Promise((res, rej) => {
      const t = setTimeout(() => rej(new Error(lbl)), ms);
      p.then((v) => { clearTimeout(t); res(v); }, (e) => { clearTimeout(t); rej(e); });
    });
    const storeMap = new Map();
    const setTtls = [];
    let releaseClaimA;
    let enteredClaimA;
    const gateClaimA = new Promise((r) => { releaseClaimA = r; });
    const enteredClaimAP = new Promise((r) => { enteredClaimA = r; });
    const deferredStore = {
      supportsAbortSignal: true,
      async get(k) { const v = storeMap.get(k); return v ? structuredClone(v) : null; },
      async set(k, v, ttl) {
        if (String(k).startsWith("ps:sess:")) setTtls.push({ lastSeq: v.lastSeq, ttl });
        storeMap.set(k, structuredClone(v));
      },
      async setIfNotExists(k, v) {
        if (String(k).endsWith(":nonce_overlap_A1")) {
          enteredClaimA();
          await gateClaimA;
        }
        if (storeMap.has(k)) return false;
        storeMap.set(k, v);
        return true;
      },
    };
    const mwOverlap = createProxySnareMiddleware({
      mode: "strict",
      secret: "pass16-overlap-no-rollback-32b!!",
      protectedPaths: ["/api"],
      store: deferredStore,
    });
    const s = mwOverlap.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    await deferredStore.set(`ps:sess:${s.sessionId}`, mwOverlap.engine.exportSessionRecord(s.sessionId), 60_000);
    const mkSignedReq = (seq, nonce, canary) => {
      const ts = String(Date.now());
      const ctxVal = "ce=0;cdp=0;ug=0;ga=0;ik=0";
      const prf = mwOverlap.engine.signRequest({
        sessionKeyHex: s.sessionKeyHex,
        method: "POST",
        pathWithQuery: "/api/step",
        body: "{}",
        seq,
        ts,
        nonce,
        canary,
        ctx: ctxVal,
      });
      return {
        method: "POST",
        url: "/api/step",
        socket: { remoteAddress: "127.0.0.1" },
        headers: {
          "user-agent": CHROME_UA,
          "sec-fetch-site": "same-origin",
          "sec-fetch-mode": "cors",
          "content-type": "application/json",
          "x-ps-session": s.sessionId,
          "x-ps-seq": String(seq),
          "x-ps-ts": ts,
          "x-ps-nonce": nonce,
          "x-ps-canary": canary,
          "x-ps-proof": prf,
          "x-ps-ctx": ctxVal,
        },
        _body: true,
        body: {},
        rawBody: Buffer.from("{}"),
      };
    };
    const mkRes = () => ({ status: 200, headersSent: false, hdrs: {}, setHeader(k, v) { this.hdrs[k.toLowerCase()] = v; }, getHeader(k) { return this.hdrs[k.toLowerCase()] || ""; }, writeHead(c) { this.status = c; }, end() {} });

    const resA = mkRes();
    let nextA = false;
    let errA;
    const pA = mwOverlap(mkSignedReq(1, "nonce_overlap_A1", s.canary), resA, (err) => { errA = err; if (!err) nextA = true; });
    try {
      await waitB(
        Promise.race([
          enteredClaimAP.then(() => "entered"),
          pA.then(() => { throw new Error("Pass-16 #2: reqA settled before claim"); }),
        ]),
        2000,
        "Pass-16 #2: reqA never entered deferred nonce claim"
      );
      // While reqA (seq=1, canary=C0) is suspended awaiting its deferred nonce claim, overlapping reqB (seq=2, canary=C0)
      // reloads C0 from deferredStore, advances session to lastSeq=2 with canary C2, and finishes persisting to deferredStore BEFORE reqA resumes.
      const resB = mkRes();
      let nextB = false;
      let errB;
      await waitB(
        mwOverlap(mkSignedReq(2, "nonce_overlap_B2", s.canary), resB, (err) => { errB = err; if (!err) nextB = true; }),
        2000,
        "Pass-16 #2: newer reqB stalled"
      );
      assert.equal(errB, undefined, `Pass-17 #1: reqB callback MUST NOT receive an error (got ${errB})`);
      assert.equal(nextB, true, "Pass-16 #2: Newer reqB MUST succeed and persist lastSeq=2 before reqA resumes");
      const canaryAfterB = resB.hdrs["x-ps-next-canary"];
      assert.ok(canaryAfterB && canaryAfterB !== s.canary);
      const storedAfterB = await deferredStore.get(`ps:sess:${s.sessionId}`);
      assert.equal(storedAfterB.lastSeq, 2);

      // Now release reqA's deferred claim: under Pass-19 #7 (atomic predecessor verification), reqA proved (seq=0, C0)
      // which was superseded by reqB's committed (seq=2, C2) -> reqA MUST be rejected (403, no canary ack, no dispatch)
      // and MUST NOT roll back extStore from lastSeq=2 to 1!
      releaseClaimA();
      await waitB(pA, 2000, "Pass-16 #2: reqA failed to finish after release");
      assert.equal(errA, undefined, `Pass-17 #1: reqA callback MUST NOT receive an error (got ${errA})`);
      assert.equal(nextA, false, "Pass-19 #7: Losing concurrent reqA whose verified predecessor was superseded MUST NOT dispatch");
      assert.equal(resA.status, 403, "Pass-19 #7: Losing concurrent reqA MUST be rejected with 403");
      assert.equal(resA.hdrs["x-ps-next-canary"], undefined, "Pass-19 #7: Losing concurrent reqA MUST NOT publish X-PS-Next-Canary");
      assert.equal(resA.hdrs["x-ps-canary-ack"], undefined, "Pass-19 #7: Losing concurrent reqA MUST NOT publish X-PS-Canary-Ack");
      const storedAfterBoth = await deferredStore.get(`ps:sess:${s.sessionId}`);
      assert.equal(storedAfterBoth.lastSeq, 2, "Pass-16 #2: Deferred older reqA MUST NOT roll back stored lastSeq from 2 to 1!");
      assert.equal(storedAfterBoth.canary, canaryAfterB, "Pass-16 #2: Deferred older reqA MUST preserve newer canary C2 in extStore!");
      assert.ok(setTtls.every((x) => x.ttl >= 1), "Pass-16 #2: Persisted session TTL MUST stay positive");

      // Follow-up request C consuming winning reqB's response canary (seq=3) MUST succeed without callback error!
      const resC = mkRes();
      let nextC = false;
      let errC;
      await waitB(
        mwOverlap(mkSignedReq(3, "nonce_overlap_C3", canaryAfterB), resC, (err) => { errC = err; if (!err) nextC = true; }),
        2000,
        "Pass-16 #2: follow-up reqC stalled"
      );
      assert.equal(errC, undefined, `Pass-17 #1: reqC callback MUST NOT receive an error (got ${errC})`);
      assert.equal(nextC, true, "Pass-17 #3: Follow-up reqC consuming winning canary C2 MUST succeed");
    } finally {
      releaseClaimA();
      await pA.catch(() => {});
    }
  }

  // Pass-16 #3: setAttribute name conversion MUST use string-hint ToString (toString() before valueOf(), single call) and reject Symbol names with TypeError.
  {
    const vmAttrConv = makeVm31({
      initInlineScripts: true,
      rtEntries: [{ name: "https://app.example/spa.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 1200 }],
    });
    const attrConvRes = await vm.runInContext(`
      (() => {
        const el = document.createElement("div");
        document.body.appendChild(el);
        let toStrCalls = 0;
        let valOfCalls = 0;
        const nameObj = {
          toString() { toStrCalls += 1; return "data-state"; },
          valueOf() { valOfCalls += 1; return 1; },
        };
        const attrSetName = el.setAttribute.name;
        el.setAttribute(nameObj, "ready");
        let symErr = "";
        try { el.setAttribute(Symbol("bad"), "x"); } catch (e) { symErr = e && e.name ? e.name : String(e); }
        return { attrSetName, attrVal: el.getAttribute("data-state"), badOne: el.getAttribute("1"), toStrCalls, valOfCalls, symErr };
      })();
    `, vmAttrConv.ctx, { filename: "https://app.example/spa.js" });
    assert.equal(attrConvRes.attrSetName, "psSetAttr", "Pass-18 #6: Guard wrapper psSetAttr MUST be installed on Element.prototype.setAttribute");
    assert.equal(attrConvRes.attrVal, "ready", "Pass-16 #3: setAttribute MUST prefer toString() over valueOf()");
    assert.equal(attrConvRes.badOne, null, "Pass-16 #3: setAttribute MUST NOT coerce name via valueOf()");
    assert.equal(attrConvRes.toStrCalls, 1, "Pass-16 #3: setAttribute name toString() MUST be invoked exactly once");
    assert.equal(attrConvRes.valOfCalls, 0, "Pass-16 #3: setAttribute MUST NOT invoke valueOf() when toString() returns string");
    assert.equal(attrConvRes.symErr, "TypeError", "Pass-16 #3: setAttribute with Symbol name MUST throw TypeError");
  }

  // Pass-16 #5: Verified application replaceChildren() (including DocumentFragment templates with inline handlers) MUST preserve ce=0,
  // while unverified console replaceChildren() still latches ce=1.
  {
    const rcByUrl = new Map();
    const vmRc = makeVm31({
      initInlineScripts: true,
      rtEntries: [{ name: "https://app.example/spa.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 1200 }],
      onFetch: (u, init) => { rcByUrl.set(new URL(String(u), "https://app.example").pathname, init.headers.get("X-PS-Ctx") || ""); },
    });
    vmRc.docInst.body.isConnected = true;
    await vm.runInContext(`
      Promise.resolve().then(() => {
        function renderTemplateWithReplaceChildren() {
          const frag = new DocumentFragment([new Element("BUTTON", { onclick: "submitTemplate()" })]);
          document.body.replaceChildren("Heading:", frag);
        }
        renderTemplateWithReplaceChildren();
      });
    `, vmRc.ctx, { filename: "https://app.example/spa.js" });
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/after-rc-ok", { method: "POST" }));`, vmRc.ctx, { filename: "https://app.example/home" });
    assert.ok((rcByUrl.get("/api/after-rc-ok") || "").includes("ce=0"), `Pass-16 #5: Verified replaceChildren() MUST preserve ce=0 (got ${rcByUrl.get("/api/after-rc-ok")})`);

    await vm.runInContext(`
      Promise.resolve().then(() => {
        const evil = new Element("BUTTON", { onclick: "pwnRc()" });
        document.body.replaceChildren(evil);
      });
    `, vmRc.ctx, { filename: "<anonymous>" });
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/after-rc-bad", { method: "POST" }));`, vmRc.ctx, { filename: "https://app.example/home" });
    assert.ok((rcByUrl.get("/api/after-rc-bad") || "").includes("ce=1"), `Pass-16 #5: Unverified Console replaceChildren() MUST still latch ce=1 (got ${rcByUrl.get("/api/after-rc-bad")})`);
  }

  // Pass-16 #10: VmResponse.clone() MUST preserve body, status, and headers.
  {
    const vmResp = makeVm31({ initInlineScripts: false });
    const clonedCheck = await vm.runInContext(`
      (async () => {
        const orig = new Response(JSON.stringify({ error: "REPEATER_OR_PROXY_BLOCKED", n: 42 }), {
          status: 403,
          headers: { "content-type": "application/json", "x-test-hdr": "keep-me" },
        });
        const cl = orig.clone();
        return {
          status: cl.status,
          hdr: cl.headers.get("x-test-hdr"),
          body: await cl.json(),
          origBody: await orig.json(),
        };
      })();
    `, vmResp.ctx);
    assert.equal(clonedCheck.status, 403);
    assert.equal(clonedCheck.hdr, "keep-me");
    assert.deepEqual(clonedCheck.body, { error: "REPEATER_OR_PROXY_BLOCKED", n: 42 });
    assert.deepEqual(clonedCheck.origBody, { error: "REPEATER_OR_PROXY_BLOCKED", n: 42 });
  }
  });

  await t.test("Concurrent durable-store commits, replay repair & query-provenance pushState", async () => {
  // Pass-17 #5, Pass-18 #1/#3, Pass-19 #4/#7/#14: Concurrent requests proving the same predecessor MUST admit AT MOST ONE winner
  // (never dispatching the losing request or rolling back committed state) across single-worker serialization, setIfNewer,
  // compareAndSet, and hash-linked edge journal — plus fresh-worker gap-immune journal recovery!
  for (const mode of ["single-worker-serialized", "two-workers-setIfNewer", "two-workers-compareAndSet", "two-workers-seq-journal"]) {
    const waitB = (p, ms, lbl) => new Promise((res, rej) => {
      const t = setTimeout(() => rej(new Error(lbl)), ms);
      p.then((v) => { clearTimeout(t); res(v); }, (e) => { clearTimeout(t); rej(e); });
    });
    const map = new Map();
    let releaseSetA;
    let enteredSetA;
    let releaseNonceB;
    let enteredNonceB;
    const gateSetA = new Promise((r) => { releaseSetA = r; });
    const enteredSetAP = new Promise((r) => { enteredSetA = r; });
    const gateNonceB = new Promise((r) => { releaseNonceB = r; });
    const enteredNonceBP = new Promise((r) => { enteredNonceB = r; });
    const store = {
      supportsAbortSignal: true,
      async get(k) {
        const v = map.get(k);
        return v ? structuredClone(v) : null;
      },
      async set(k, v) {
        if (String(k).startsWith("ps:sess:") && !String(k).includes(":next:") && v && v.lastSeq === 1) {
          enteredSetA();
          await gateSetA;
        }
        map.set(k, structuredClone(v));
      },
      async setIfNotExists(k, v) {
        if (mode === "two-workers-seq-journal" && String(k).endsWith(`:n_worder_B2_${mode}`)) {
          enteredNonceB();
          await gateNonceB;
        }
        if (map.has(k)) return false;
        map.set(k, structuredClone(v));
        return true;
      },
    };
    let releaseSetB;
    let enteredSetB;
    const gateSetB = new Promise((r) => { releaseSetB = r; });
    const enteredSetBP = new Promise((r) => { enteredSetB = r; });
    let setIfNewerUsed = false;
    if (mode === "single-worker-serialized") {
      // Pass-23 #10: Pure get/set-only store with explicit singleWorkerStore opt-in so this case exercises single-worker serialization (not edge journal).
      delete store.setIfNotExists;
    } else if (mode === "two-workers-setIfNewer") {
      // Exercise the setIfNewer commit branch directly (keep setIfNotExists for atomic multi-worker nonces; usesEdgeJournal skips setIfNewer stores)
      // and verify atomic expectedPrev comparison when BOTH requests inspect seq=0:C0 and LOWER seq=1 commits BEFORE higher seq=2!
      store.setIfNewer = async (k, v, _ttlMs, expectedPrev) => {
        setIfNewerUsed = true;
        if (v && v.lastSeq === 1) {
          enteredSetA();
          await gateSetA;
        } else if (v && v.lastSeq === 2) {
          enteredSetB();
          await gateSetB;
        }
        const cur = map.get(k);
        if (expectedPrev) {
          if (!cur || Number(cur.lastSeq || 0) !== Number(expectedPrev.lastSeq || 0) || String(cur.canary || "") !== String(expectedPrev.canary || "")) {
            return cur ? structuredClone(cur) : false;
          }
        } else if (cur && Number(cur.lastSeq || 0) >= Number(v.lastSeq || 0)) {
          return structuredClone(cur);
        }
        map.set(k, structuredClone(v));
        return structuredClone(v);
      };
    } else if (mode === "two-workers-compareAndSet") {
      store.compareAndSet = async (k, expectedPrev, v) => {
        if (v && v.lastSeq === 1) {
          enteredSetA();
          await gateSetA;
        }
        const cur = map.get(k) || null;
        const curSeq = cur ? Number(cur.lastSeq || 0) : -1;
        const expSeq = expectedPrev ? Number(expectedPrev.lastSeq || 0) : -1;
        if (curSeq !== expSeq) return false;
        if (cur && expectedPrev && String(cur.canary || "") !== String(expectedPrev.canary || "")) return false;
        map.set(k, structuredClone(v));
        return true;
      };
    }
    const secret = `pass17-sess-write-order-${mode}-32b`;
    const mwW1 = createProxySnareMiddleware({
      mode: "strict",
      secret,
      protectedPaths: ["/api"],
      store,
      ...(mode === "single-worker-serialized" ? { singleWorkerStore: true } : {}),
    });
    const mwW2 = mode === "single-worker-serialized"
      ? mwW1
      : createProxySnareMiddleware({ mode: "strict", secret, protectedPaths: ["/api"], store });
    const s = mwW1.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    map.set(`ps:sess:${s.sessionId}`, structuredClone(mwW1.engine.exportSessionRecord(s.sessionId)));
    const mkReq = (seq, nonce, canary) => {
      const ts = String(Date.now());
      const ctxVal = "ce=0;cdp=0;ug=0;ga=0;ik=0";
      const prf = mwW1.engine.signRequest({
        sessionKeyHex: s.sessionKeyHex, method: "POST", pathWithQuery: "/api/commit",
        body: "{}", seq, ts, nonce, canary, ctx: ctxVal,
      });
      return {
        method: "POST", url: "/api/commit", socket: { remoteAddress: "127.0.0.1" },
        headers: {
          "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
          "content-type": "application/json", "x-ps-session": s.sessionId, "x-ps-seq": String(seq),
          "x-ps-ts": ts, "x-ps-nonce": nonce, "x-ps-canary": canary, "x-ps-proof": prf, "x-ps-ctx": ctxVal,
        },
        _body: true, body: {}, rawBody: Buffer.from("{}"),
      };
    };
    const mkRes = () => ({ status: 200, headersSent: false, hdrs: {}, setHeader(k, v) { this.hdrs[k.toLowerCase()] = v; }, getHeader(k) { return this.hdrs[k.toLowerCase()] || ""; }, writeHead(c) { this.status = c; }, end() {} });
    const resA = mkRes();
    const resB = mkRes();
    let errA; let nextA = false;
    let errB; let nextB = false;
    const pA = mwW1(mkReq(1, `n_worder_A1_${mode}`, s.canary), resA, (e) => { errA = e; if (!e) nextA = true; });
    let pB = null;
    try {
      if (mode === "single-worker-serialized") {
        // Gate reqA's session write directly; launch reqB while reqA holds sessionCommitChains, verify reqB stays queued until reqA commits!
        await waitB(enteredSetAP, 2000, "Pass-23 #10 (single-worker-serialized): reqA never entered stalled store.set");
        let bSettled = false;
        pB = mwW2(mkReq(2, `n_worder_B2_${mode}`, s.canary), resB, (e) => { errB = e; if (!e) nextB = true; }).finally(() => { bSettled = true; });
        await new Promise((r) => setTimeout(r, 25));
        assert.equal(bSettled, false, "Pass-23 #10: reqB MUST stay queued behind reqA on single-worker sessionCommitChains");
        releaseSetA();
      } else if (mode === "two-workers-seq-journal") {
        // Start concurrent B before A commits so both pass inspectRequest with C0, pause B on its nonce claim while A stalls in extStore.set, then release B!
        pB = mwW2(mkReq(2, `n_worder_B2_${mode}`, s.canary), resB, (e) => { errB = e; if (!e) nextB = true; });
        await waitB(enteredNonceBP, 2000, `Pass-18 #3 (${mode}): reqB never entered nonce claim`);
        await waitB(enteredSetAP, 2000, `Pass-18 #3 (${mode}): reqA never entered stalled extStore.set`);
        releaseNonceB();
        await waitB(pB, 2000, "Pass-18 #3: reqB failed to settle while reqA was stalled");
        releaseSetA();
      } else if (mode === "two-workers-setIfNewer") {
        // Pass-22 #15: Hold BOTH seq=1 and seq=2 inside setIfNewer after inspection, then release LOWER seq=1 FIRST!
        pB = mwW2(mkReq(2, `n_worder_B2_${mode}`, s.canary), resB, (e) => { errB = e; if (!e) nextB = true; });
        await waitB(enteredSetAP, 2000, "Pass-22 #15: seq=1 never entered setIfNewer");
        await waitB(enteredSetBP, 2000, "Pass-22 #15: seq=2 never entered setIfNewer");
        releaseSetA();
        await waitB(pA, 2000, "Pass-22 #15: lower-seq (seq=1) failed to commit first");
        releaseSetB();
      } else {
        await waitB(enteredSetAP, 2000, `Pass-17 #5 (${mode}): reqA never entered session write`);
        pB = mwW2(mkReq(2, `n_worder_B2_${mode}`, s.canary), resB, (e) => { errB = e; if (!e) nextB = true; });
        await waitB(pB, 2000, `Pass-17 #5 (${mode}): reqB stalled on atomic conditional write`);
        releaseSetA();
      }
      await waitB(Promise.all([pA, pB]), 2000, `Pass-17 #5 (${mode}): reqA/reqB failed to settle`);
      assert.equal(errA, undefined);
      assert.equal(errB, undefined);
      if (mode === "two-workers-setIfNewer") {
        assert.equal(setIfNewerUsed, true, "Pass-23 #10: two-workers-setIfNewer MUST exercise setIfNewer directly (not edge journal)");
        assert.equal(nextA, true, "Pass-22 #15: Lower-sequence seq=1 released first MUST commit");
        assert.equal(nextB, false, "Pass-22 #15: Higher-sequence seq=2 with stale expectedPrev MUST be rejected");
      }
      if (mode === "single-worker-serialized") {
        assert.equal(nextA, true, "Pass-23 #10: Serialized reqA MUST commit");
        assert.equal(nextB, false, "Pass-23 #10: Queued reqB with stale C0 MUST be rejected after reqA commits");
      }
      // Exactly ONE of reqA / reqB wins the atomic predecessor (0:C0); the loser MUST be rejected (403, no canary ack, no dispatch)!
      assert.equal(Number(nextA) + Number(nextB), 1, `Pass-19 #7 (${mode}): Exactly ONE concurrent request proving 0:C0 MUST dispatch (nextA=${nextA}, nextB=${nextB})`);
      const winnerRes = nextA ? resA : resB;
      const loserRes = nextA ? resB : resA;
      const winSeq = nextA ? 1 : 2;
      const winCanary = winnerRes.hdrs["x-ps-next-canary"];
      assert.ok(winCanary && winCanary !== s.canary, `Pass-19 #7 (${mode}): Winner MUST emit a rotated canary`);
      assert.equal(loserRes.status, 403, `Pass-19 #7 (${mode}): Loser MUST return 403`);
      assert.equal(loserRes.hdrs["x-ps-next-canary"], undefined, `Pass-19 #7 (${mode}): Loser MUST NOT emit X-PS-Next-Canary`);
      assert.equal(loserRes.hdrs["x-ps-canary-ack"], undefined, `Pass-19 #7 (${mode}): Loser MUST NOT emit X-PS-Canary-Ack`);
      const finalStored = await store.get(`ps:sess:${s.sessionId}`);
      assert.equal(finalStored.lastSeq, winSeq, `Pass-17 #5 (${mode}): Stored lastSeq MUST match winner`);
      assert.equal(finalStored.canary, winCanary, `Pass-17 #5 (${mode}): Stored canary MUST match winner`);
      if (mode === "two-workers-seq-journal") {
        // Pass-19 #4 & #14: Advance across a sequence gap (seq=1 -> seq=4), explicitly seed stale head (seq=1),
        // verify the journal edge holds seq=4's canary, then send seq=6 through a FRESH cold worker mwW3!
        const staleSnap = structuredClone(finalStored);
        assert.ok(staleSnap && staleSnap.lastSeq === 1 && staleSnap.canary === winCanary, "Pass-19 #14: Stale head seed MUST be a valid seq-1 snapshot");
        const resGap = mkRes();
        let errGap; let nextGap = false;
        await waitB(mwW2(mkReq(4, `n_worder_G4_${mode}`, winCanary), resGap, (e) => { errGap = e; if (!e) nextGap = true; }), 2000, "Pass-19 #4: seq=4 gap transition stalled");
        assert.equal(errGap, undefined);
        assert.equal(nextGap, true);
        const canary4 = resGap.hdrs["x-ps-next-canary"];
        const edgeEntry = map.get(`ps:sess:${s.sessionId}:next:1:${winCanary}`);
        assert.ok(edgeEntry && edgeEntry.lastSeq === 4 && edgeEntry.canary === canary4, "Pass-19 #14: Journal edge MUST persist seq=4 record with canary4");
        // Simulate delayed head write reverting ps:sess:<sid> back to staleSnap (seq=1), leaving seq=3 & seq=5 absent!
        map.set(`ps:sess:${s.sessionId}`, staleSnap);
        const mwW3 = createProxySnareMiddleware({ mode: "strict", secret, protectedPaths: ["/api"], store });
        const resC = mkRes();
        let errC; let nextC = false;
        await waitB(mwW3(mkReq(6, `n_worder_C6_${mode}`, canary4), resC, (e) => { errC = e; if (!e) nextC = true; }), 2000, "Pass-19 #4/#14: fresh worker reqC stalled");
        assert.equal(errC, undefined);
        assert.equal(nextC, true, "Pass-19 #4/#14: Fresh cold worker mwW3 MUST recover seq=4 across sequence gaps (3 & 5 absent) and accept reqC (seq=6)");
      } else {
        const resC = mkRes();
        let errC; let nextC = false;
        await waitB(mwW2(mkReq(3, `n_worder_C3_${mode}`, winCanary), resC, (e) => { errC = e; if (!e) nextC = true; }), 2000, `Pass-17 #5 (${mode}): reqC stalled`);
        assert.equal(errC, undefined);
        assert.equal(nextC, true, `Pass-17 #5 (${mode}): Follow-up reqC using winner canary MUST succeed`);
      }
    } finally {
      releaseNonceB();
      releaseSetA();
      releaseSetB();
      await Promise.all([pA.catch(() => {}), pB ? pB.catch(() => {}) : Promise.resolve()]);
    }
  }

  // Pass-18 #1: Persistent compareAndSet failure MUST fail closed (never fall through to an unconditional overwrite)!
  {
    const casMap = new Map();
    let unconditionalSets = 0;
    const casFailStore = {
      supportsAbortSignal: true,
      async get(k) { const v = casMap.get(k); return v ? structuredClone(v) : null; },
      async set(k, v) { if (String(k).startsWith("ps:sess:")) unconditionalSets += 1; casMap.set(k, structuredClone(v)); },
      async setIfNotExists(k, v) { if (casMap.has(k)) return false; casMap.set(k, structuredClone(v)); return true; },
      async compareAndSet() { return false; },
    };
    const mwCasFail = createProxySnareMiddleware({
      mode: "strict",
      secret: "pass18-cas-failclosed-32bytes!!",
      protectedPaths: ["/api"],
      store: casFailStore,
    });
    const sc = mwCasFail.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    casMap.set(`ps:sess:${sc.sessionId}`, structuredClone(mwCasFail.engine.exportSessionRecord(sc.sessionId)));
    const ts = String(Date.now());
    const prf = mwCasFail.engine.signRequest({
      sessionKeyHex: sc.sessionKeyHex, method: "POST", pathWithQuery: "/api/cas",
      body: "{}", seq: 1, ts, nonce: "cas_fail_nonce_1", canary: sc.canary, ctx: "ce=0;cdp=0;ug=0;ga=0;ik=0",
    });
    let casErr = null;
    await mwCasFail(
      {
        method: "POST", url: "/api/cas", socket: { remoteAddress: "127.0.0.1" },
        headers: {
          "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
          "content-type": "application/json", "x-ps-session": sc.sessionId, "x-ps-seq": "1",
          "x-ps-ts": ts, "x-ps-nonce": "cas_fail_nonce_1", "x-ps-canary": sc.canary, "x-ps-proof": prf, "x-ps-ctx": "ce=0;cdp=0;ug=0;ga=0;ik=0",
        },
        _body: true, body: {}, rawBody: Buffer.from("{}"),
      },
      { status: 0, headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead(c) { this.status = c; }, end() {} },
      (e) => { casErr = e; }
    );
    assert.match(String(casErr && casErr.message), /SESSION_COMMIT_CAS_CONFLICT/, "Pass-18 #1: Exhausted CAS MUST fail closed via next(err)");
    assert.equal(unconditionalSets, 0, "Pass-18 #1: Failed CAS MUST NEVER fall back to unconditional extStore.set");
  }

  // Pass-17 #6: Calling abort() inside DONE readystatechange MUST expose readyState === 0 (UNSENT) and status === 0
  // even when the native unsent outer XHR remains OPENED (1), preserve terminal event sequence, and clear UNSENT on later open().
  for (const termKind of ["load", "timeout"]) {
    let resolveInner;
    const innerStarted = new Promise((r) => { resolveInner = r; });
    const vmAbortDone = makeVm31({
      initInlineScripts: false,
      preLoadHook: `
        class EvTgtD {
          constructor() { this._l = new Map(); }
          addEventListener(t, fn) { if (!this._l.has(t)) this._l.set(t, []); this._l.get(t).push(fn); }
          removeEventListener(t, fn) { if (this._l.has(t)) this._l.set(t, this._l.get(t).filter((x) => x !== fn)); }
          dispatchEvent(ev) {
            const h = this["on" + ev.type];
            if (typeof h === "function") h.call(this, ev);
            for (const fn of (this._l.get(ev.type) || []).slice()) fn.call(this, ev);
            return true;
          }
        }
        class ProgressEvent { constructor(t) { this.type = t; } }
        class XMLHttpRequest extends EvTgtD {
          constructor() { super(); this.readyState = 0; this.status = 0; this.statusText = ""; this.responseText = ""; this.response = ""; this.responseURL = ""; this.responseType = ""; this.timeout = 0; this.withCredentials = false; this.upload = new EvTgtD(); this._sent = false; }
          open(m, u, a = true) { this._m = m; this._u = u; this._a = a; this._sent = false; this.readyState = 1; }
          setRequestHeader() {}
          abort() {
            // Spec-accurate native behavior: unsent OPENED outer XHR stays readyState=1; only DONE or active sent resets to 0.
            if (this.readyState === 4 || this._sent) { this.readyState = 0; this.status = 0; this._sent = false; }
          }
          getResponseHeader() { return null; }
          getAllResponseHeaders() { return ""; }
          send() {
            this._sent = true;
            globalThis.__lastInnerDoneXhr = this;
            if (typeof globalThis.__onInnerDoneStart === "function") globalThis.__onInnerDoneStart();
          }
        }
        globalThis.ProgressEvent = ProgressEvent;
        globalThis.XMLHttpRequest = XMLHttpRequest;
      `,
    });
    vmAbortDone.ctx.__onInnerDoneStart = () => resolveInner();
    const x = new vmAbortDone.ctx.XMLHttpRequest();
    const trace = [];
    x.onreadystatechange = () => {
      trace.push(`rs:${x.readyState}:${x.status}`);
      if (x.readyState === 4) {
        x.abort();
        trace.push(`afterAbort:${x.readyState}:${x.status}`);
      }
    };
    x.onload = () => { trace.push(`load:${x.readyState}:${x.status}`); };
    x.ontimeout = () => { trace.push(`timeout:${x.readyState}:${x.status}`); };
    x.onloadend = () => { trace.push(`loadend:${x.readyState}:${x.status}`); };
    x.open("POST", "/api/done-abort-unsent");
    x.send("{}");
    await Promise.race([
      innerStarted,
      new Promise((_, rej) => setTimeout(() => rej(new Error(`Pass-17 #6 (${termKind}): inner XHR never started`)), 2000)),
    ]);
    const inner = vmAbortDone.ctx.__lastInnerDoneXhr;
    inner.readyState = 4;
    if (termKind === "load") {
      inner.status = 200;
      inner.responseText = '{"ok":true}';
      inner.response = '{"ok":true}';
      inner.dispatchEvent(new vmAbortDone.ctx.Event("readystatechange"));
      inner.dispatchEvent(new vmAbortDone.ctx.ProgressEvent("load"));
      inner.dispatchEvent(new vmAbortDone.ctx.ProgressEvent("loadend"));
      assert.deepEqual(
        trace,
        ["rs:2:200", "rs:4:200", "afterAbort:0:0", "load:0:0", "loadend:0:0"],
        `Pass-17 #6 (load): abort() inside DONE readystatechange MUST expose UNSENT(0) & status 0 while preserving load/loadend (got ${JSON.stringify(trace)})`
      );
    } else {
      inner.status = 0;
      inner.dispatchEvent(new vmAbortDone.ctx.Event("readystatechange"));
      inner.dispatchEvent(new vmAbortDone.ctx.ProgressEvent("timeout"));
      inner.dispatchEvent(new vmAbortDone.ctx.ProgressEvent("loadend"));
      assert.deepEqual(
        trace,
        ["rs:4:0", "afterAbort:0:0", "timeout:0:0", "loadend:0:0"],
        `Pass-17 #6 (timeout): abort() inside DONE readystatechange MUST expose UNSENT(0) while preserving timeout/loadend (got ${JSON.stringify(trace)})`
      );
    }
    assert.equal(x.readyState, 0, `Pass-17 #6 (${termKind}): readyState MUST remain UNSENT(0) after terminal events finish`);
    x.open("GET", "/api/reopen-after-done-abort");
    assert.equal(x.readyState, 1, `Pass-17 #6 (${termKind}): Subsequent open() MUST clear shadowed UNSENT back to OPENED(1)`);
  }

  // Pass-17 #7: Verified insertAdjacentHTML with object position ({ toString() -> 'beforebegin' }) MUST coerce once via DOMString,
  // reuse that value for both native call and parentNode mutation container selection, and keep ce=0 on subsequent document-only fetches.
  {
    const adjByUrl = new Map();
    const vmAdj = makeVm31({
      initInlineScripts: true,
      rtEntries: [{ name: "https://app.example/spa.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 1200 }],
      onFetch: (u, init) => { adjByUrl.set(new URL(String(u), "https://app.example").pathname, init.headers.get("X-PS-Ctx") || ""); },
    });
    const container = new vmAdj.Element("DIV", {});
    const anchor = new vmAdj.Element("SPAN", {});
    container.isConnected = true;
    anchor.isConnected = true;
    vmAdj.docInst.body.appendChild(container);
    container.appendChild(anchor);
    vmAdj.moInstances[0].takeRecords();
    vmAdj.ctx.__adjContainer = container;
    vmAdj.ctx.__adjAnchor = anchor;
    const adjRes = await vm.runInContext(`
      Promise.resolve().then(() => {
        let toStrCalls = 0;
        let valOfCalls = 0;
        const posObj = {
          toString() { toStrCalls += 1; return "beforebegin"; },
          valueOf() { valOfCalls += 1; return 1; },
        };
        globalThis.__adjAnchor.insertAdjacentHTML(posObj, '<button onclick="save()">Save</button>');
        return {
          toStrCalls,
          valOfCalls,
          parentButtons: globalThis.__adjContainer.children.filter((c) => c.tagName === "BUTTON").length,
          anchorButtons: globalThis.__adjAnchor.children.filter((c) => c.tagName === "BUTTON").length,
          childTags: globalThis.__adjContainer.children.map((c) => c.tagName),
        };
      });
    `, vmAdj.ctx, { filename: "https://app.example/spa.js" });
    assert.equal(adjRes.toStrCalls, 1, "Pass-17 #7: insertAdjacentHTML position toString() MUST be invoked exactly once");
    assert.equal(adjRes.valOfCalls, 0, "Pass-17 #7: insertAdjacentHTML position MUST prefer toString() over valueOf()");
    assert.equal(adjRes.parentButtons, 1, "Pass-17 #7: 'beforebegin' object position MUST insert into parentNode");
    assert.equal(adjRes.anchorButtons, 0, "Pass-17 #7: 'beforebegin' object position MUST NOT insert inside anchor");
    assert.deepEqual(Array.from(adjRes.childTags), ["BUTTON", "SPAN"], "Pass-19 #13: 'beforebegin' MUST insert the button BEFORE the anchor span");
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/after-adj-obj-ok", { method: "POST" }));`, vmAdj.ctx, { filename: "https://app.example/home" });
    assert.ok(
      (adjByUrl.get("/api/after-adj-obj-ok") || "").includes("ce=0"),
      `Pass-17 #7: Verified insertAdjacentHTML with 'beforebegin' object MUST keep ce=0 (got ${adjByUrl.get("/api/after-adj-obj-ok")})`
    );
    // Unverified Console insertAdjacentHTML with 'beforebegin' object MUST still latch ce=1!
    await vm.runInContext(`
      Promise.resolve().then(() => {
        globalThis.__adjAnchor.insertAdjacentHTML({ toString() { return "beforebegin"; } }, '<button onclick="pwn()">Pwn</button>');
      });
    `, vmAdj.ctx, { filename: "<anonymous>" });
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/after-adj-obj-bad", { method: "POST" }));`, vmAdj.ctx, { filename: "https://app.example/home" });
    assert.ok(
      (adjByUrl.get("/api/after-adj-obj-bad") || "").includes("ce=1"),
      `Pass-17 #7: Unverified Console insertAdjacentHTML with 'beforebegin' object MUST latch ce=1 (got ${adjByUrl.get("/api/after-adj-obj-bad")})`
    );
  }

  // Pass-18 #2: Failed durable repair claim during local nonce replay MUST propagate fail-closed via next(err)!
  {
    const mwRepErr = createProxySnareMiddleware({
      mode: "strict",
      secret: "pass18-repair-failclosed-32bytes!",
      protectedPaths: ["/api"],
      store: {
        supportsAbortSignal: true,
        async get() { return null; },
        async set() {},
        async setIfNotExists() { throw new Error("shared repair store unavailable"); },
      },
    });
    const s = mwRepErr.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    const ts = String(Date.now());
    const prf = mwRepErr.engine.signRequest({
      sessionKeyHex: s.sessionKeyHex, method: "POST", pathWithQuery: "/api/reperr",
      body: "{}", seq: 1, ts, nonce: "rep_err_nonce_1234", canary: s.canary, ctx: "ce=0;cdp=0;ug=0;ga=0;ik=0",
    });
    const mkReq = () => ({
      method: "POST", url: "/api/reperr", socket: { remoteAddress: "127.0.0.1" },
      headers: {
        "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
        "content-type": "application/json", "x-ps-session": s.sessionId, "x-ps-seq": "1",
        "x-ps-ts": ts, "x-ps-nonce": "rep_err_nonce_1234", "x-ps-canary": s.canary, "x-ps-proof": prf, "x-ps-ctx": "ce=0;cdp=0;ug=0;ga=0;ik=0",
      },
      _body: true, body: {}, rawBody: Buffer.from("{}"),
    });
    let err1 = null;
    await mwRepErr(mkReq(), { status: 0, headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead(c) { this.status = c; }, end() {} }, (e) => { err1 = e; });
    assert.match(String(err1 && err1.message), /shared repair store unavailable/);
    let err2 = null;
    const res2 = { status: 0, headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead(c) { this.status = c; }, end() {} };
    await mwRepErr(mkReq(), res2, (e) => { err2 = e; });
    assert.match(String(err2 && err2.message), /shared repair store unavailable/, "Pass-18 #2: Failed replay repair MUST propagate to next(err)");
    assert.equal(res2.status, 0, "Pass-18 #2: Failed replay repair MUST NOT complete 403 while cross-worker burn failed");
  }

  // Pass-18 #7: Exact verified script URL (/app?asset=js) stays distinct from pushState live document URL (/app?view=home)
  // on BOTH V8 CallSite and string-stack classifiers, while document/unverified query frames still flag ce=1!
  for (const [label, geckoStack] of [["v8-callsite", false], ["gecko-string", true]]) {
    const qByUrl = new Map();
    const vmQ = makeVm31({
      initInlineScripts: false,
      rtEntries: [{ name: "https://app.example/app?asset=js", initiatorType: "script", responseStatus: 200, decodedBodySize: 1200 }],
      onFetch: (u, init) => { qByUrl.set(new URL(String(u), "https://app.example").pathname, init.headers.get("X-PS-Ctx") || ""); },
      guardFilename: "https://app.example/__proxysnare/guard.js",
      geckoStack,
    });
    // Navigate via pushState from /home to /app?view=home (same query-stripped path /app as verified script /app?asset=js!)
    vm.runInContext(
      `history.pushState(null, "", "/app?view=home");`,
      vmQ.ctx,
      { filename: "https://app.example/app?asset=js" }
    );
    assert.equal(
      vmQ.ctx.location.href,
      "https://app.example/app?view=home",
      `Pass-18 #7 (${label}): history.pushState MUST update location.href to /app?view=home`
    );
    assert.equal(
      vmQ.ctx.location.pathname,
      "/app",
      `Pass-18 #7 (${label}): history.pushState MUST update location.pathname to /app`
    );
    await vm.runInContext(
      `Promise.resolve().then(() => window.fetch("/api/from-verified-query-script", { method: "POST" }));`,
      vmQ.ctx,
      { filename: "https://app.example/app?asset=js" }
    );
    assert.ok(
      (qByUrl.get("/api/from-verified-query-script") || "").includes("ce=0"),
      `Pass-18 #7 (${label}): Verified script /app?asset=js after pushState to /app?view=home MUST keep ce=0 (got ${qByUrl.get("/api/from-verified-query-script")})`
    );
    await vm.runInContext(
      `Promise.resolve().then(() => window.fetch("/api/from-live-doc-query", { method: "POST" }));`,
      vmQ.ctx,
      { filename: "https://app.example/app?view=home" }
    );
    assert.ok(
      (qByUrl.get("/api/from-live-doc-query") || "").includes("ce=1"),
      `Pass-18 #7 (${label}): Document frame /app?view=home without initial inline scripts MUST still flag ce=1 (got ${qByUrl.get("/api/from-live-doc-query")})`
    );
    await vm.runInContext(
      `Promise.resolve().then(() => window.fetch("/api/from-unverified-other-query", { method: "POST" }));`,
      vmQ.ctx,
      { filename: "https://app.example/app?other=1" }
    );
    assert.ok(
      (qByUrl.get("/api/from-unverified-other-query") || "").includes("ce=1"),
      `Pass-18 #7 (${label}): Unverified query /app?other=1 MUST NOT gain non-document status from normalized /app (got ${qByUrl.get("/api/from-unverified-other-query")})`
    );
  }

  // Pass-18 #8: Verified app outerHTML swap with inline handler MUST preserve ce=0 on subsequent document-only fetches,
  // while unverified Console outerHTML swap MUST still latch ce=1!
  {
    const ohByUrl = new Map();
    const vmOh = makeVm31({
      initInlineScripts: true,
      rtEntries: [{ name: "https://app.example/spa.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 1200 }],
      onFetch: (u, init) => { ohByUrl.set(new URL(String(u), "https://app.example").pathname, init.headers.get("X-PS-Ctx") || ""); },
    });
    const hostDiv = new vmOh.Element("DIV", {});
    const targetSpan = new vmOh.Element("SPAN", {});
    hostDiv.isConnected = true;
    targetSpan.isConnected = true;
    vmOh.docInst.body.appendChild(hostDiv);
    hostDiv.appendChild(targetSpan);
    vmOh.moInstances[0].takeRecords();
    const spyMo = new vmOh.ctx.MutationObserver(() => {});
    spyMo.observe(hostDiv, { childList: true });
    vmOh.ctx.__ohHost = hostDiv;
    vmOh.ctx.__ohTarget = targetSpan;
    await vm.runInContext(`
      Promise.resolve().then(() => {
        globalThis.__ohTarget.outerHTML = '<button onclick="save()">Save</button>';
      });
    `, vmOh.ctx, { filename: "https://app.example/spa.js" });
    const ohRecs = spyMo.takeRecords();
    assert.equal(ohRecs.length, 1, "Pass-19 #16: outerHTML replacement MUST emit a childList record");
    assert.equal(ohRecs[0].removedNodes.includes(targetSpan), true, "Pass-19 #16: outerHTML replacement record MUST preserve targetSpan in removedNodes");
    assert.equal(ohRecs[0].addedNodes.some((n) => n && n.tagName === "BUTTON"), true, "Pass-19 #16: outerHTML replacement record MUST carry replacement button in addedNodes");
    spyMo.disconnect();
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/after-outerhtml-ok", { method: "POST" }));`, vmOh.ctx, { filename: "https://app.example/home" });
    assert.ok(
      (ohByUrl.get("/api/after-outerhtml-ok") || "").includes("ce=0"),
      `Pass-18 #8: Verified app outerHTML swap MUST preserve ce=0 (got ${ohByUrl.get("/api/after-outerhtml-ok")})`
    );
    const targetSpan2 = new vmOh.Element("SPAN", {});
    targetSpan2.isConnected = true;
    hostDiv.appendChild(targetSpan2);
    vmOh.moInstances[0].takeRecords();
    vmOh.ctx.__ohTarget2 = targetSpan2;
    await vm.runInContext(`
      Promise.resolve().then(() => {
        globalThis.__ohTarget2.outerHTML = '<button onclick="pwn()">Pwn</button>';
      });
    `, vmOh.ctx, { filename: "<anonymous>" });
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/after-outerhtml-bad", { method: "POST" }));`, vmOh.ctx, { filename: "https://app.example/home" });
    assert.ok(
      (ohByUrl.get("/api/after-outerhtml-bad") || "").includes("ce=1"),
      `Pass-18 #8: Unverified Console outerHTML swap MUST latch ce=1 (got ${ohByUrl.get("/api/after-outerhtml-bad")})`
    );
  }

  // Pass-19 #1 + Pass-20 #11: Prove nonce claim starts BEFORE session expires (controlled Date.now clock + gate):
  // (a) Advancing clock past TTL while awaiting setIfNotExists MUST fail at the commit boundary (403 + X-PS-Rehandshake: 1,
  //     NO X-PS-Next-Canary, NO X-PS-Canary-Ack, NO dispatch, NO store write);
  // (b) Same path WITHOUT advancing clock MUST commit, dispatch, write store, and return a rotated canary!
  {
    const waitClock = (p, ms, lbl) => new Promise((res, rej) => {
      const t = setTimeout(() => rej(new Error(lbl)), ms);
      p.then((v) => { clearTimeout(t); res(v); }, (e) => { clearTimeout(t); rej(e); });
    });
    const origDateNow = Date.now;
    let fakeNow = origDateNow();
    Date.now = () => fakeNow;
    try {
      const expMap = new Map();
      let sessWrites = 0;
      let activeGate = null;
      let gatePredicate = null;
      let onEnterClaim = null;
      const expStore = {
        supportsAbortSignal: true,
        async get(k) { const v = expMap.get(k); return v ? structuredClone(v) : null; },
        async set(k, v) { if (String(k).startsWith("ps:sess:")) sessWrites += 1; expMap.set(k, structuredClone(v)); },
        async delete(k) { expMap.delete(k); },
        async setIfNotExists(k, v) {
          if (activeGate && (!gatePredicate || gatePredicate(String(k)))) {
            if (onEnterClaim) onEnterClaim(String(k));
            await activeGate;
          }
          if (expMap.has(k)) return false;
          expMap.set(k, structuredClone(v));
          return true;
        },
      };
      const mwExp = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass19-commit-expiry-recheck-32b!",
        protectedPaths: ["/api"],
        sessionTtlMs: 45,
        store: expStore,
      });

      // (a) Nonce claim begins while live, then clock advances past 45ms TTL before claim releases ->
      //     MUST leave ZERO :next: journal edges and leave head unchanged!
      const sExp = mwExp.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const sExpRec = mwExp.engine.exportSessionRecord(sExp.sessionId);
      expMap.set(`ps:sess:${sExp.sessionId}`, structuredClone(sExpRec));
      let enteredExp = false;
      let signalEnteredExp;
      let releaseExpClaim;
      const enteredExpP = new Promise((r) => { signalEnteredExp = r; });
      activeGate = new Promise((r) => { releaseExpClaim = r; });
      gatePredicate = (k) => k.startsWith("ps:nonce:");
      onEnterClaim = () => {
        assert.ok(Date.now() < sExpRec.exp, "Pass-20 #11: Nonce claim MUST start BEFORE session expires");
        enteredExp = true;
        signalEnteredExp();
      };
      const tsA = String(Date.now());
      const prfA = mwExp.engine.signRequest({
        sessionKeyHex: sExp.sessionKeyHex, method: "POST", pathWithQuery: "/api/exp",
        body: "{}", seq: 1, ts: tsA, nonce: "exp_delay_nonce_1", canary: sExp.canary, ctx: "ce=0;cdp=0;ug=0;ga=0;ik=0",
      });
      const resExp = { status: 200, headersSent: false, hdrs: {}, setHeader(k, v) { this.hdrs[k.toLowerCase()] = v; }, getHeader(k) { return this.hdrs[k.toLowerCase()] || ""; }, writeHead(c) { this.status = c; }, end() {} };
      let nextExp = false;
      const pExp = mwExp(
        {
          method: "POST", url: "/api/exp", socket: { remoteAddress: "127.0.0.1" },
          headers: {
            "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
            "content-type": "application/json", "x-ps-session": sExp.sessionId, "x-ps-seq": "1",
            "x-ps-ts": tsA, "x-ps-nonce": "exp_delay_nonce_1", "x-ps-canary": sExp.canary, "x-ps-proof": prfA, "x-ps-ctx": "ce=0;cdp=0;ug=0;ga=0;ik=0",
          },
          _body: true, body: {}, rawBody: Buffer.from("{}"),
        },
        resExp,
        (e) => { if (!e) nextExp = true; }
      );
      try {
        await waitClock(enteredExpP, 2000, "Pass-20 #11: Expired-case request never entered setIfNotExists while live");
        fakeNow += 100; // Advance controlled clock past the 45ms TTL before releasing the claim
      } finally {
        releaseExpClaim();
      }
      await waitClock(pExp, 2000, "Pass-20 #11: Expired-case middleware call never settled");
      assert.equal(enteredExp, true, "Pass-20 #11: Nonce claim MUST have started before session expiry");
      assert.equal(nextExp, false, "Pass-19 #1: Expired transition at commit boundary MUST NOT dispatch");
      assert.equal(resExp.status, 403, "Pass-19 #1: Expired transition MUST return 403");
      assert.equal(resExp.hdrs["x-ps-next-canary"], undefined, "Pass-19 #1: Expired transition MUST NOT publish X-PS-Next-Canary");
      assert.equal(resExp.hdrs["x-ps-canary-ack"], undefined, "Pass-19 #1: Expired transition MUST NOT publish X-PS-Canary-Ack");
      assert.equal(resExp.hdrs["x-ps-rehandshake"], "1", "Pass-19 #1: Expired transition MUST emit X-PS-Rehandshake: 1");
      assert.equal(sessWrites, 0, "Pass-19 #1: Expired transition MUST NOT write expired snapshot to extStore");
      assert.deepEqual(
        [...expMap.keys()].filter((k) => k.startsWith(`ps:sess:${sExp.sessionId}:next:`)),
        [],
        "Pass-22 #13: Expired request MUST NOT create any :next: journal edge"
      );
      assert.equal(expMap.get(`ps:sess:${sExp.sessionId}`).lastSeq, 0, "Pass-22 #13: Expired request MUST leave session head unchanged");
      assert.equal(expMap.get(`ps:sess:${sExp.sessionId}`).canary, sExp.canary);

      // (a2) Pass-22 #16: Gate the journal edge write (:next:) itself while live, advance clock past exp while edge write waits ->
      //      MUST leave NO durable :next: edge, leave head unchanged, emit 403 + X-PS-Rehandshake: 1, and NO canary ack!
      const sEdgeExp = mwExp.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const sEdgeExpRec = mwExp.engine.exportSessionRecord(sEdgeExp.sessionId);
      expMap.set(`ps:sess:${sEdgeExp.sessionId}`, structuredClone(sEdgeExpRec));
      let enteredEdgeGate = false;
      let signalEnteredEdge;
      let releaseEdgeGate;
      const enteredEdgeP = new Promise((r) => { signalEnteredEdge = r; });
      activeGate = new Promise((r) => { releaseEdgeGate = r; });
      gatePredicate = (k) => k.startsWith(`ps:sess:${sEdgeExp.sessionId}:next:`);
      onEnterClaim = () => {
        assert.ok(Date.now() < sEdgeExpRec.exp, "Pass-22 #16: Edge write MUST start while session is live");
        enteredEdgeGate = true;
        signalEnteredEdge();
      };
      const tsEdge = String(Date.now());
      const prfEdge = mwExp.engine.signRequest({
        sessionKeyHex: sEdgeExp.sessionKeyHex, method: "POST", pathWithQuery: "/api/exp-edge",
        body: "{}", seq: 1, ts: tsEdge, nonce: "exp_edge_delay_1", canary: sEdgeExp.canary, ctx: "ce=0;cdp=0;ug=0;ga=0;ik=0",
      });
      const resEdge = { status: 200, headersSent: false, hdrs: {}, setHeader(k, v) { this.hdrs[k.toLowerCase()] = v; }, getHeader(k) { return this.hdrs[k.toLowerCase()] || ""; }, writeHead(c) { this.status = c; }, end() {} };
      let nextEdge = false;
      const pEdge = mwExp(
        {
          method: "POST", url: "/api/exp-edge", socket: { remoteAddress: "127.0.0.1" },
          headers: {
            "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
            "content-type": "application/json", "x-ps-session": sEdgeExp.sessionId, "x-ps-seq": "1",
            "x-ps-ts": tsEdge, "x-ps-nonce": "exp_edge_delay_1", "x-ps-canary": sEdgeExp.canary, "x-ps-proof": prfEdge, "x-ps-ctx": "ce=0;cdp=0;ug=0;ga=0;ik=0",
          },
          _body: true, body: {}, rawBody: Buffer.from("{}"),
        },
        resEdge,
        (e) => { if (!e) nextEdge = true; }
      );
      try {
        await waitClock(enteredEdgeP, 2000, "Pass-22 #16: Edge-expiry request never entered :next: edge write");
        fakeNow += 100; // Expire session while journal edge write is in flight!
      } finally {
        releaseEdgeGate();
      }
      await waitClock(pEdge, 2000, "Pass-22 #16: Edge-expiry middleware call never settled");
      assert.equal(enteredEdgeGate, true, "Pass-22 #16: Edge write gate MUST have been entered before expiry");
      assert.equal(nextEdge, false, "Pass-22 #16: Transition expiring during edge write MUST NOT dispatch");
      assert.equal(resEdge.status, 403);
      assert.equal(resEdge.hdrs["x-ps-next-canary"], undefined, "Pass-22 #16: Expired edge write MUST NOT emit X-PS-Next-Canary");
      assert.equal(resEdge.hdrs["x-ps-canary-ack"], undefined, "Pass-22 #16: Expired edge write MUST NOT emit X-PS-Canary-Ack");
      assert.equal(resEdge.hdrs["x-ps-rehandshake"], "1", "Pass-22 #16: Expired edge write MUST emit X-PS-Rehandshake: 1");
      assert.deepEqual(
        [...expMap.keys()].filter((k) => k.startsWith(`ps:sess:${sEdgeExp.sessionId}:next:`)),
        [],
        "Pass-22 #16: Expired edge write MUST NOT leave a durable :next: edge in store"
      );
      assert.equal(expMap.get(`ps:sess:${sEdgeExp.sessionId}`).lastSeq, 0, "Pass-22 #16: Expired edge write MUST leave head unchanged");

      // (b) Same gated path WITHOUT advancing the clock MUST commit, dispatch, emit a rotated canary, and record that canary in the :next: edge!
      const sLive = mwExp.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const sLiveRec = mwExp.engine.exportSessionRecord(sLive.sessionId);
      expMap.set(`ps:sess:${sLive.sessionId}`, structuredClone(sLiveRec));
      let signalEnteredLive;
      let releaseLiveClaim;
      const enteredLiveP = new Promise((r) => { signalEnteredLive = r; });
      activeGate = new Promise((r) => { releaseLiveClaim = r; });
      gatePredicate = (k) => k.startsWith(`ps:sess:${sLive.sessionId}:next:`);
      onEnterClaim = () => {
        assert.ok(Date.now() < sLiveRec.exp, "Pass-20 #11: Live-case edge write MUST start while session is live");
        signalEnteredLive();
      };
      const tsB = String(Date.now());
      const prfB = mwExp.engine.signRequest({
        sessionKeyHex: sLive.sessionKeyHex, method: "POST", pathWithQuery: "/api/exp-live",
        body: "{}", seq: 1, ts: tsB, nonce: "exp_delay_nonce_live", canary: sLive.canary, ctx: "ce=0;cdp=0;ug=0;ga=0;ik=0",
      });
      const resLive = { status: 200, headersSent: false, hdrs: {}, setHeader(k, v) { this.hdrs[k.toLowerCase()] = v; }, getHeader(k) { return this.hdrs[k.toLowerCase()] || ""; }, writeHead(c) { this.status = c; }, end() {} };
      let nextLive = false;
      const pLive = mwExp(
        {
          method: "POST", url: "/api/exp-live", socket: { remoteAddress: "127.0.0.1" },
          headers: {
            "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
            "content-type": "application/json", "x-ps-session": sLive.sessionId, "x-ps-seq": "1",
            "x-ps-ts": tsB, "x-ps-nonce": "exp_delay_nonce_live", "x-ps-canary": sLive.canary, "x-ps-proof": prfB, "x-ps-ctx": "ce=0;cdp=0;ug=0;ga=0;ik=0",
          },
          _body: true, body: {}, rawBody: Buffer.from("{}"),
        },
        resLive,
        (e) => { if (!e) nextLive = true; }
      );
      try {
        await waitClock(enteredLiveP, 2000, "Pass-20 #11: Live-case request never entered :next: edge write");
        // Clock NOT advanced: session stays live across commit boundary
      } finally {
        releaseLiveClaim();
      }
      await waitClock(pLive, 2000, "Pass-20 #11: Live-case middleware call never settled");
      assert.equal(nextLive, true, "Pass-20 #11: Live session MUST dispatch through middleware");
      assert.equal(resLive.status, 200, "Pass-20 #11: Live session MUST stay HTTP 200");
      assert.ok(resLive.hdrs["x-ps-next-canary"] && resLive.hdrs["x-ps-next-canary"] !== sLive.canary, "Pass-20 #11: Live session MUST emit rotated X-PS-Next-Canary");
      assert.ok(resLive.hdrs["x-ps-canary-ack"], "Pass-20 #11: Live session MUST emit X-PS-Canary-Ack");
      assert.ok(sessWrites > 0, "Pass-20 #11: Live session MUST persist updated session state to extStore");
      const liveEdge = expMap.get(`ps:sess:${sLive.sessionId}:next:0:${sLive.canary}`);
      assert.ok(liveEdge, "Pass-22 #13: Live control MUST create durable :next: journal edge");
      assert.equal(liveEdge.canary, resLive.hdrs["x-ps-next-canary"], "Pass-22 #13: Live journal edge MUST record the exact canary returned to caller");
    } finally {
      Date.now = origDateNow;
    }
  }

  // Pass-19 #2: Store-backed below-threshold detection MUST defer onDetect until claim+commit settle (emitting ONCE with final verdict
  // and omitting uncommitted nextCanary on replay!), while non-store middleware retains inline telemetry!
  {
    const eventsStore = [];
    const replayMap = new Map();
    const mwTelStore = createProxySnareMiddleware({
      mode: "strict",
      secret: "pass19-defer-telemetry-store-32b",
      protectedPaths: ["/api"],
      blockConsoleEval: false, // ce=1 scores +2 (< threshold 6), so inspectRequest returns blocked:false + proposed nextCanary!
      store: {
        supportsAbortSignal: true,
        async get(k) { const v = replayMap.get(k); return v ? structuredClone(v) : null; },
        async set(k, v) { replayMap.set(k, structuredClone(v)); },
        async setIfNotExists(k, v) { if (replayMap.has(k)) return false; replayMap.set(k, structuredClone(v)); return true; },
      },
      onDetect: (ev) => eventsStore.push(ev),
    });
    const sT = mwTelStore.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    replayMap.set(`ps:sess:${sT.sessionId}`, structuredClone(mwTelStore.engine.exportSessionRecord(sT.sessionId)));
    // Pre-claim the nonce on another worker so store claim rejects as REPEATER_NONCE_REPLAYED!
    replayMap.set(`ps:nonce:${sT.sessionId}:tel_replayed_nonce_1`, 1);
    const ts = String(Date.now());
    const ctxCe1 = "ce=1;cdp=0;ug=0;ga=0;ik=0";
    const prf = mwTelStore.engine.signRequest({
      sessionKeyHex: sT.sessionKeyHex, method: "POST", pathWithQuery: "/api/tel",
      body: "{}", seq: 1, ts, nonce: "tel_replayed_nonce_1", canary: sT.canary, ctx: ctxCe1,
    });
    const resTel = { status: 200, headersSent: false, hdrs: {}, setHeader(k, v) { this.hdrs[k.toLowerCase()] = v; }, getHeader(k) { return this.hdrs[k.toLowerCase()] || ""; }, writeHead(c) { this.status = c; }, end() {} };
    await mwTelStore(
      {
        method: "POST", url: "/api/tel", socket: { remoteAddress: "127.0.0.1" },
        headers: {
          "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
          "content-type": "application/json", "x-ps-session": sT.sessionId, "x-ps-seq": "1",
          "x-ps-ts": ts, "x-ps-nonce": "tel_replayed_nonce_1", "x-ps-canary": sT.canary, "x-ps-proof": prf, "x-ps-ctx": ctxCe1,
        },
        _body: true, body: {}, rawBody: Buffer.from("{}"),
      },
      resTel,
      () => {}
    );
    assert.equal(resTel.status, 403);
    assert.equal(eventsStore.length, 1, `Pass-19 #2: Store-backed onDetect MUST fire exactly ONCE after settlement (got ${eventsStore.length})`);
    assert.equal(eventsStore[0].blocked, true, "Pass-19 #2: Settled onDetect event MUST reflect final blocked replay verdict");
    assert.equal(eventsStore[0].nextCanary, null, "Pass-19 #2: Settled onDetect MUST NOT report uncommitted nextCanary");
    assert.ok(eventsStore[0].reasons.some((r) => r.code === "REPEATER_NONCE_REPLAYED"));

    // Non-store middleware still emits inline telemetry for below-threshold score > 0
    const eventsInline = [];
    const mwTelInline = createProxySnareMiddleware({
      mode: "strict",
      secret: "pass19-inline-telemetry-nostore!",
      protectedPaths: ["/api"],
      blockConsoleEval: false,
      onDetect: (ev) => eventsInline.push(ev),
    });
    const sI = mwTelInline.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    const prfI = mwTelInline.engine.signRequest({
      sessionKeyHex: sI.sessionKeyHex, method: "POST", pathWithQuery: "/api/tel-in",
      body: "{}", seq: 1, ts, nonce: "tel_inline_nonce_1", canary: sI.canary, ctx: ctxCe1,
    });
    await mwTelInline(
      {
        method: "POST", url: "/api/tel-in", socket: { remoteAddress: "127.0.0.1" },
        headers: {
          "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
          "content-type": "application/json", "x-ps-session": sI.sessionId, "x-ps-seq": "1",
          "x-ps-ts": ts, "x-ps-nonce": "tel_inline_nonce_1", "x-ps-canary": sI.canary, "x-ps-proof": prfI, "x-ps-ctx": ctxCe1,
        },
        _body: true, body: {}, rawBody: Buffer.from("{}"),
      },
      { status: 200, headersSent: false, hdrs: {}, setHeader() {}, getHeader() { return ""; }, writeHead(c) { this.status = c; }, end() {} },
      () => {}
    );
    assert.equal(eventsInline.length, 1, "Pass-19 #2: Non-store middleware MUST preserve inline telemetry");
    assert.equal(eventsInline[0].blocked, false);
    assert.ok(eventsInline[0].nextCanary, "Pass-19 #2: Non-store committed transition MUST retain nextCanary");
  }

  // Pass-19 #3: setIfNotExists returning false MUST NOT cache a fresh local nonceTtlMs; after store key expires,
  // a locally detected repeat MUST STILL hit extStore.setIfNotExists to repair the durable burn!
  {
    const nMap = new Map();
    let setIfCalls3 = 0;
    const store3 = {
      supportsAbortSignal: true,
      async get(k) { const v = nMap.get(k); return v ? structuredClone(v) : null; },
      async set(k, v) { nMap.set(k, structuredClone(v)); },
      async setIfNotExists(k, v) {
        if (String(k).startsWith("ps:nonce:")) setIfCalls3 += 1;
        if (nMap.has(k)) return false;
        nMap.set(k, structuredClone(v));
        return true;
      },
    };
    const mw3 = createProxySnareMiddleware({
      mode: "strict",
      secret: "pass19-false-insert-no-ttl-cache!",
      protectedPaths: ["/api"],
      store: store3,
      nonceTtlMs: 200,
    });
    const s3 = mw3.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    nMap.set(`ps:sess:${s3.sessionId}`, structuredClone(mw3.engine.exportSessionRecord(s3.sessionId)));
    const nKey3 = `ps:nonce:${s3.sessionId}:existing_short_ttl_1`;
    nMap.set(nKey3, 1); // Already exists in store (about to expire)
    const ts = String(Date.now());
    const prf3 = mw3.engine.signRequest({
      sessionKeyHex: s3.sessionKeyHex, method: "POST", pathWithQuery: "/api/r3",
      body: "{}", seq: 1, ts, nonce: "existing_short_ttl_1", canary: s3.canary, ctx: "ce=0;cdp=0;ug=0;ga=0;ik=0",
    });
    const mkR3 = () => ({
      method: "POST", url: "/api/r3", socket: { remoteAddress: "127.0.0.1" },
      headers: {
        "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
        "content-type": "application/json", "x-ps-session": s3.sessionId, "x-ps-seq": "1",
        "x-ps-ts": ts, "x-ps-nonce": "existing_short_ttl_1", "x-ps-canary": s3.canary, "x-ps-proof": prf3, "x-ps-ctx": "ce=0;cdp=0;ug=0;ga=0;ik=0",
      },
      _body: true, body: {}, rawBody: Buffer.from("{}"),
    });
    const mkRes3 = () => ({ status: 0, headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead(c) { this.status = c; }, end() {} });
    // Attempt 1: local miss, store returns false (already exists) -> caches only conservative short existence TTL (<= 50ms), NOT full 200ms TTL!
    await mw3(mkR3(), mkRes3(), () => {});
    assert.equal(setIfCalls3, 1);
    // Immediate replay within conservative TTL avoids redundant store call while staying blocked!
    const resImm = mkRes3();
    await mw3(mkR3(), resImm, () => {});
    assert.equal(resImm.status, 403);
    assert.equal(setIfCalls3, 1, "Pass-42 #4: Immediate replay within conservative conflict TTL skips redundant store check");
    // Simulate the existing short-TTL key expiring in the shared store and wait past conservative conflict TTL (50ms < 200ms)!
    nMap.delete(nKey3);
    await new Promise((r) => setTimeout(r, 70));
    // Attempt 3: local replay detected after conservative TTL expiry -> repair MUST re-insert into extStore!
    await mw3(mkR3(), mkRes3(), () => {});
    assert.equal(setIfCalls3, 2, "Pass-19 #3: Rejected false insert MUST NOT skip durable repair after conservative expiry");
    assert.equal(nMap.has(nKey3), true, "Pass-19 #3: Durable repair MUST re-persist expired nonce in extStore");
  }

  // Pass-19 #5: Plain-HTTP OPTIONS CORS preflight exception MUST require BOTH Sec-Fetch-Site and Sec-Fetch-Mode absent;
  // Sec-Fetch-Site present with Sec-Fetch-Mode absent MUST NOT bypass proof verification!
  {
    const eng5 = createProxySnareEngine({ mode: "strict", secret: "pass19-preflight-fetch-meta-32b!", protectedPaths: ["/api"] });
    const baseOpts = {
      method: "OPTIONS",
      url: "/api/pay",
      body: "",
      ip: "127.0.0.1",
      isTrustworthyOrigin: false,
    };
    const bothAbsent = eng5.inspectRequest({
      ...baseOpts,
      headers: {
        host: "api.local:3000",
        origin: "http://web.local:3000",
        "user-agent": CHROME_UA,
        "access-control-request-method": "POST",
      },
    });
    assert.equal(bothAbsent.blocked, false, "Pass-19 #5: Plain-HTTP preflight with BOTH Sec-Fetch-Site & Sec-Fetch-Mode absent MUST remain allowed");
    const explicitCors = eng5.inspectRequest({
      ...baseOpts,
      isTrustworthyOrigin: true,
      headers: {
        host: "api.example",
        origin: "https://web.example",
        "user-agent": CHROME_UA,
        "access-control-request-method": "POST",
        "sec-fetch-site": "cross-site",
        "sec-fetch-mode": "cors",
      },
    });
    assert.equal(explicitCors.blocked, false, "Pass-19 #5: Explicit Sec-Fetch-Mode: cors preflight MUST remain allowed");
    const siteOnly = eng5.inspectRequest({
      ...baseOpts,
      headers: {
        host: "api.local:3000",
        origin: "http://web.local:3000",
        "user-agent": CHROME_UA,
        "access-control-request-method": "POST",
        "sec-fetch-site": "cross-site",
      },
    });
    assert.equal(siteOnly.blocked, true, "Pass-19 #5: Plain-HTTP OPTIONS with Sec-Fetch-Site present & Sec-Fetch-Mode absent MUST NOT bypass proof verification");
  }

  // Pass-19 #6: Slow extStore.get returning stale seq=4 completing after live session advanced to seq=5 MUST NOT downgrade live session!
  {
    const s6Map = new Map();
    let releaseSlowGet;
    let enteredSlowGet;
    const slowGetGate = new Promise((r) => { releaseSlowGet = r; });
    const enteredSlowGetP = new Promise((r) => { enteredSlowGet = r; });
    let getCount6 = 0;
    const store6 = {
      supportsAbortSignal: true,
      async get(k) {
        const v = s6Map.get(k);
        const snap = v ? structuredClone(v) : null;
        if (String(k).startsWith("ps:sess:") && !String(k).includes(":next:")) {
          getCount6 += 1;
          if (getCount6 === 1) {
            enteredSlowGet();
            await slowGetGate;
          }
        }
        return snap;
      },
      async set(k, v) { s6Map.set(k, structuredClone(v)); },
      async setIfNotExists(k, v) { if (s6Map.has(k)) return false; s6Map.set(k, structuredClone(v)); return true; },
    };
    const mw6 = createProxySnareMiddleware({
      mode: "strict",
      secret: "pass19-no-downgrade-live-snap-32",
      protectedPaths: ["/api"],
      store: store6,
    });
    const s6 = mw6.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    const rec4 = { ...mw6.engine.exportSessionRecord(s6.sessionId), lastSeq: 4, canary: "4".repeat(32) };
    const rec5 = { ...rec4, lastSeq: 5, canary: "5".repeat(32) };
    mw6.engine.importSessionRecord(rec4);
    s6Map.set(`ps:sess:${s6.sessionId}`, structuredClone(rec4));
    const ts = String(Date.now());
    const prf6 = mw6.engine.signRequest({
      sessionKeyHex: s6.sessionKeyHex, method: "POST", pathWithQuery: "/api/s6",
      body: "{}", seq: 5, ts, nonce: "slow_get_nonce_1", canary: rec4.canary, ctx: "ce=0;cdp=0;ug=0;ga=0;ik=0",
    });
    const pSlow = mw6(
      {
        method: "POST", url: "/api/s6", socket: { remoteAddress: "127.0.0.1" },
        headers: {
          "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
          "content-type": "application/json", "x-ps-session": s6.sessionId, "x-ps-seq": "5",
          "x-ps-ts": ts, "x-ps-nonce": "slow_get_nonce_1", "x-ps-canary": rec4.canary, "x-ps-proof": prf6, "x-ps-ctx": "ce=0;cdp=0;ug=0;ga=0;ik=0",
        },
        _body: true, body: {}, rawBody: Buffer.from("{}"),
      },
      { status: 0, headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead(c) { this.status = c; }, end() {} },
      () => {}
    );
    const waitSlow = (p, ms, lbl) => new Promise((res, rej) => {
      const t = setTimeout(() => rej(new Error(lbl)), ms);
      p.then((v) => { clearTimeout(t); res(v); }, (e) => { clearTimeout(t); rej(e); });
    });
    try {
      await waitSlow(enteredSlowGetP, 2000, "Pass-20 #13: slow seq=4 store read never started");
      // Advance live session to seq=5 BEFORE the slow seq=4 store read returns!
      mw6.engine.importSessionRecord(rec5);
    } finally {
      releaseSlowGet();
    }
    await waitSlow(pSlow, 2000, "Pass-20 #13: slow seq=4 middleware request never settled");
    const liveAfter = mw6.engine.exportSessionRecord(s6.sessionId);
    assert.equal(liveAfter.lastSeq, 5, "Pass-19 #6: Slow seq=4 store lookup MUST NOT downgrade live seq=5 session!");
    assert.equal(liveAfter.canary, rec5.canary);
  }

  // Pass-19 #7 & Pass-22 #14 (same-seq collision): Both workers MUST reach compareAndSet with identical (seq=4, canary)
  // BEFORE either write executes; then release both and assert exactly ONE winner dispatches!
  {
    const casSameMap = new Map();
    const casArrivals = [];
    let releaseCasBoth;
    const casBarrierP = new Promise((r) => { releaseCasBoth = r; });
    const casSameStore = {
      supportsAbortSignal: true,
      async get(k) { const v = casSameMap.get(k); return v ? structuredClone(v) : null; },
      async set(k, v) { casSameMap.set(k, structuredClone(v)); },
      async setIfNotExists(k, v) { if (casSameMap.has(k)) return false; casSameMap.set(k, structuredClone(v)); return true; },
      async compareAndSet(k, expectedPrev, v) {
        casArrivals.push({
          seq: expectedPrev ? expectedPrev.lastSeq : null,
          canary: expectedPrev ? expectedPrev.canary : null,
        });
        if (casArrivals.length === 2) releaseCasBoth();
        await new Promise((res, rej) => {
          const tm = setTimeout(() => rej(new Error("Pass-22 #14: Both workers did not reach compareAndSet concurrently")), 2000);
          casBarrierP.then(() => { clearTimeout(tm); res(); }, (e) => { clearTimeout(tm); rej(e); });
        });
        const cur = casSameMap.get(k) || null;
        if ((cur ? cur.lastSeq : -1) !== (expectedPrev ? expectedPrev.lastSeq : -1)) return false;
        if (cur && expectedPrev && cur.canary !== expectedPrev.canary) return false;
        casSameMap.set(k, structuredClone(v));
        return true;
      },
    };
    const secretSame = "pass19-same-seq-cas-conflict-32b";
    const mwS1 = createProxySnareMiddleware({ mode: "strict", secret: secretSame, protectedPaths: ["/api"], store: casSameStore });
    const mwS2 = createProxySnareMiddleware({ mode: "strict", secret: secretSame, protectedPaths: ["/api"], store: casSameStore });
    const sSame = mwS1.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    const recBase = { ...mwS1.engine.exportSessionRecord(sSame.sessionId), lastSeq: 4 };
    mwS1.engine.importSessionRecord(recBase);
    casSameMap.set(`ps:sess:${sSame.sessionId}`, structuredClone(recBase));
    const ts = String(Date.now());
    const mkSameReq = (nonce) => {
      const prf = mwS1.engine.signRequest({
        sessionKeyHex: sSame.sessionKeyHex, method: "POST", pathWithQuery: "/api/same5",
        body: "{}", seq: 5, ts, nonce, canary: recBase.canary, ctx: "ce=0;cdp=0;ug=0;ga=0;ik=0",
      });
      return {
        method: "POST", url: "/api/same5", socket: { remoteAddress: "127.0.0.1" },
        headers: {
          "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
          "content-type": "application/json", "x-ps-session": sSame.sessionId, "x-ps-seq": "5",
          "x-ps-ts": ts, "x-ps-nonce": nonce, "x-ps-canary": recBase.canary, "x-ps-proof": prf, "x-ps-ctx": "ce=0;cdp=0;ug=0;ga=0;ik=0",
        },
        _body: true, body: {}, rawBody: Buffer.from("{}"),
      };
    };
    const mkResSame = () => ({ status: 200, headersSent: false, hdrs: {}, setHeader(k, v) { this.hdrs[k.toLowerCase()] = v; }, getHeader(k) { return this.hdrs[k.toLowerCase()] || ""; }, writeHead(c) { this.status = c; }, end() {} });
    const r1 = mkResSame(); const r2 = mkResSame();
    let d1 = 0; let d2 = 0;
    await Promise.all([
      mwS1(mkSameReq("same_seq5_nonce_1"), r1, (e) => { if (!e) d1 += 1; }),
      mwS2(mkSameReq("same_seq5_nonce_2"), r2, (e) => { if (!e) d2 += 1; }),
    ]);
    assert.equal(casArrivals.length, 2, "Pass-22 #14: Both workers MUST arrive at compareAndSet concurrently");
    assert.deepEqual(casArrivals, [
      { seq: 4, canary: recBase.canary },
      { seq: 4, canary: recBase.canary },
    ], "Pass-22 #14: Both workers MUST inspect and supply identical expected predecessor (seq=4, canary)");
    assert.equal(d1 + d2, 1, `Pass-19 #7: Concurrent same-seq (5 vs 5) requests MUST dispatch exactly ONCE (d1=${d1}, d2=${d2})`);
    const loser = d1 === 1 ? r2 : r1;
    assert.equal(loser.status, 403, "Pass-19 #7: Losing same-seq request MUST receive 403");
    assert.equal(loser.hdrs["x-ps-next-canary"], undefined, "Pass-19 #7: Losing same-seq request MUST NOT receive winner canary");
  }

  // Pass-19 #8: Detached observed shadow root (isConnected === false) MUST verify writes via observer registration
  // (verified component stays ce=0; unverified Console write still latches ce=1)!
  {
    const srByUrl = new Map();
    const vmSr = makeVm31({
      initInlineScripts: true,
      rtEntries: [{ name: "https://app.example/comp.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 1200 }],
      onFetch: (u, init) => { srByUrl.set(new URL(String(u), "https://app.example").pathname, init.headers.get("X-PS-Ctx") || ""); },
    });
    await vm.runInContext(`
      Promise.resolve().then(() => {
        const detachedHost = document.createElement("div");
        detachedHost.isConnected = false;
        const sr = detachedHost.attachShadow({ mode: "open" });
        sr.isConnected = false;
        globalThis.__detachedSr = sr;
        sr.innerHTML = '<img onerror="fetch(\\'/api/ok\\')">';
      });
    `, vmSr.ctx, { filename: "https://app.example/comp.js" });
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/after-detached-sr-ok", { method: "POST" }));`, vmSr.ctx, { filename: "https://app.example/home" });
    assert.ok(
      (srByUrl.get("/api/after-detached-sr-ok") || "").includes("ce=0"),
      `Pass-19 #8: Verified component innerHTML on detached observed shadow root MUST keep ce=0 (got ${srByUrl.get("/api/after-detached-sr-ok")})`
    );
    await vm.runInContext(`
      Promise.resolve().then(() => {
        globalThis.__detachedSr.innerHTML = '<img onerror="fetch(\\'/api/pwn\\')">';
      });
    `, vmSr.ctx, { filename: "<anonymous>" });
    assert.equal(vmSr.ctx.__detachedSr._moRecords.length, 2, "Pass-25 #6: Two ShadowRoot.innerHTML writes MUST emit two childList records");
    const srRepRec = vmSr.ctx.__detachedSr._moRecords[1];
    assert.equal(srRepRec.removedNodes.length, 1, "Pass-25 #6: Second ShadowRoot.innerHTML write MUST report removed child");
    assert.equal(srRepRec.addedNodes.length, 1, "Pass-25 #6: Second ShadowRoot.innerHTML write MUST report replacement child");
    assert.equal(srRepRec.removedNodes[0].getAttribute("onerror"), "fetch('/api/ok')");
    assert.equal(srRepRec.addedNodes[0].getAttribute("onerror"), "fetch('/api/pwn')");
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/after-detached-sr-bad", { method: "POST" }));`, vmSr.ctx, { filename: "https://app.example/home" });
    assert.ok(
      (srByUrl.get("/api/after-detached-sr-bad") || "").includes("ce=1"),
      `Pass-19 #8: Unverified Console innerHTML on detached observed shadow root MUST still latch ce=1 (got ${srByUrl.get("/api/after-detached-sr-bad")})`
    );
  }
  });

  await t.test("XHR rehandshake-abort, invalid-open preservation & durable journal cap", async () => {
  // Pass-19 #9 & #10: (a) XHR abort() during rehandshake signing emits abort + loadend and stops retry;
  // (b) Throwing open("GET", "http://[") preserves active streaming XHR + metadata; valid open() exposes new metadata to sync OPENED handler!
  {
    let resolveInner1;
    const inner1Started = new Promise((r) => { resolveInner1 = r; });
    const innerInstances = [];
    const vmXhr19 = makeVm31({
      initInlineScripts: false,
      preLoadHook: `
        class EvTgt19 {
          constructor() { this._l = new Map(); }
          addEventListener(t, fn) { if (!this._l.has(t)) this._l.set(t, []); this._l.get(t).push(fn); }
          removeEventListener(t, fn) { if (this._l.has(t)) this._l.set(t, this._l.get(t).filter((x) => x !== fn)); }
          dispatchEvent(ev) {
            const h = this["on" + ev.type];
            if (typeof h === "function") h.call(this, ev);
            for (const fn of (this._l.get(ev.type) || []).slice()) fn.call(this, ev);
            return true;
          }
        }
        class ProgressEvent { constructor(t) { this.type = t; } }
        class XMLHttpRequest extends EvTgt19 {
          constructor() { super(); this.readyState = 0; this.status = 0; this.statusText = ""; this.responseText = ""; this.response = ""; this.responseURL = ""; this.responseType = ""; this.timeout = 0; this.withCredentials = false; this.upload = new EvTgt19(); this._h = []; this._aborted = false; }
          open(m, u, a = true) {
            if (String(u).includes("http://[")) throw new SyntaxError("Invalid URL");
            const prevState = this.readyState;
            this._m = m; this._u = u; this._a = a; this._h = [];
            this.readyState = 1;
            if (prevState !== 1) this.dispatchEvent(new Event("readystatechange"));
          }
          setRequestHeader(k, v) { this._h.push([k, v]); }
          abort() { this._aborted = true; }
          getResponseHeader(n) { return this._respHdrs ? (this._respHdrs[String(n).toLowerCase()] || null) : null; }
          getAllResponseHeaders() { return ""; }
          send() {
            globalThis.__onInner19Send(this);
          }
        }
        globalThis.ProgressEvent = ProgressEvent;
        globalThis.XMLHttpRequest = XMLHttpRequest;
      `,
    });
    // Test #10: active streaming XHR rejects bad open("GET", "http://[") without interrupting stream,
    // and valid open() exposes new metadata to sync OPENED listener!
    vmXhr19.ctx.__onInner19Send = (inst) => {
      innerInstances.push(inst);
      if (innerInstances.length === 1) resolveInner1();
    };
    const waitXhr19 = (p, ms, lbl) => new Promise((res, rej) => {
      const t = setTimeout(() => rej(new Error(lbl)), ms);
      p.then((v) => { clearTimeout(t); res(v); }, (e) => { clearTimeout(t); rej(e); });
    });
    const x10 = new vmXhr19.ctx.XMLHttpRequest();
    const x10Evs = [];
    let openedNotifications = 0;
    x10.addEventListener("load", () => x10Evs.push(`load:${x10.status}:${x10.responseText}`));
    x10.onreadystatechange = () => {
      if (x10.readyState === 1) openedNotifications += 1;
    };
    x10.open("POST", "/api/stream10");
    assert.equal(openedNotifications, 1, "Pass-21 #3: Initial open() (UNSENT->OPENED) MUST notify readystatechange exactly once");
    x10.send("{}");
    await waitXhr19(inner1Started, 2000, "Pass-21 #4: First protected XHR send (/api/stream10) stalled");
    const inner10 = innerInstances[0];
    inner10.status = 200;
    inner10.readyState = 2;
    inner10._respHdrs = { "x-ps-next-canary": "b".repeat(32) };
    inner10.dispatchEvent(new vmXhr19.ctx.Event("readystatechange"));
    inner10.readyState = 3;
    inner10.responseText = "chunk1";
    inner10.response = "chunk1";
    inner10.dispatchEvent(new vmXhr19.ctx.Event("readystatechange"));
    assert.equal(x10.readyState, 3);
    assert.throws(() => x10.open("GET", "http://["), /Invalid URL/, "Pass-19 #10: Invalid URL in open() MUST throw");
    assert.equal(inner10._aborted, false, "Pass-19 #10: Rejected open() MUST NOT abort active inner XHR");
    assert.equal(x10.readyState, 3, "Pass-19 #10: Rejected open() MUST preserve active streaming readyState");
    assert.equal(x10.responseText, "chunk1", "Pass-19 #10: Rejected open() MUST preserve active streaming responseText");
    // Original stream finishes cleanly to load + loadend!
    inner10.readyState = 4;
    inner10.responseText = "chunk1+chunk2";
    inner10.response = "chunk1+chunk2";
    inner10.dispatchEvent(new vmXhr19.ctx.Event("readystatechange"));
    inner10.dispatchEvent(new vmXhr19.ctx.ProgressEvent("load"));
    inner10.dispatchEvent(new vmXhr19.ctx.ProgressEvent("loadend"));
    assert.deepEqual(x10Evs, ["load:200:chunk1+chunk2"], "Pass-19 #10: Active streaming XHR MUST complete after rejected open()");

    // Valid open() exposes new metadata to synchronous OPENED readystatechange listener even though
    // native outer XHR remained OPENED (guard MUST emit logical DONE->OPENED readystatechange once!).
    let resolveInner2;
    const inner2Started = new Promise((r) => { resolveInner2 = r; });
    vmXhr19.ctx.__onInner19Send = (inst) => { innerInstances.push(inst); resolveInner2(); };
    let reopenNotifications = 0;
    x10.onreadystatechange = () => {
      if (x10.readyState === 1) {
        reopenNotifications += 1;
        x10.setRequestHeader("X-Sync-Opened", "from-opened");
      }
    };
    x10.open("POST", "/api/after-opened");
    assert.equal(reopenNotifications, 1, "Pass-21 #3: Logical DONE->OPENED reopen MUST notify readystatechange exactly once");
    x10.send("{}");
    await waitXhr19(inner2Started, 2000, "Pass-21 #4: Reopened protected XHR send (/api/after-opened) stalled");
    const inner10b = innerInstances[innerInstances.length - 1];
    assert.ok(
      inner10b._h.some(([k, v]) => k === "X-Sync-Opened" && v === "from-opened"),
      `Pass-19 #10: Header set inside synchronous OPENED handler MUST attach to new request (got ${JSON.stringify(inner10b._h)})`
    );

    // Test #9: Abort protected XHR while retry is awaiting ensureSession(true) (innerXhr===null && queued===false)
    let rehsStarted;
    let releaseRehs9;
    const rehsStartedP = new Promise((r) => { rehsStarted = r; });
    const rehsGate9 = new Promise((r) => { releaseRehs9 = r; });
    let resolveRehsInner1;
    const rehsInner1P = new Promise((r) => { resolveRehsInner1 = r; });
    const rehsInners = [];
    const vmXhr9 = makeVm31({
      initInlineScripts: false,
      preLoadHook: `
        const __origFetch9 = globalThis.fetch;
        let __hsCalls9 = 0;
        const __wrappedFetch9 = async function fetch(u, i) {
          if (String(u).endsWith("/__proxysnare/handshake")) {
            __hsCalls9 += 1;
            if (__hsCalls9 === 2) {
              globalThis.__onRehs2Enter();
              await globalThis.__rehs2Gate;
            }
          }
          return __origFetch9(u, i);
        };
        _nativeRefs.add(__wrappedFetch9);
        globalThis.fetch = __wrappedFetch9;
        class EvTgt9 {
          constructor() { this._l = new Map(); }
          addEventListener(t, fn) { if (!this._l.has(t)) this._l.set(t, []); this._l.get(t).push(fn); }
          removeEventListener(t, fn) { if (this._l.has(t)) this._l.set(t, this._l.get(t).filter((x) => x !== fn)); }
          dispatchEvent(ev) {
            const h = this["on" + ev.type];
            if (typeof h === "function") h.call(this, ev);
            for (const fn of (this._l.get(ev.type) || []).slice()) fn.call(this, ev);
            return true;
          }
        }
        class ProgressEvent { constructor(t) { this.type = t; } }
        class XMLHttpRequest extends EvTgt9 {
          constructor() { super(); this.readyState = 0; this.status = 0; this.statusText = ""; this.responseText = ""; this.response = ""; this.responseURL = ""; this.responseType = ""; this.timeout = 0; this.withCredentials = false; this.upload = new EvTgt9(); this._sentHdrs = {}; }
          open(m, u, a = true) { this._m = m; this._u = u; this._a = a; this.readyState = 1; }
          setRequestHeader(k, v) { this._sentHdrs[String(k).toLowerCase()] = String(v); }
          abort() {}
          getResponseHeader(n) { return this._respHdrs ? (this._respHdrs[String(n).toLowerCase()] || null) : null; }
          getAllResponseHeaders() { return ""; }
          send() { globalThis.__onInner9Send(this); }
        }
        globalThis.ProgressEvent = ProgressEvent;
        globalThis.XMLHttpRequest = XMLHttpRequest;
      `,
    });
    vmXhr9.ctx.__onRehs2Enter = () => rehsStarted();
    vmXhr9.ctx.__rehs2Gate = rehsGate9;
    vmXhr9.ctx.__onInner9Send = (inst) => { rehsInners.push(inst); if (rehsInners.length === 1) resolveRehsInner1(); };
    const x9 = new vmXhr9.ctx.XMLHttpRequest();
    const x9Evs = [];
    for (const ev of ["abort", "loadend", "load", "error"]) x9.addEventListener(ev, () => x9Evs.push(ev));
    x9.open("POST", "/api/rehs-abort");
    x9.send("{}");
    try {
      await waitXhr19(rehsInner1P, 2000, "Pass-22 #11: first inner XHR never sent during rehandshake abort test");
      // Trigger 403 X-PS-Rehandshake: 1 on first inner XHR -> clears innerXhr and awaits ensureSession(true)!
      rehsInners[0].status = 403;
      rehsInners[0].readyState = 2;
      rehsInners[0]._respHdrs = { "x-ps-rehandshake": "1" };
      rehsInners[0].dispatchEvent(new vmXhr9.ctx.Event("readystatechange"));
      await waitXhr19(rehsStartedP, 2000, "Pass-22 #11: second handshake never started after 403 X-PS-Rehandshake");
      // Now innerXhr is null and queued is false, while logical send is still active awaiting rehandshake signing!
      x9.abort();
      assert.deepEqual(x9Evs, ["abort", "loadend"], `Pass-19 #9: abort() during rehandshake signing MUST emit abort + loadend (got ${JSON.stringify(x9Evs)})`);
      assert.equal(x9.readyState, 0, "Pass-22 #2: abort() during rehandshake signing MUST end in UNSENT (0)");
    } finally {
      releaseRehs9();
    }
    // Pass-20 #9: Deterministically wait for the rehandshake Promise to finish AND verify a follow-up request
    // consumes seq=1 (proving the aborted retry completed its abort bailout without signing or sending a 2nd XHR).
    await vmXhr9.ctx.ProxySnare.ready();
    let followUpSeq = null;
    await vm.runInContext(`
      (async () => {
        const xFollow = new XMLHttpRequest();
        xFollow.open("POST", "/api/after-rehs-abort");
        xFollow.send("{}");
      })();
    `, vmXhr9.ctx, { filename: "https://app.example/app.js" });
    const waitFollow9 = (ms) => new Promise((res, rej) => {
      const start = Date.now();
      const poll = () => {
        if (rehsInners.length >= 2) return res();
        if (Date.now() - start > ms) return rej(new Error("Pass-20 #9: follow-up XHR never dispatched"));
        setImmediate(poll);
      };
      poll();
    });
    await waitFollow9(2000);
    assert.equal(rehsInners.length, 2, "Pass-20 #9: Only the original XHR and the explicit follow-up XHR may send (aborted retry MUST NOT send)");
    assert.equal(rehsInners[1]._u, "https://app.example/api/after-rehs-abort", "Pass-20 #9: Second inner XHR MUST belong to follow-up, never the aborted /api/rehs-abort retry");
    followUpSeq = rehsInners[1]._sentHdrs?.["x-ps-seq"];
    assert.equal(followUpSeq, "1", `Pass-20 #9: Aborted rehandshake retry MUST NOT consume seq=1 on the fresh session (got seq=${followUpSeq})`);
  }

  // Pass-20 #2 & #6: Completed XHR keeps readyState === 0 across repeated abort() calls until a new open() succeeds,
  // AND a second protected XHR send() for the same open() synchronously throws InvalidStateError without sending twice!
  {
    const sentInners20 = [];
    const vmXhr20 = makeVm31({
      initInlineScripts: false,
      rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
      preLoadHook: `
        class EvTgt20 {
          constructor() { this._l = new Map(); }
          addEventListener(t, fn) { if (!this._l.has(t)) this._l.set(t, []); this._l.get(t).push(fn); }
          removeEventListener(t, fn) { if (this._l.has(t)) this._l.set(t, this._l.get(t).filter((x) => x !== fn)); }
          dispatchEvent(ev) {
            const h = this["on" + ev.type];
            if (typeof h === "function") h.call(this, ev);
            for (const fn of (this._l.get(ev.type) || []).slice()) fn.call(this, ev);
            return true;
          }
        }
        class ProgressEvent { constructor(t) { this.type = t; } }
        class XMLHttpRequest extends EvTgt20 {
          constructor() { super(); this.readyState = 0; this.status = 0; this.statusText = ""; this.responseText = ""; this.response = ""; this.responseURL = ""; this.responseType = ""; this.timeout = 0; this.withCredentials = false; this.upload = new EvTgt20(); this._reqHdrs = {}; }
          open(m, u, a = true) { this._m = m; this._u = u; this._a = a; this.readyState = 1; }
          setRequestHeader(k, v) { this._reqHdrs[String(k).toLowerCase()] = String(v); }
          abort() { /* Native outer XHR stays OPENED (1) because outer send() was never called */ }
          getResponseHeader(n) { return this._respHdrs ? (this._respHdrs[String(n).toLowerCase()] || null) : null; }
          getAllResponseHeaders() { return ""; }
          send() { globalThis.__onInner20Send(this); }
        }
        globalThis.ProgressEvent = ProgressEvent;
        globalThis.XMLHttpRequest = XMLHttpRequest;
      `,
    });
    let resolveInner1;
    let resolveInner2;
    const inner1P = new Promise((r) => { resolveInner1 = r; });
    const inner2P = new Promise((r) => { resolveInner2 = r; });
    vmXhr20.ctx.__onInner20Send = (inst) => {
      sentInners20.push(inst);
      if (sentInners20.length === 1) resolveInner1(inst);
      else if (sentInners20.length === 2) resolveInner2(inst);
    };
    const waitXhr20 = (p, ms, lbl) => new Promise((res, rej) => {
      const t = setTimeout(() => rej(new Error(lbl)), ms);
      p.then((v) => { clearTimeout(t); res(v); }, (e) => { clearTimeout(t); rej(e); });
    });
    const isInvalidStateDomEx = (e) => e instanceof vmXhr20.ctx.DOMException && e.name === "InvalidStateError";
    const x20 = new vmXhr20.ctx.XMLHttpRequest();
    x20.open("POST", "/api/pass20-xhr");
    x20.send('{"step":1}');
    // Pass-20 #6 + Pass-21 #2: Immediate second send() for the same open() MUST synchronously throw a DOMException named InvalidStateError!
    assert.throws(
      () => x20.send('{"step":2}'),
      isInvalidStateDomEx,
      "Pass-20 #6: Second protected XHR send() for the same open() MUST throw DOMException(InvalidStateError)"
    );
    const in1 = await waitXhr20(inner1P, 2000, "Pass-21 #4: First protected XHR send (/api/pass20-xhr) stalled");
    // Still rejects second send() while in-flight
    assert.throws(() => x20.send('{"step":3}'), isInvalidStateDomEx);
    // Complete first request with full load + loadend sequence
    in1.status = 200;
    in1.readyState = 4;
    in1.responseText = '{"ok":true}';
    in1.response = '{"ok":true}';
    in1._respHdrs = { "content-type": "application/json", "x-ps-next-canary": "b".repeat(32) };
    in1.dispatchEvent(new vmXhr20.ctx.Event("readystatechange"));
    in1.dispatchEvent(new vmXhr20.ctx.ProgressEvent("load"));
    in1.dispatchEvent(new vmXhr20.ctx.ProgressEvent("loadend"));
    assert.equal(x20.readyState, 4);
    assert.equal(sentInners20.length, 1, "Pass-20 #6: Duplicate send() MUST NOT enqueue or transmit a second inner XHR");
    // Pass-20 #2: Repeated abort() after completion MUST keep readyState === 0 until open() succeeds!
    x20.abort();
    assert.equal(x20.readyState, 0, "Pass-20 #2: First abort() after completion MUST set readyState to 0");
    x20.abort();
    assert.equal(x20.readyState, 0, "Pass-20 #2: Second abort() after completion MUST keep readyState at 0 (not revert to 1)");
    x20.abort();
    assert.equal(x20.readyState, 0, "Pass-20 #2: Third abort() MUST still keep readyState at 0");
    assert.throws(() => x20.send('{"step":4}'), isInvalidStateDomEx);
    // New open() resets readyState to 1 and allows a fresh send()
    x20.open("POST", "/api/pass20-xhr-reopened");
    assert.equal(x20.readyState, 1, "Pass-20 #2: Fresh open() MUST transition readyState back to 1");
    x20.send('{"step":5}');
    const in2 = await waitXhr20(inner2P, 2000, "Pass-21 #4: Reopened protected XHR send (/api/pass20-xhr-reopened) stalled");
    assert.equal(sentInners20.length, 2, "Pass-20 #6: Fresh open() MUST permit a new protected send()");
    assert.equal(in2._u, "https://app.example/api/pass20-xhr-reopened");

    // Pass-21 #1: Inline MutationObserver MUST configure attributeFilter covering href/action/formaction/on*
    // so unrelated class/style mutations produce ZERO observer records while executable attrs still deliver records!
    const vmAttrFilt = makeVm31({ initInlineScripts: true });
    assert.equal(vmAttrFilt.moInstances.length, 1);
    const obsEntry = vmAttrFilt.moInstances[0]._entries[0];
    assert.ok(Array.isArray(obsEntry.attributeFilter), "Pass-21 #1: Inline MutationObserver MUST pass attributeFilter");
    for (const reqAttr of ["href", "action", "formaction", "onclick", "onerror", "onload"]) {
      assert.ok(obsEntry.attributeFilter.includes(reqAttr), `Pass-21 #1: attributeFilter MUST include ${reqAttr}`);
    }
    assert.equal(obsEntry.attributeFilter.includes("class"), false, "Pass-21 #1: attributeFilter MUST exclude unrelated 'class'");
    assert.equal(obsEntry.attributeFilter.includes("style"), false, "Pass-21 #1: attributeFilter MUST exclude unrelated 'style'");
    vmAttrFilt.moInstances[0].takeRecords();
    const divEl = new vmAttrFilt.Element("DIV");
    vmAttrFilt.docInst.body.appendChild(divEl);
    vmAttrFilt.moInstances[0].takeRecords();
    divEl.setAttribute("class", "active");
    divEl.setAttribute("style", "color:red");
    assert.equal(vmAttrFilt.moInstances[0].takeRecords().length, 0, "Pass-21 #1: class/style mutations MUST enqueue ZERO MutationObserver records");
    divEl.setAttribute("onclick", "pwn()");
    assert.equal(vmAttrFilt.moInstances[0].takeRecords().length, 1, "Pass-21 #1: onclick mutation MUST still enqueue a MutationObserver record");
  }

  // Pass-20 #3, #4, #5:
  // #3: Confirmed journal edge claim IS the commit point (failed head write is repairable & still dispatches + emits canary;
  //     unconfirmed edge claim error still fails closed).
  // #4: req.proxySnare exposes ONLY public fields (never _pendingAdvance or keyB64, even via Object.getOwnPropertyNames).
  // #5: Edge-journaled session bounds durable journal records to <= 64 compact entries (no keyB64), emits X-PS-Rehandshake: 1
  //     on the 64th transition, and rejects a 65th transition on the same session without writing a 65th edge!
  {
    const jMap = new Map();
    let failHeadSet = false;
    let failEdgeClaim = false;
    const jStore = {
      supportsAbortSignal: true,
      async get(k) { const v = jMap.get(k); return v ? structuredClone(v) : null; },
      async set(k, v) {
        if (failHeadSet && String(k).startsWith("ps:sess:") && !String(k).includes(":next:")) {
          throw new Error("SIMULATED_HEAD_WRITE_FAILURE");
        }
        jMap.set(k, structuredClone(v));
      },
      async setIfNotExists(k, v) {
        if (failEdgeClaim && String(k).includes(":next:")) {
          throw new Error("SIMULATED_EDGE_CLAIM_FAILURE");
        }
        if (jMap.has(k)) return false;
        jMap.set(k, structuredClone(v));
        return true;
      },
    };
    const sec20 = "pass20-journal-commit-and-bound32";
    const mwA = createProxySnareMiddleware({ mode: "strict", secret: sec20, protectedPaths: ["/api"], store: jStore });
    const mwB = createProxySnareMiddleware({ mode: "strict", secret: sec20, protectedPaths: ["/api"], store: jStore });
    const s20 = mwA.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    jMap.set(`ps:sess:${s20.sessionId}`, structuredClone(mwA.engine.exportSessionRecord(s20.sessionId)));

    const runSigned = async (mwInst, seq, nonce, canary) => {
      const ts = String(Date.now());
      const prf = mwA.engine.signRequest({
        sessionKeyHex: s20.sessionKeyHex, method: "POST", pathWithQuery: "/api/j20",
        body: "{}", seq, ts, nonce, canary, ctx: "ce=0;cdp=0;ug=0;ga=0;ik=0",
      });
      const req = {
        method: "POST", url: "/api/j20", socket: { remoteAddress: "127.0.0.1" },
        headers: {
          "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
          "content-type": "application/json", "x-ps-session": s20.sessionId, "x-ps-seq": String(seq),
          "x-ps-ts": ts, "x-ps-nonce": nonce, "x-ps-canary": canary, "x-ps-proof": prf, "x-ps-ctx": "ce=0;cdp=0;ug=0;ga=0;ik=0",
        },
        _body: true, body: {}, rawBody: Buffer.from("{}"),
      };
      const res = { status: 200, headersSent: false, hdrs: {}, setHeader(k, v) { this.hdrs[k.toLowerCase()] = v; }, getHeader(k) { return this.hdrs[k.toLowerCase()] || ""; }, writeHead(c) { this.status = c; }, end() {} };
      let nextCalled = false;
      let nextErr;
      await mwInst(req, res, (e) => { nextErr = e; if (!e) nextCalled = true; });
      return { req, res, nextCalled, nextErr };
    };

    // #3a: Unconfirmed edge claim failure MUST fail closed (no dispatch, no canary, error propagated)
    failEdgeClaim = true;
    const failEdgeOut = await runSigned(mwA, 1, "j20_fail_edge_1", s20.canary);
    failEdgeClaim = false;
    assert.equal(failEdgeOut.nextCalled, false, "Pass-20 #3: Unconfirmed edge claim error MUST NOT dispatch");
    assert.ok(failEdgeOut.nextErr || failEdgeOut.res.status >= 500, "Pass-20 #3: Unconfirmed edge claim error MUST fail closed");
    assert.equal(failEdgeOut.res.hdrs["x-ps-next-canary"], undefined, "Pass-20 #3: Unconfirmed edge claim error MUST NOT emit next canary");

    // #3b: Confirmed edge claim followed by head write failure MUST still commit, dispatch, emit canary, and stay recoverable!
    failHeadSet = true;
    const headFailOut = await runSigned(mwA, 1, "j20_head_fail_1", s20.canary);
    failHeadSet = false;
    assert.equal(headFailOut.nextErr, undefined, "Pass-20 #3: Failed head write after confirmed edge claim MUST NOT fail request");
    assert.equal(headFailOut.nextCalled, true, "Pass-20 #3: Confirmed edge claim MUST dispatch application handler");
    const canary1 = headFailOut.res.hdrs["x-ps-next-canary"];
    assert.ok(canary1 && canary1 !== s20.canary, "Pass-20 #3: Confirmed edge claim MUST issue next canary even when head write fails");
    // #4: req.proxySnare MUST NOT carry _pendingAdvance, _nonceBurned, or keyB64 (even as non-enumerable own properties)
    const ownNames = Object.getOwnPropertyNames(headFailOut.req.proxySnare);
    assert.equal(ownNames.includes("_pendingAdvance"), false, `Pass-20 #4: req.proxySnare MUST NOT expose _pendingAdvance (got ${JSON.stringify(ownNames)})`);
    assert.equal(ownNames.includes("_nonceBurned"), false, `Pass-20 #4: req.proxySnare MUST NOT expose _nonceBurned (got ${JSON.stringify(ownNames)})`);
    assert.equal(Object.prototype.hasOwnProperty.call(headFailOut.req.proxySnare, "keyB64"), false, "Pass-20 #4: req.proxySnare MUST NOT expose keyB64");
    // Verify edge entry is compact and does NOT store keyB64
    const edge1 = jMap.get(`ps:sess:${s20.sessionId}:next:0:${s20.canary}`);
    assert.ok(edge1 && edge1.lastSeq === 1 && edge1.canary === canary1, "Pass-20 #3/#5: Edge key MUST record seq=1 transition");
    assert.equal(Object.prototype.hasOwnProperty.call(edge1, "keyB64"), false, "Pass-20 #5: Compact edge record MUST NOT duplicate keyB64");
    // Verify head is still lagging at seq=0, then cold worker mwB follows edge 0->1 and repairs head on seq=2!
    assert.equal(jMap.get(`ps:sess:${s20.sessionId}`).lastSeq, 0, "Pass-20 #3: Head key is still stale at seq=0 after simulated head write failure");
    const recoverOut = await runSigned(mwB, 2, "j20_recover_2", canary1);
    assert.equal(recoverOut.nextErr, undefined);
    assert.equal(recoverOut.nextCalled, true, "Pass-20 #3: Cold worker MUST follow claimed edge and accept seq=2");
    assert.equal(jMap.get(`ps:sess:${s20.sessionId}`).lastSeq, 2, "Pass-20 #3: Subsequent commit MUST repair lagging head key to seq=2");

    // #5: Advance through the remaining transitions up to the 64-edge cap, verify 64th emits X-PS-Rehandshake: 1,
    // and 65th fails closed (403 + X-PS-Rehandshake: 1) without creating a 65th edge record!
    let curCanary = recoverOut.res.hdrs["x-ps-next-canary"];
    for (let seq = 3; seq <= 64; seq++) {
      const out = await runSigned(mwA, seq, `j20_step_${seq}_pad`, curCanary);
      assert.equal(out.nextErr, undefined);
      assert.equal(out.nextCalled, true, `Pass-20 #5: Transition #${seq} within cap MUST succeed`);
      curCanary = out.res.hdrs["x-ps-next-canary"];
      assert.ok(curCanary, `Pass-20 #5: Transition #${seq} MUST emit rotated canary`);
      if (seq < 64) {
        assert.equal(out.res.hdrs["x-ps-rehandshake"], undefined, `Pass-20 #5: Transition #${seq} below cap MUST NOT force rehandshake`);
      } else {
        assert.equal(out.res.hdrs["x-ps-rehandshake"], "1", "Pass-20 #5: 64th transition MUST signal X-PS-Rehandshake: 1");
      }
    }
    const edgeKeysAt64 = [...jMap.keys()].filter((k) => k.startsWith(`ps:sess:${s20.sessionId}:next:`));
    assert.equal(edgeKeysAt64.length, 64, `Pass-20 #5: Session journal MUST contain exactly 64 bounded edge records (got ${edgeKeysAt64.length})`);
    const overCapOut = await runSigned(mwA, 65, "j20_step_65_overcap", curCanary);
    assert.equal(overCapOut.nextCalled, false, "Pass-20 #5: 65th transition past bounded journal cap MUST NOT dispatch");
    assert.equal(overCapOut.res.status, 403, "Pass-20 #5: 65th transition past journal cap MUST return 403");
    assert.equal(overCapOut.res.hdrs["x-ps-rehandshake"], "1", "Pass-20 #5: 65th transition MUST emit X-PS-Rehandshake: 1");
    assert.equal(overCapOut.res.hdrs["x-ps-next-canary"], undefined, "Pass-20 #5: 65th transition MUST NOT emit next canary");
    const edgeKeysAfter65 = [...jMap.keys()].filter((k) => k.startsWith(`ps:sess:${s20.sessionId}:next:`));
    assert.equal(edgeKeysAfter65.length, 64, "Pass-20 #5: 65th rejected transition MUST NOT write a 65th durable edge key");
  }
  });
});
