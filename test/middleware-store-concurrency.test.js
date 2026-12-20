"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");

const {
  createProxySnareEngine,
  createProxySnareMiddleware,
  createProxySnareServer,
  createUnifiedMiddleware,
  createUnifiedShield,
  buildBrowserGuardScript,
} = require("../src/index.js");

const {
  runCleanVmMicrotask,
  vm,
  CHROME_UA,
  makeBrowserHeaders,
} = require("./helpers.js");

test("55. Pass-35 audit regressions (separate shared-read budget, reset confirmation past wait deadline, cancellation before solvePow, synchronous XHR loadstart before abort, reflected HTMLAnchorElement.prototype.href provenance)", async (t) => {
  const wait35 = (p, ms, label) => {
    let tid;
    return Promise.race([
      p,
      new Promise((_, rej) => { tid = setTimeout(() => rej(new Error(label)), ms); }),
    ]).finally(() => clearTimeout(tid));
  };
  const makeSignedReq35 = (_eng, rec, { seq, canary, nonce, path = "/api/p35" }) => {
    const ts = Date.now();
    const ctxHdr = "ce=0;cdp=0;ug=1;ga=10;ik=0";
    const bodyBuf = Buffer.from("{}", "utf8");
    const bodyHash = crypto.createHash("sha256").update(bodyBuf).digest("hex");
    const canonical = `PS2|POST|${path}|${bodyHash}|${seq}|${ts}|${nonce}|${canary}|${ctxHdr}`;
    const proof = crypto.createHmac("sha256", Buffer.from(rec.keyB64, "base64")).update(canonical).digest("hex");
    return {
      method: "POST",
      url: path,
      rawBody: bodyBuf,
      headers: {
        host: "app.example",
        origin: "https://app.example",
        "user-agent": CHROME_UA,
        "accept-language": "en-US,en;q=0.9",
        "sec-fetch-site": "same-origin",
        "sec-fetch-mode": "cors",
        "sec-fetch-dest": "empty",
        "content-type": "application/json",
        "content-length": String(bodyBuf.length),
        "x-ps-session": rec.sessionId,
        "x-ps-seq": String(seq),
        "x-ps-ts": String(ts),
        "x-ps-nonce": nonce,
        "x-ps-canary": canary,
        "x-ps-ctx": ctxHdr,
        "x-ps-proof": proof,
      },
      socket: { remoteAddress: "127.0.0.1" },
    };
  };
  const runMw35 = async (mw, reqSpec) => {
    let status = 0;
    const headers = Object.create(null);
    let body = "";
    let dispatched = false;
    let nextErr = null;
    const res = {
      statusCode: 200,
      headersSent: false,
      setHeader(k, v) { headers[String(k).toLowerCase()] = String(v); },
      getHeader(k) { return headers[String(k).toLowerCase()]; },
      writeHead(code, hdrs = {}) { this.statusCode = code; status = code; this.headersSent = true; for (const [k, v] of Object.entries(hdrs)) headers[String(k).toLowerCase()] = String(v); },
      end(chunk) { this.headersSent = true; if (!status) status = this.statusCode; if (chunk) body += Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk); },
    };
    try {
      await mw(reqSpec, res, (err) => { if (err) nextErr = err; else { dispatched = true; status = 200; } });
    } catch (err) {
      nextErr = err;
    }
    return { status, headers, body, dispatched, nextErr };
  };

  await t.test("55.1 (#8 & #9) Separate bounded session-read budget and post-deadline reset() confirmation recovery", async () => {
    // (#8) Separate bounded read budget rejects new reads with 503 when saturated, without consuming nonce budget
    //      (verified by claiming a parked request's nonce while BOTH read slots are occupied), and recovers once stalled reads settle!
    {
      const { EventEmitter } = require("node:events");
      const backing = new Map();
      let getCalls = 0;
      const pendingResolvers = [];
      let stallReads = false;
      let parkedReadDone;
      const parkedReadDoneP = new Promise((r) => { parkedReadDone = r; });
      let parkedNonceClaimSeen;
      const parkedNonceClaimSeenP = new Promise((r) => { parkedNonceClaimSeen = r; });
      let parkedNonceClaimedWhileSaturated = false;
      const readStore = {
        supportsAbortSignal: true,
        async get(k) {
          if (k.startsWith("ps:sess:") && !k.includes(":next:")) {
            getCalls += 1;
            if (stallReads) {
              return new Promise((resolve) => {
                pendingResolvers.push(() => resolve(backing.has(k) ? structuredClone(backing.get(k)) : null));
              });
            }
            if (getCalls === 1) parkedReadDone();
          }
          return backing.has(k) ? structuredClone(backing.get(k)) : null;
        },
        async set(k, v) { backing.set(k, structuredClone(v)); },
        async setIfNotExists(k, v) {
          if (k.endsWith(":p35_rd_parked")) {
            parkedNonceClaimedWhileSaturated = pendingResolvers.length === 2;
            parkedNonceClaimSeen();
          }
          if (backing.has(k)) return false;
          backing.set(k, structuredClone(v));
          return true;
        },
      };
      const mwRead = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass35-read-budget-secret-32byte",
        protectedPaths: ["/api"],
        store: readStore,
        storeTimeoutMs: 25,
        maxPendingSharedReads: 2,
        maxPendingSharedNonces: 16,
      });
      const s = mwRead.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const rec = mwRead.engine.exportSessionRecord(s.sessionId);
      backing.set(`ps:sess:${s.sessionId}`, structuredClone(rec));

      // Park a valid POST request right AFTER its session read (waiting on its request body stream)!
      const parkedBody = "{}";
      const parkedReqSpec = makeSignedReq35(mwRead.engine, rec, {
        seq: 1,
        canary: s.canary,
        nonce: "p35_rd_parked",
      });
      const parkedStream = new EventEmitter();
      parkedStream.method = parkedReqSpec.method;
      parkedStream.url = parkedReqSpec.url;
      parkedStream.headers = parkedReqSpec.headers;
      parkedStream.socket = parkedReqSpec.socket;
      let bodyWaitReady;
      const bodyWaitReadyP = new Promise((r) => { bodyWaitReady = r; });
      parkedStream.on("newListener", (ev) => { if (ev === "data") bodyWaitReady(); });
      const parkedRes = {
        statusCode: 200, headersSent: false, writableEnded: false, _hdrs: {},
        setHeader(k, v) { this._hdrs[String(k).toLowerCase()] = v; },
        getHeader(k) { return this._hdrs[String(k).toLowerCase()]; },
        writeHead(st, h) { this.statusCode = st; Object.assign(this._hdrs, h || {}); this.headersSent = true; },
        end(b) { this._body = b; this.writableEnded = true; },
      };
      const parkedP = mwRead(parkedStream, parkedRes, () => { parkedRes.writableEnded = true; });
      await wait35(parkedReadDoneP, 500, "parked request did not complete initial session read");
      await wait35(bodyWaitReadyP, 500, "parked request did not park on request body stream");

      // Now stall reads and fill BOTH read slots with r1 & r2!
      stallReads = true;
      const r1 = await wait35(runMw35(mwRead, makeSignedReq35(mwRead.engine, rec, { seq: 1, canary: s.canary, nonce: "p35_rd_n000001" })), 500, "r1 hung");
      const r2 = await wait35(runMw35(mwRead, makeSignedReq35(mwRead.engine, rec, { seq: 1, canary: s.canary, nonce: "p35_rd_n000002" })), 500, "r2 hung");
      assert.equal(r1.status, 503);
      assert.equal(r2.status, 503);
      assert.equal(getCalls, 3);
      assert.equal(pendingResolvers.length, 2, "Both read slots MUST be occupied by r1 and r2");

      // 3rd request MUST fail immediately with SHARED_STORE_READ_SATURATED without starting another extStore.get!
      const r3 = await wait35(runMw35(mwRead, makeSignedReq35(mwRead.engine, rec, { seq: 1, canary: s.canary, nonce: "p35_rd_n000003" })), 500, "r3 hung");
      assert.equal(r3.status, 503);
      assert.match(String(r3.body || ""), /SHARED_STORE_READ_SATURATED/);
      assert.equal(getCalls, 3, `Pass-35 #8: Exhausted read budget MUST NOT start additional extStore.get calls (calls=${getCalls})`);

      // Release the parked request into nonce claiming WHILE BOTH read slots remain occupied!
      parkedStream.emit("data", Buffer.from(parkedBody, "utf8"));
      parkedStream.emit("end");
      await wait35(parkedNonceClaimSeenP, 500, "Pass-36 #2: Parked request did not reach nonce claim while read slots were occupied");
      assert.equal(
        parkedNonceClaimedWhileSaturated,
        true,
        "Pass-36 #2: Nonce claim MUST reach store adapter BEFORE either stalled read settles"
      );
      await wait35(parkedP, 500, "parked request did not settle");

      // Settling the stalled reads frees the read budget so subsequent requests succeed!
      stallReads = false;
      while (pendingResolvers.length) pendingResolvers.shift()();
      await new Promise((r) => setTimeout(r, 15));
      const r4 = await wait35(runMw35(mwRead, makeSignedReq35(mwRead.engine, rec, { seq: 1, canary: s.canary, nonce: "p35_rd_n000004" })), 500, "r4 hung");
      assert.equal(r4.status, 200, `Pass-35 #8: Request MUST recover after stalled reads settle (got ${r4.status} ${r4.body})`);
    }

    // (#9) Slow reset() that confirms retirement AFTER storeTimeoutMs (e.g. 45ms > 15ms) still frees its retired nonce slots
    //      while keeping only ONE actual reset() in flight!
    {
      const backing = new Map();
      let stallFirstNonce = true;
      let resetCalls = 0;
      let releaseReset;
      const resetStore = {
        supportsAbortSignal: false,
        async get(k) { return backing.has(k) ? structuredClone(backing.get(k)) : null; },
        async set(k, v) { backing.set(k, structuredClone(v)); },
        async setIfNotExists(k, v) {
          if (k.startsWith("ps:nonce:") && stallFirstNonce) {
            stallFirstNonce = false;
            return new Promise(() => {}); // Intentionally stalls forever until reset() retires it!
          }
          if (backing.has(k)) return false;
          backing.set(k, structuredClone(v));
          return true;
        },
        reset() {
          resetCalls += 1;
          return new Promise((resolve) => {
            releaseReset = () => resolve(true);
          });
        },
      };
      const mwRst = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass35-slow-reset-secret-32bytes",
        protectedPaths: ["/api"],
        store: resetStore,
        storeTimeoutMs: 15,
        maxPendingSharedNonces: 1,
      });
      const sr = mwRst.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const recr = mwRst.engine.exportSessionRecord(sr.sessionId);
      backing.set(`ps:sess:${sr.sessionId}`, structuredClone(recr));

      // Request 1 times out at 15ms and launches reset() (which stays pending PAST 15ms!).
      const a1 = await wait35(runMw35(mwRst, makeSignedReq35(mwRst.engine, recr, { seq: 1, canary: sr.canary, nonce: "p35_rst_n00001" })), 500, "a1 hung");
      assert.equal(a1.status, 503);
      assert.equal(resetCalls, 1);

      // Wait > storeTimeoutMs (35ms > 15ms) BEFORE reset() confirms, and send another request -> MUST still saturate with 503 and NOT launch a 2nd reset!
      await new Promise((r) => setTimeout(r, 35));
      const a2 = await wait35(runMw35(mwRst, makeSignedReq35(mwRst.engine, recr, { seq: 1, canary: sr.canary, nonce: "p35_rst_n00002" })), 500, "a2 hung");
      assert.equal(a2.status, 503);
      assert.equal(resetCalls, 1, `Pass-35 #9: Only ONE actual reset() MUST be in flight at a time (calls=${resetCalls})`);

      // Now confirm reset() well past storeTimeoutMs -> retired slot MUST be freed so Request 3 succeeds!
      releaseReset();
      await new Promise((r) => setTimeout(r, 15));
      const a3 = await wait35(runMw35(mwRst, makeSignedReq35(mwRst.engine, recr, { seq: 1, canary: sr.canary, nonce: "p35_rst_n00003" })), 500, "a3 hung");
      assert.equal(a3.status, 200, `Pass-35 #9: Post-deadline reset() confirmation MUST free retired nonce slots (got ${a3.status} ${a3.body})`);
    }
  });

  await t.test("55.2 (#6, #7, #10) Pre-PoW cancellation check, synchronous XHR loadstart before abort, and reflected HTMLAnchorElement.prototype.href provenance", async () => {
    const buildVm35 = ({ delayGenKey = false, bootDifficulty = 0 } = {}) => {
      const eng = createProxySnareEngine({ mode: "strict", secret: "pass35-guard-vm-secret-32bytes!!", protectedPaths: ["/api"], requireGuardIntegrity: false });
      const src = buildBrowserGuardScript({
        basePath: "/__proxysnare",
        protectedPaths: ["/api"],
        mode: "strict",
        antiCdp: false,
        blockConsoleEval: true,
        requireGuardIntegrity: false,
        requireBootToken: true,
      });
      const seenHeaders = [];
      let releaseGenKey = null;
      let genKeyStarted;
      const genKeyStartedP = new Promise((r) => { genKeyStarted = r; });
      let genKeySettled;
      const genKeySettledP = new Promise((r) => { genKeySettled = r; });
      let exportKeyStarted = false;
      let exportKeyDone;
      const exportKeyDoneP = new Promise((r) => { exportKeyDone = r; });
      let powEntryCalls = 0;
      const origGenKey = crypto.webcrypto.subtle.generateKey.bind(crypto.webcrypto.subtle);
      let genCount = 0;
      class VmSubtleCrypto {
        generateKey(...a) {
          genCount += 1;
          const p = origGenKey(...a);
          if (delayGenKey && genCount === 1) {
            genKeyStarted();
            return new Promise((res, rej) => {
              releaseGenKey = () => p.then((v) => { genKeySettled(); res(v); }, (e) => { genKeySettled(); rej(e); });
            });
          }
          return p;
        }
        exportKey(...a) {
          exportKeyStarted = true;
          const p = crypto.webcrypto.subtle.exportKey(...a);
          p.then(() => exportKeyDone(), () => exportKeyDone());
          return p;
        }
        importKey(...a) { return crypto.webcrypto.subtle.importKey(...a); }
        deriveBits(...a) { return crypto.webcrypto.subtle.deriveBits(...a); }
        deriveKey(...a) { return crypto.webcrypto.subtle.deriveKey(...a); }
        verify(...a) { return crypto.webcrypto.subtle.verify(...a); }
        sign(...a) { return crypto.webcrypto.subtle.sign(...a); }
        digest(...a) { return crypto.webcrypto.subtle.digest(...a); }
      }
      const origTeEnc = TextEncoder.prototype.encode;
      const cryptoWrap = { subtle: new VmSubtleCrypto(), getRandomValues: (b) => crypto.webcrypto.getRandomValues(b) };
      const ctx = vm.createContext({
        window: null, self: null, globalThis: null,
        console: { log() {}, warn() {}, error() {}, debug() {} },
        setTimeout, clearTimeout, queueMicrotask,
        URL, URLSearchParams, TextEncoder, TextDecoder, Headers, Request, Response, DOMException, AbortController,
        __onPowEntry35: () => { powEntryCalls += 1; },
        __rawTeEncode35: (s) => origTeEnc.call(new TextEncoder(), s),
        crypto: cryptoWrap,
        SubtleCrypto: VmSubtleCrypto,
        CryptoKey: globalThis.CryptoKey,
        location: { origin: "https://app.example", href: "https://app.example/home", pathname: "/home", protocol: "https:" },
        navigator: { userAgent: CHROME_UA, webdriver: false },
        performance: { now: () => 1000, getEntriesByType: (tp) => (tp === "navigation" ? [{ name: "https://app.example/home" }] : [{ name: "https://app.example/app.js", initiatorType: "script", responseEnd: 10, transferSize: 500 }]) },
      });
      ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
      const bootJs = `
        const _nr = new Set(); globalThis._nr = _nr;
        const origTs = Function.prototype.toString;
        const domOk = new Set(["Event","ProgressEvent","EventTarget","Node","Document","Element","HTMLElement","HTMLAnchorElement","HTMLIFrameElement","Attr","MutationObserver","MutationRecord","PerformanceObserver","XMLHttpRequest","AbortController","fetch","observe","takeRecords","disconnect","appendChild","removeChild","getAttribute","setAttribute","setAttributeNS","setAttributeNode","setAttributeNodeNS","getAttributeNames","getElementsByTagName","querySelector","querySelectorAll","createElement","createAttribute","contains","remove","addEventListener","removeEventListener","dispatchEvent","open","send","abort","setRequestHeader","overrideMimeType","getResponseHeader","getAllResponseHeaders","get attributes","get children","get childElementCount","get readyState","get status","get contentWindow","get documentElement","get origin","get pathname","get stack","get headers","get redirected","get url","get type","get target","get addedNodes","get removedNodes","get attributeName","get oldValue","get href","set href","now","getEntriesByType","debug","encode","decode","toString","TextEncoder","TextDecoder","Headers","Request","Response","VmResponse","URL","URLSearchParams","set","get","has","delete","append","clone","json","text","arrayBuffer","generateKey","exportKey","importKey","deriveBits","deriveKey","verify","sign","digest","getRandomValues","setTimeout","clearTimeout"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nr.has(this) || domOk.has(this.name))) return "function " + (this.name || "") + "() { [native code] }";
          return origTs.call(this);
        };
        const _mos = [];
        const emitAttrMut = (target, attrName, oldValue) => {
          const rec = new MutationRecord({ type: "attributes", target, attributeName: attrName, oldValue, addedNodes: [], removedNodes: [] });
          for (const mo of _mos) { if (mo._on) { mo._q.push(rec); queueMicrotask(() => { const b = mo.takeRecords(); if (b.length) mo._cb(b); }); } }
        };
        class Event { constructor(t) { this.type = t; this.isTrusted = true; } }
        class ProgressEvent extends Event { constructor(t, i = {}) { super(t); this.loaded = Number(i.loaded || 0); this.total = Number(i.total || 0); this.lengthComputable = Boolean(i.lengthComputable); } }
        class EventTarget {
          constructor() { this._l = new Map(); }
          addEventListener(t, fn, o) { if (typeof fn !== "function") return; const a = this._l.get(t) || []; a.push({ fn, once: Boolean(o && o.once) }); this._l.set(t, a); }
          removeEventListener(t, fn) { const a = this._l.get(t); if (a) this._l.set(t, a.filter((x) => x.fn !== fn)); }
          dispatchEvent(ev) {
            const h = this["on" + ev.type]; if (typeof h === "function") h.call(this, ev);
            const a = (this._l.get(ev.type) || []).slice();
            for (const it of a) { if (it.once) this.removeEventListener(ev.type, it.fn); it.fn.call(this, ev); }
            return true;
          }
        }
        class MutationRecord { constructor(i) { this._i = i; } get type() { return this._i.type; } get target() { return this._i.target; } get addedNodes() { return this._i.addedNodes; } get removedNodes() { return this._i.removedNodes; } get attributeName() { return this._i.attributeName; } get oldValue() { return this._i.oldValue; } }
        class MutationObserver { constructor(cb) { this._cb = cb; this._q = []; this._on = false; _mos.push(this); } observe() { this._on = true; } takeRecords() { return this._q.splice(0); } disconnect() { this._on = false; } }
        class PerformanceObserver { constructor() {} observe() {} takeRecords() { return []; } disconnect() {} }
        class Node extends EventTarget {
          constructor(nt = 1) { super(); this.nodeType = nt; this.children = []; this.childNodes = this.children; this.parentNode = null; }
          appendChild(c) { c.parentNode = this; this.children.push(c); return c; }
          removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) this.children.splice(i, 1); c.parentNode = null; return c; }
          contains(n) { let cur = n; while (cur) { if (cur === this) return true; cur = cur.parentNode; } return false; }
        }
        class Element extends Node {
          constructor(tag) { super(1); this.tagName = String(tag || "DIV").toUpperCase(); this._a = new Map(); this.style = {}; this.textContent = ""; }
          get attributes() { return Array.from(this._a.entries()).map(([name, value]) => ({ name, value })); }
          getAttribute(n) { return this._a.has(String(n).toLowerCase()) ? this._a.get(String(n).toLowerCase()) : null; }
          setAttribute(n, v) { const k = String(n).toLowerCase(); const prev = this._a.has(k) ? this._a.get(k) : null; this._a.set(k, String(v)); emitAttrMut(this, k, prev); }
          getAttributeNames() { return Array.from(this._a.keys()); }
          querySelectorAll(sel) {
            const out = [];
            const walk = (n) => {
              if (!n || !n.children) return;
              for (const c of n.children) {
                const match = sel === "*" || c.tagName === sel.toUpperCase() || (sel === "script:not([src])" && c.tagName === "SCRIPT" && !c.getAttribute("src"));
                if (match) out.push(c);
                walk(c);
              }
            };
            walk(this);
            return out;
          }
          getElementsByTagName(t) { return this.querySelectorAll(t); }
          remove() { if (this.parentNode) this.parentNode.removeChild(this); }
        }
        class HTMLElement extends Element {}
        class HTMLAnchorElement extends HTMLElement {
          constructor() { super("a"); }
          get href() { return this.getAttribute("href") || ""; }
          set href(v) { const prev = this._a.has("href") ? this._a.get("href") : null; this._a.set("href", String(v)); emitAttrMut(this, "href", prev); }
        }
        class HTMLIFrameElement extends HTMLElement { constructor() { super("iframe"); } get contentWindow() { return globalThis.__ifr35; } }
        class Document extends Node {
          constructor() {
            super(9); this.readyState = "complete"; this.currentScript = null;
            this.documentElement = new HTMLElement("html");
            this.body = new HTMLElement("body");
            this.documentElement.appendChild(this.body);
            const initBtn = new HTMLElement("button");
            initBtn._a.set("onclick", "submitOrder()");
            this.body.appendChild(initBtn);
            const link = new HTMLAnchorElement();
            link._a.set("href", "https://app.example/start");
            this.body.appendChild(link);
            this._link = link;
          }
          createElement(t) { if (t === "iframe") return new HTMLIFrameElement(); if (t === "a") return new HTMLAnchorElement(); return new HTMLElement(t); }
          querySelectorAll(s) { return this.documentElement.querySelectorAll(s); }
          getElementsByTagName(t) { return this.documentElement.getElementsByTagName(t); }
          querySelector(s) { return this.querySelectorAll(s)[0] || null; }
        }
        class VmResponse {
          constructor(body = "", init = {}) {
            this._body = String(body ?? ""); this._status = Number(init.status ?? 200);
            this._headers = new Headers(init.headers || {}); this._redirected = Boolean(init.redirected);
            this._url = String(init.url || ""); this._type = String(init.type || "basic");
          }
          get ok() { return this._status >= 200 && this._status < 300; }
          get status() { return this._status; }
          get headers() { return this._headers; }
          get redirected() { return this._redirected; }
          get url() { return this._url; }
          get type() { return this._type; }
          clone() { return new VmResponse(this._body, { status: this._status, headers: this._headers, redirected: this._redirected, url: this._url, type: this._type }); }
          async json() { return JSON.parse(this._body); }
          async text() { return this._body; }
        }
        class XMLHttpRequest extends EventTarget {
          constructor() { super(); this._rs = 0; this._st = 0; this.statusText = ""; this.responseType = ""; this.response = ""; this.responseText = ""; this._rh = {}; this.upload = new EventTarget(); }
          get readyState() { return this._rs; }
          get status() { return this._st; }
          open(m, u) { this._m = m; this._u = u; this._rs = 1; }
          setRequestHeader() {}
          abort() { this._rs = 0; }
          getResponseHeader(n) { return this._rh[String(n).toLowerCase()] ?? null; }
          getAllResponseHeaders() { return ""; }
          send(b) {
            queueMicrotask(() => {
              this.dispatchEvent(new ProgressEvent("loadstart"));
              if (b != null) {
                this.upload.dispatchEvent(new ProgressEvent("loadstart"));
                this.upload.dispatchEvent(new ProgressEvent("load"));
                this.upload.dispatchEvent(new ProgressEvent("loadend"));
              }
              this._st = 200; this._rs = 4;
              this._rh = { "x-ps-next-canary": "d".repeat(32) };
              this.dispatchEvent(new Event("readystatechange"));
              this.dispatchEvent(new ProgressEvent("load"));
              this.dispatchEvent(new ProgressEvent("loadend"));
            });
          }
        }
        globalThis.Response = VmResponse; globalThis.Event = Event; globalThis.ProgressEvent = ProgressEvent;
        globalThis.EventTarget = EventTarget; globalThis.Node = Node; globalThis.Document = Document;
        globalThis.Element = Element; globalThis.HTMLElement = HTMLElement; globalThis.HTMLAnchorElement = HTMLAnchorElement;
        globalThis.HTMLIFrameElement = HTMLIFrameElement; globalThis.MutationObserver = MutationObserver;
        globalThis.MutationRecord = MutationRecord; globalThis.PerformanceObserver = PerformanceObserver; globalThis.XMLHttpRequest = XMLHttpRequest;
        globalThis.document = new Document(); globalThis.addEventListener = () => {}; globalThis.removeEventListener = () => {};
      `;
      const ifr35 = vm.runInContext(`(() => { const o = Function.prototype.toString; Function.prototype.toString = function toString() { if (typeof this === "function" && globalThis.__ok(this)) return "function " + (this.name || "") + "() { [native code] }"; return o.call(this); }; return globalThis; })();`, vm.createContext({
        console: ctx.console, TextEncoder, Headers, Response, setTimeout, clearTimeout,
        __ok: (fn) => Boolean(ctx._nr && ctx._nr.has(fn)) || new Set(["Event","ProgressEvent","EventTarget","Node","Document","Element","HTMLElement","HTMLAnchorElement","HTMLIFrameElement","MutationObserver","MutationRecord","PerformanceObserver","XMLHttpRequest","fetch","observe","takeRecords","disconnect","appendChild","removeChild","getAttribute","setAttribute","setAttributeNS","setAttributeNode","setAttributeNodeNS","getAttributeNames","getElementsByTagName","querySelector","querySelectorAll","createElement","contains","remove","addEventListener","removeEventListener","dispatchEvent","open","send","abort","setRequestHeader","overrideMimeType","getResponseHeader","getAllResponseHeaders","get attributes","get children","get childElementCount","get readyState","get status","get contentWindow","get documentElement","get origin","get pathname","get stack","get headers","get redirected","get url","get type","get target","get addedNodes","get removedNodes","get attributeName","get oldValue","get href","set href","now","getEntriesByType","debug","encode","decode","toString","TextEncoder","TextDecoder","Headers","Request","Response","VmResponse","URL","URLSearchParams","set","get","has","delete","append","clone","json","text","arrayBuffer","generateKey","exportKey","importKey","deriveBits","deriveKey","verify","sign","digest","getRandomValues","setTimeout","clearTimeout"]).has(fn.name),
      }));
      ctx.__ifr35 = ifr35;
      vm.runInContext(bootJs, ctx, { filename: "https://app.example/home" });
      ifr35.Event = ctx.Event; ifr35.EventTarget = ctx.EventTarget; ifr35.MutationObserver = ctx.MutationObserver; ifr35.MutationRecord = ctx.MutationRecord; ifr35.PerformanceObserver = ctx.PerformanceObserver; ifr35.Response = ctx.Response;
      let hsCalls = 0;
      ctx.__hostFetch35 = async (input, init) => {
        const u = typeof input === "string" ? input : input.url;
        if (u.endsWith("/__proxysnare/boot")) {
          const b = eng.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
          if (bootDifficulty > 0 && hsCalls === 0) b.difficulty = bootDifficulty;
          return new ctx.Response(JSON.stringify(b), { status: 200, headers: { "content-type": "application/json" } });
        }
        if (u.endsWith("/__proxysnare/handshake")) {
          hsCalls += 1;
          const p = JSON.parse(String((init && init.body) || "{}"));
          const hsBind = crypto.createHash("sha256").update(`${p.guardHash || ""}|${p.cdpActive ? "1" : "0"}|${p.browserProof?.d || ""}`).digest("hex");
          const sess = eng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: p.clientPubB64, bootToken: p.bootToken, hsBind });
          return new ctx.Response(JSON.stringify(sess), { status: 200, headers: { "content-type": "application/json" } });
        }
        const h = new Headers(init && init.headers);
        seenHeaders.push({ path: new URL(u, "https://app.example").pathname, ctx: h.get("X-PS-Ctx") || "" });
        return new ctx.Response("ok", { status: 200, headers: { "x-ps-next-canary": "b".repeat(32) } });
      };
      vm.runInContext(`
        function TextEncoder() {}
        TextEncoder.prototype.encode = function encode(s) {
          if (typeof s === "string" && s.startsWith("PS_POW_V2|")) globalThis.__onPowEntry35();
          return globalThis.__rawTeEncode35(s);
        };
        _nr.add(TextEncoder);
        _nr.add(TextEncoder.prototype.encode);
        globalThis.TextEncoder = TextEncoder;
        globalThis.fetch = function fetch(i, o) { return globalThis.__hostFetch35(i, o); }; _nr.add(globalThis.fetch);
      `, ctx);
      ifr35.TextEncoder = ctx.TextEncoder;
      vm.runInContext(src, ctx, { filename: "https://app.example/__proxysnare/guard.js" });
      return {
        ctx,
        seenHeaders,
        genKeyStartedP,
        genKeySettledP,
        exportKeyDoneP,
        wasExportKeyStarted: () => exportKeyStarted,
        releaseGenKey: () => releaseGenKey && releaseGenKey(),
        getHsCalls: () => hsCalls,
        getPowEntryCalls: () => powEntryCalls,
      };
    };

    // (#6) Aborting last caller while generateKey is pending MUST cancel before solvePow (no expensive PoW block, zero /handshake)!
    {
      const vm6 = buildVm35({ delayGenKey: true, bootDifficulty: 24 });
      const ac = new vm6.ctx.AbortController();
      const fp = vm6.ctx.fetch("/api/pre-pow-abort", { method: "POST", body: "{}", signal: ac.signal });
      await wait35(vm6.genKeyStartedP, 500, "generateKey did not start");
      ac.abort(new Error("ABORT_DURING_GENKEY"));
      const t0 = Date.now();
      vm6.releaseGenKey();
      await assert.rejects(() => wait35(fp, 500, "Pass-35 #6: Aborted fetch hung in solvePow"), /ABORT_DURING_GENKEY/);
      // Synchronize on completion of the canceled initializer without requiring exportKey() to run
      // (a cancellation check immediately after generateKey() legitimately skips both exportKey() and solvePow()).
      await wait35(vm6.genKeySettledP, 500, "Pass-37 #10: generateKey did not settle");
      for (let i = 0; i < 8; i++) await Promise.resolve();
      if (vm6.wasExportKeyStarted()) {
        await wait35(vm6.exportKeyDoneP, 500, "Pass-37 #10: Detached exportKey did not settle");
      }
      await new Promise((r) => setTimeout(r, 25));
      if (vm6.wasExportKeyStarted()) {
        await wait35(vm6.exportKeyDoneP, 500, "Pass-37 #10: Late detached exportKey did not settle");
      }
      assert.ok(Date.now() - t0 < 250, "Pass-35 #6: Cancelled init MUST NOT enter expensive solvePow");
      assert.equal(vm6.getPowEntryCalls(), 0, "Pass-36 #3: Cancelled detached init MUST NOT enter solvePow");
      assert.equal(vm6.getHsCalls(), 0, "Pass-35 #6: Cancelled init MUST NOT post /handshake");

      // Uncanceled control proving our probe detects solvePow entry cleanly!
      const vm6Ctrl = buildVm35({ delayGenKey: true, bootDifficulty: 4 });
      const ctrlP = vm6Ctrl.ctx.fetch("/api/pre-pow-control", { method: "POST", body: "{}" });
      await wait35(vm6Ctrl.genKeyStartedP, 500, "control generateKey did not start");
      vm6Ctrl.releaseGenKey();
      const ctrlRes = await wait35(ctrlP, 1000, "control fetch hung");
      assert.equal(ctrlRes.status, 200);
      assert.ok(vm6Ctrl.getPowEntryCalls() >= 1, `Pass-36 #3: Uncanceled control MUST observe solvePow entry (got ${vm6Ctrl.getPowEntryCalls()})`);
      assert.equal(vm6Ctrl.getHsCalls(), 1);
    }

    // (#7) Protected async POST aborted in the same synchronous task emits loadstart & upload.loadstart BEFORE abort & loadend,
    //      and a completed POST emits each loadstart exactly once!
    {
      const vm7 = buildVm35();
      const xAb = new vm7.ctx.XMLHttpRequest();
      const evs = [];
      const upEvs = [];
      for (const e of ["loadstart", "abort", "load", "loadend"]) {
        xAb.addEventListener(e, () => evs.push(e));
        xAb.upload.addEventListener(e, () => upEvs.push(e));
      }
      xAb.open("POST", "/api/same-task-abort", true);
      xAb.send("payload");
      xAb.abort();
      assert.deepEqual(evs, ["loadstart", "abort", "loadend"], `Pass-35 #7: Same-task abort MUST emit loadstart before abort/loadend (got ${JSON.stringify(evs)})`);
      assert.deepEqual(upEvs, ["loadstart", "abort", "loadend"], `Pass-35 #7: Same-task POST abort MUST emit upload.loadstart before upload.abort/loadend (got ${JSON.stringify(upEvs)})`);

      // Non-aborted POST emits loadstart and upload.loadstart ONCE each (inner XHR duplicates suppressed).
      const xOk = new vm7.ctx.XMLHttpRequest();
      const okEvs = [];
      const okUpEvs = [];
      for (const e of ["loadstart", "load", "loadend"]) {
        xOk.addEventListener(e, () => okEvs.push(e));
        xOk.upload.addEventListener(e, () => okUpEvs.push(e));
      }
      const doneOk = new Promise((r) => xOk.addEventListener("loadend", r, { once: true }));
      xOk.open("POST", "/api/ok-single-ls", true);
      xOk.send("payload");
      await wait35(doneOk, 2000, "Pass-35 #7: Non-aborted POST stalled");
      assert.deepEqual(okEvs, ["loadstart", "load", "loadend"]);
      assert.deepEqual(okUpEvs, ["loadstart", "load", "loadend"]);
    }

    // (#10) Verified HTMLAnchorElement.prototype.href javascript: write preserves ce=0, while unverified console write latches ce=1!
    {
      const vm10 = buildVm35();
      await runCleanVmMicrotask(vm10.ctx, `
        Promise.resolve().then(function appSetHref() {
          document._link.href = "javascript:doAction()";
        });
      `, "https://app.example/app.js");
      await new Promise((r) => setTimeout(r, 15));
      await runCleanVmMicrotask(vm10.ctx, `Promise.resolve().then(function onclick() { return window.fetch("/api/href-ok", { method: "POST", body: "{}" }); });`, "https://app.example/home");
      const okH = vm10.seenHeaders.find((h) => h.path === "/api/href-ok");
      assert.ok(okH && okH.ctx.includes("ce=0"), `Pass-35 #10: Verified reflected anchor.href='javascript:...' MUST preserve ce=0 (got ${JSON.stringify(okH)})`);

      await runCleanVmMicrotask(vm10.ctx, `
        Promise.resolve().then(function evilSetHref() {
          document._link.href = "javascript:pwn()";
        });
      `, "debugger://console");
      await new Promise((r) => setTimeout(r, 15));
      await runCleanVmMicrotask(vm10.ctx, `Promise.resolve().then(function onclick() { return window.fetch("/api/href-evil", { method: "POST", body: "{}" }); });`, "https://app.example/home");
      const badH = vm10.seenHeaders.find((h) => h.path === "/api/href-evil");
      assert.ok(badH && badH.ctx.includes("ce=1"), `Pass-35 #10: Unverified reflected anchor.href='javascript:...' MUST latch ce=1 (got ${JSON.stringify(badH)})`);
    }
  });
});

test("56. Pass-36 audit regressions: bounded commit/reclaim reads, HEAD 503 no-body, cancellable plain session write, bounded stalled checkpoint writes, XHR upload.loadstart size & whole-op timeout, external script onload handler, and detached init invalidation", async (t) => {
  const httpMod = require("node:http");
  const wait36 = (p, ms, msg) => {
    let tid;
    return Promise.race([
      p,
      new Promise((_, rej) => { tid = setTimeout(() => rej(new Error(msg || "timeout")), ms); }),
    ]).finally(() => clearTimeout(tid));
  };
  const makeSignedReq36 = (engine, rec, { method = "GET", url = "/api/data", body = "", seq = 1, canary, nonce }) => {
    const ts = String(Date.now());
    const ctxHdr = "ce=0;cdp=0;ug=1;ga=10;ik=0";
    const keyHex = Buffer.from(rec.keyB64, "base64").toString("hex");
    const proof = engine.signRequest({
      sessionKeyHex: keyHex,
      method,
      pathWithQuery: url,
      body,
      seq: String(seq),
      ts,
      nonce,
      canary,
      ctx: ctxHdr,
    });
    return {
      method,
      url,
      body,
      socket: { remoteAddress: "127.0.0.1" },
      headers: makeBrowserHeaders({
        "sec-fetch-site": "same-origin",
        "sec-fetch-mode": "cors",
        "x-ps-session": rec.sessionId,
        "x-ps-seq": String(seq),
        "x-ps-ts": ts,
        "x-ps-nonce": nonce,
        "x-ps-canary": canary,
        "x-ps-ctx": ctxHdr,
        "x-ps-proof": proof,
      }),
    };
  };
  const runMw36 = async (mw, reqObj) => {
    let status = 0;
    let body = null;
    let dispatched = false;
    let nextErr = null;
    const outHdrs = {};
    const res = {
      statusCode: 0,
      headersSent: false,
      writableEnded: false,
      setHeader(k, v) { outHdrs[String(k).toLowerCase()] = v; },
      getHeader(k) { return outHdrs[String(k).toLowerCase()]; },
      writeHead(st, h) {
        status = st;
        this.statusCode = st;
        if (h) for (const [k, v] of Object.entries(h)) outHdrs[String(k).toLowerCase()] = v;
        this.headersSent = true;
      },
      end(b) { body = b === undefined ? "" : String(b); this.writableEnded = true; },
    };
    const handled = await mw(reqObj, res, (err) => {
      if (err !== undefined && err !== null) {
        nextErr = err;
        return;
      }
      dispatched = true;
      status = 200;
      res.statusCode = 200;
      res.writableEnded = true;
    });
    return { handled, status, body, headers: outHdrs, dispatched, nextErr };
  };

  await t.test("56.1 (#9, #10, #11, #12) Middleware bounded commit reads, HEAD 503 bodyless response, cancellable plain session write, and bounded stalled checkpoint writes", { timeout: 10000 }, async () => {
    // (#9) Commit reads route through boundedExtGet (participating in maxPendingSharedReads & receiving AbortSignal)
    {
      const backing = new Map();
      let sessGetCount = 0;
      let commitSignalAborted = false;
      let releaseStalledCommitRead = null;
      const casStore = {
        supportsAbortSignal: true,
        async get(k, opts) {
          if (k.startsWith("ps:sess:")) {
            sessGetCount += 1;
            if (sessGetCount === 2) {
              // 1st read = initial lookup; 2nd read = CAS commit read (stall it without honoring abort so it stays occupied!)
              if (opts && opts.signal) {
                opts.signal.addEventListener("abort", () => { commitSignalAborted = true; });
              }
              return new Promise((resolve) => {
                releaseStalledCommitRead = () => resolve(backing.has(k) ? structuredClone(backing.get(k)) : null);
              });
            }
          }
          return backing.has(k) ? structuredClone(backing.get(k)) : null;
        },
        async set(k, v) { backing.set(k, structuredClone(v)); },
        async compareAndSet(k, expected, next) {
          const cur = backing.has(k) ? backing.get(k) : null;
          if (expected === null && cur !== null) return false;
          backing.set(k, structuredClone(next));
          return true;
        },
      };
      const mw9 = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass36-commit-read-secret-32byte",
        protectedPaths: ["/api"],
        store: casStore,
        storeTimeoutMs: 25,
        maxPendingSharedReads: 1,
      });
      const s = mw9.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const rec = mw9.engine.exportSessionRecord(s.sessionId);
      backing.set(`ps:sess:${s.sessionId}`, structuredClone(rec));

      const r1 = await wait36(runMw36(mw9, makeSignedReq36(mw9.engine, rec, { seq: 1, canary: s.canary, nonce: "p36_cm_n000001" })), 500, "r1 hung");
      assert.equal(r1.status, 503);
      assert.equal(commitSignalAborted, true, "Pass-36 #9: Timed-out commit read MUST receive and abort its AbortSignal via boundedExtGet");
      assert.equal(sessGetCount, 2);

      // Next request MUST immediately hit SHARED_STORE_READ_SATURATED without starting a 3rd extStore.get!
      const r2 = await wait36(runMw36(mw9, makeSignedReq36(mw9.engine, rec, { seq: 1, canary: s.canary, nonce: "p36_cm_n000002" })), 500, "r2 hung");
      assert.equal(r2.status, 503);
      assert.match(String(r2.body || ""), /SHARED_STORE_READ_SATURATED/);
      assert.equal(sessGetCount, 2, `Pass-36 #9: Stalled commit read MUST occupy maxPendingSharedReads (sessGetCount=${sessGetCount})`);
      releaseStalledCommitRead();
      await new Promise((r) => setTimeout(r, 15));
    }

    // (#10) Retryable 503 on protected HEAD request ends with NO body (safe under Node rejectNonStandardBodyWrites: true!)
    {
      const headStore = {
        supportsAbortSignal: true,
        async get() { return new Promise(() => {}); },
        async set() {},
        async setIfNotExists() { return true; },
      };
      const mw10 = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass36-head-503-secret-32bytes00",
        protectedPaths: ["/api"],
        store: headStore,
        storeTimeoutMs: 20,
      });
      const s10 = mw10.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const rec10 = mw10.engine.exportSessionRecord(s10.sessionId);
      let serverErr = null;
      const srv = httpMod.createServer({ rejectNonStandardBodyWrites: true }, async (req, res) => {
        try {
          const handled = await mw10(req, res);
          if (!handled && !res.writableEnded) { res.writeHead(200); res.end(); }
        } catch (e) {
          serverErr = e;
          if (!res.writableEnded) { res.statusCode = 500; res.end(); }
        }
      });
      await new Promise((r) => srv.listen(0, "127.0.0.1", r));
      try {
        const port = srv.address().port;
        const spec = makeSignedReq36(mw10.engine, rec10, { method: "HEAD", url: "/api/head-503", seq: 1, canary: s10.canary, nonce: "p36_hd_n000001" });
        const headResp = await new Promise((resolve, reject) => {
          const rq = httpMod.request({ host: "127.0.0.1", port, method: "HEAD", path: "/api/head-503", headers: spec.headers }, (rs) => {
            const chunks = [];
            rs.on("data", (c) => chunks.push(c));
            rs.on("end", () => resolve({ status: rs.statusCode, headers: rs.headers, bodyLen: Buffer.concat(chunks).length }));
          });
          rq.on("error", reject);
          rq.end();
        });
        assert.equal(serverErr, null, `Pass-36 #10: HEAD 503 MUST NOT throw under rejectNonStandardBodyWrites (got ${serverErr && serverErr.message})`);
        assert.equal(headResp.status, 503);
        assert.equal(headResp.headers["retry-after"], "1");
        assert.equal(headResp.bodyLen, 0, "Pass-36 #10: HEAD 503 MUST NOT send a response body");
      } finally {
        await new Promise((r) => srv.close(r));
      }
    }

    // (#11) Single-worker plain extStore.set with supportsAbortSignal: true receives AbortSignal, aborts on timeout,
    //       clears fence once adapter settles, and allows next fresh proof to succeed with 200!
    {
      const backing = new Map();
      let stallFirstSet = true;
      let setAbortSeen = false;
      const plainAbortStore = {
        supportsAbortSignal: true,
        async get(k) { return backing.has(k) ? structuredClone(backing.get(k)) : null; },
        set(k, v, _ttl, opts) {
          if (k.startsWith("ps:sess:") && stallFirstSet) {
            stallFirstSet = false;
            return new Promise((resolve, reject) => {
              if (opts && opts.signal) {
                opts.signal.addEventListener("abort", () => {
                  setAbortSeen = true;
                  reject(new Error("ABORTED_PLAIN_SET"));
                }, { once: true });
              }
            });
          }
          backing.set(k, structuredClone(v));
          return Promise.resolve();
        },
      };
      const mw11 = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass36-plain-abort-secret-32byte",
        protectedPaths: ["/api"],
        store: plainAbortStore,
        singleWorkerStore: true,
        storeTimeoutMs: 25,
      });
      const s11 = mw11.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const rec11 = mw11.engine.exportSessionRecord(s11.sessionId);
      backing.set(`ps:sess:${s11.sessionId}`, structuredClone(rec11));

      const r1 = await wait36(runMw36(mw11, makeSignedReq36(mw11.engine, rec11, { seq: 1, canary: s11.canary, nonce: "p36_pl_n000001" })), 500, "plain r1 hung");
      assert.equal(r1.status, 503);
      assert.equal(setAbortSeen, true, "Pass-36 #11: Stalled plain single-worker extStore.set MUST receive and trigger AbortSignal on timeout");
      await new Promise((r) => setTimeout(r, 15));

      const r2 = await wait36(runMw36(mw11, makeSignedReq36(mw11.engine, rec11, { seq: 1, canary: s11.canary, nonce: "p36_pl_n000002" })), 500, "plain r2 hung");
      assert.equal(r2.dispatched, true, `Pass-37 #13: Plain-write recovery MUST dispatch normally (nextErr=${r2.nextErr && r2.nextErr.message})`);
      assert.equal(r2.nextErr, null);
      assert.equal(r2.status, 200, `Pass-36 #11: Fresh valid proof MUST succeed after aborted plain write settles and releases fence (got ${r2.status} ${r2.body})`);
      assert.ok(typeof r2.headers["x-ps-next-canary"] === "string" && r2.headers["x-ps-next-canary"].length >= 16 && r2.headers["x-ps-next-canary"] !== s11.canary);
      assert.equal(backing.get(`ps:sess:${s11.sessionId}`).lastSeq, 1);
    }

    // (#12) Stalled background checkpoint extStore.set stays counted against maxPendingHeadRepairs until settled!
    {
      const backing = new Map();
      let checkpointSetCalls = 0;
      let releaseCheckpoint = null;
      let secondCheckpointDone;
      const secondCheckpointDoneP = new Promise((r) => { secondCheckpointDone = r; });
      const headStore = {
        supportsAbortSignal: true,
        async get(k) { return backing.has(k) ? structuredClone(backing.get(k)) : null; },
        set(k, v) {
          if (k.startsWith("ps:sess:")) {
            checkpointSetCalls += 1;
            if (checkpointSetCalls === 1) {
              // Intentionally ignore abort to simulate an adapter whose checkpoint write stays unsettled after timeout!
              return new Promise((resolve) => {
                releaseCheckpoint = () => { backing.set(k, structuredClone(v)); resolve(); };
              });
            }
            backing.set(k, structuredClone(v));
            if (checkpointSetCalls === 2) secondCheckpointDone();
            return Promise.resolve();
          }
          backing.set(k, structuredClone(v));
          return Promise.resolve();
        },
        async setIfNotExists(k, v) {
          if (backing.has(k)) return false;
          backing.set(k, structuredClone(v));
          return true;
        },
      };
      const mw12 = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass36-head-limit-secret-32bytes",
        protectedPaths: ["/api"],
        store: headStore,
        storeTimeoutMs: 25,
        maxPendingHeadRepairs: 1,
      });
      const sA = mw12.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const recA = mw12.engine.exportSessionRecord(sA.sessionId);
      backing.set(`ps:sess:${sA.sessionId}`, structuredClone(recA));
      const sB = mw12.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const recB = mw12.engine.exportSessionRecord(sB.sessionId);
      backing.set(`ps:sess:${sB.sessionId}`, structuredClone(recB));
      const sC = mw12.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const recC = mw12.engine.exportSessionRecord(sC.sessionId);
      backing.set(`ps:sess:${sC.sessionId}`, structuredClone(recC));

      // Session A commits durable edge -> responds 200 immediately while background checkpoint set stalls!
      const rA = await wait36(runMw36(mw12, makeSignedReq36(mw12.engine, recA, { seq: 1, canary: sA.canary, nonce: "p36_hd_a000001" })), 500, "rA hung");
      assert.equal(rA.dispatched, true, `Pass-37 #13: Session A MUST dispatch normally (nextErr=${rA.nextErr && rA.nextErr.message})`);
      assert.equal(rA.nextErr, null);
      assert.equal(rA.status, 200, "Pass-36 #12: Durable edge commit MUST still acknowledge 200 promptly while checkpoint stalls");
      assert.ok(typeof rA.headers["x-ps-next-canary"] === "string" && rA.headers["x-ps-next-canary"] !== sA.canary);
      assert.equal(mw12.engine.exportSessionRecord(sA.sessionId).lastSeq, 1);
      await new Promise((r) => setTimeout(r, 45)); // Past storeTimeoutMs (25ms), checkpoint write is STILL unsettled!
      assert.equal(checkpointSetCalls, 1);

      // Session B also commits durable edge -> responds 200, but MUST NOT launch a 2nd checkpoint set while maxPendingHeadRepairs=1 is occupied!
      const rB = await wait36(runMw36(mw12, makeSignedReq36(mw12.engine, recB, { seq: 1, canary: sB.canary, nonce: "p36_hd_b000001" })), 500, "rB hung");
      assert.equal(rB.dispatched, true, `Pass-37 #13: Session B MUST dispatch normally (nextErr=${rB.nextErr && rB.nextErr.message})`);
      assert.equal(rB.nextErr, null);
      assert.equal(rB.status, 200);
      assert.ok(typeof rB.headers["x-ps-next-canary"] === "string" && rB.headers["x-ps-next-canary"] !== sB.canary);
      assert.equal(mw12.engine.exportSessionRecord(sB.sessionId).lastSeq, 1);
      await new Promise((r) => setTimeout(r, 25));
      assert.equal(
        checkpointSetCalls,
        1,
        `Pass-36 #12: Stalled checkpoint write MUST remain counted against maxPendingHeadRepairs until settled (calls=${checkpointSetCalls})`
      );

      // Once A's stalled checkpoint settles, maintenance slot MUST be freed so another eligible checkpoint runs!
      releaseCheckpoint();
      await new Promise((r) => setTimeout(r, 15));
      const rC = await wait36(runMw36(mw12, makeSignedReq36(mw12.engine, recC, { seq: 1, canary: sC.canary, nonce: "p36_hd_c000001" })), 500, "rC hung");
      assert.equal(rC.dispatched, true, `Pass-37 #13: Session C MUST dispatch normally (nextErr=${rC.nextErr && rC.nextErr.message})`);
      assert.equal(rC.nextErr, null);
      assert.equal(rC.status, 200);
      assert.ok(typeof rC.headers["x-ps-next-canary"] === "string" && rC.headers["x-ps-next-canary"] !== sC.canary);
      await wait36(secondCheckpointDoneP, 500, "Pass-37 #12: Settling A's checkpoint MUST free the maintenance slot for Session C's checkpoint write");
      assert.equal(checkpointSetCalls, 2);
      assert.equal(backing.get(`ps:sess:${sC.sessionId}`).lastSeq, 1);
    }
  });

  await t.test("56.2 (#5, #6, #7, #8) Browser guard XHR upload.loadstart byte length, whole-op XHR timeout during handshake, external script onload detection, and detached initializer cancellation", { timeout: 10000 }, async () => {
    const buildVm36 = ({ bootDelayMs = 0, gateBoot = false, failSecondHs = false, delayFirstDerive = false, xhrInnerDelayMs = 0 } = {}) => {
      const eng = createProxySnareEngine({
        mode: "strict",
        secret: "pass36-browser-guard-secret-32by",
        protectedPaths: ["/api"],
        requireGuardIntegrity: false,
        requireBootToken: true,
      });
      const src = buildBrowserGuardScript({
        basePath: "/__proxysnare",
        protectedPaths: ["/api"],
        mode: "strict",
        antiCdp: false,
        blockConsoleEval: true,
        requireGuardIntegrity: false,
        requireBootToken: true,
      });
      const seenHeaders = [];
      const seenInnerTimeouts = [];
      const seenInnerBodyLens = [];
      let hsCalls = 0;
      let bootCalls = 0;
      let bootGateReleased = false;
      let bootAborted = false;
      let releaseBoot = null;
      let bootStarted;
      const bootStartedP = new Promise((r) => { bootStarted = r; });
      let deriveCount = 0;
      let releaseFirstDerive = null;
      let firstDeriveStarted;
      const firstDeriveStartedP = new Promise((r) => { firstDeriveStarted = r; });
      let firstDeriveDone;
      const firstDeriveDoneP = new Promise((r) => { firstDeriveDone = r; });
      const origDeriveBits = crypto.webcrypto.subtle.deriveBits.bind(crypto.webcrypto.subtle);
      class VmSubtleCrypto36 {
        generateKey(...a) { return crypto.webcrypto.subtle.generateKey(...a); }
        exportKey(...a) { return crypto.webcrypto.subtle.exportKey(...a); }
        importKey(...a) { return crypto.webcrypto.subtle.importKey(...a); }
        deriveBits(...a) {
          deriveCount += 1;
          const p = origDeriveBits(...a);
          if (delayFirstDerive && deriveCount === 1) {
            firstDeriveStarted();
            return new Promise((res, rej) => {
              releaseFirstDerive = () => p.then((v) => { firstDeriveDone(); res(v); }, (e) => { firstDeriveDone(); rej(e); });
            });
          }
          return p;
        }
        deriveKey(...a) { return crypto.webcrypto.subtle.deriveKey(...a); }
        verify(...a) { return crypto.webcrypto.subtle.verify(...a); }
        sign(...a) { return crypto.webcrypto.subtle.sign(...a); }
        digest(...a) { return crypto.webcrypto.subtle.digest(...a); }
      }
      const cryptoWrap = { subtle: new VmSubtleCrypto36(), getRandomValues: (b) => crypto.webcrypto.getRandomValues(b) };
      const ctx = vm.createContext({
        window: null, self: null, globalThis: null,
        console: { log() {}, warn() {}, error() {}, debug() {} },
        setTimeout, clearTimeout, queueMicrotask,
        URL, URLSearchParams, TextEncoder, TextDecoder, Headers, Request, Response, Blob, FormData, DOMException, AbortController,
        crypto: cryptoWrap,
        SubtleCrypto: VmSubtleCrypto36,
        CryptoKey: globalThis.CryptoKey,
        location: { origin: "https://app.example", href: "https://app.example/home", pathname: "/home", protocol: "https:" },
        navigator: { userAgent: CHROME_UA, webdriver: false },
        performance: { now: () => Date.now(), getEntriesByType: (tp) => (tp === "navigation" ? [{ name: "https://app.example/home" }] : [{ name: "https://app.example/app.js", initiatorType: "script", responseEnd: 10, transferSize: 500 }]) },
        __recInnerTmo: (t) => seenInnerTimeouts.push(t),
        __recInnerBodyLen: (n) => seenInnerBodyLens.push(n),
        __xhrInnerDelayMs: xhrInnerDelayMs,
      });
      ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
      const bootJs = `
        const _nr = new Set(); globalThis._nr = _nr;
        const origTs = Function.prototype.toString;
        const domOk = new Set(["Event","ProgressEvent","EventTarget","Node","Document","Element","HTMLElement","HTMLAnchorElement","HTMLIFrameElement","Attr","MutationObserver","MutationRecord","PerformanceObserver","XMLHttpRequest","AbortController","fetch","observe","takeRecords","disconnect","appendChild","removeChild","getAttribute","setAttribute","setAttributeNS","setAttributeNode","setAttributeNodeNS","getAttributeNames","getElementsByTagName","querySelector","querySelectorAll","createElement","createAttribute","contains","remove","addEventListener","removeEventListener","dispatchEvent","open","send","abort","setRequestHeader","overrideMimeType","getResponseHeader","getAllResponseHeaders","get attributes","get children","get childElementCount","get readyState","get status","get contentWindow","get documentElement","get origin","get pathname","get stack","get headers","get redirected","get url","get type","get target","get addedNodes","get removedNodes","get attributeName","get oldValue","get href","set href","now","getEntriesByType","debug","encode","decode","toString","TextEncoder","TextDecoder","Headers","Request","Response","VmResponse","URL","URLSearchParams","set","get","has","delete","append","clone","json","text","arrayBuffer","generateKey","exportKey","importKey","deriveBits","deriveKey","verify","sign","digest","getRandomValues","setTimeout","clearTimeout"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nr.has(this) || domOk.has(this.name))) return "function " + (this.name || "") + "() { [native code] }";
          return origTs.call(this);
        };
        const _mos = [];
        const emitChildMut = (target, added = [], removed = []) => {
          const rec = new MutationRecord({ type: "childList", target, attributeName: null, oldValue: null, addedNodes: added, removedNodes: removed });
          for (const mo of _mos) { if (mo._on) { mo._q.push(rec); queueMicrotask(() => { const b = mo.takeRecords(); if (b.length) mo._cb(b); }); } }
        };
        class Event { constructor(t) { this.type = t; this.isTrusted = true; } }
        class ProgressEvent extends Event { constructor(t, i = {}) { super(t); this.loaded = Number(i.loaded || 0); this.total = Number(i.total || 0); this.lengthComputable = Boolean(i.lengthComputable); } }
        class EventTarget {
          constructor() { this._l = new Map(); }
          addEventListener(t, fn, o) { if (typeof fn !== "function") return; const a = this._l.get(t) || []; a.push({ fn, once: Boolean(o && o.once) }); this._l.set(t, a); }
          removeEventListener(t, fn) { const a = this._l.get(t); if (a) this._l.set(t, a.filter((x) => x.fn !== fn)); }
          dispatchEvent(ev) {
            const h = this["on" + ev.type]; if (typeof h === "function") h.call(this, ev);
            const a = (this._l.get(ev.type) || []).slice();
            for (const it of a) { if (it.once) this.removeEventListener(ev.type, it.fn); it.fn.call(this, ev); }
            return true;
          }
        }
        class MutationRecord { constructor(i) { this._i = i; } get type() { return this._i.type; } get target() { return this._i.target; } get addedNodes() { return this._i.addedNodes; } get removedNodes() { return this._i.removedNodes; } get attributeName() { return this._i.attributeName; } get oldValue() { return this._i.oldValue; } }
        class MutationObserver { constructor(cb) { this._cb = cb; this._q = []; this._on = false; _mos.push(this); } observe() { this._on = true; } takeRecords() { return this._q.splice(0); } disconnect() { this._on = false; } }
        class PerformanceObserver { constructor() {} observe() {} takeRecords() { return []; } disconnect() {} }
        class Node extends EventTarget {
          constructor(nt = 1) { super(); this.nodeType = nt; this.children = []; this.childNodes = this.children; this.parentNode = null; }
          appendChild(c) { c.parentNode = this; this.children.push(c); emitChildMut(this, [c]); return c; }
          removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) this.children.splice(i, 1); c.parentNode = null; return c; }
          contains(n) { let cur = n; while (cur) { if (cur === this) return true; cur = cur.parentNode; } return false; }
        }
        class Element extends Node {
          constructor(tag) { super(1); this.tagName = String(tag || "DIV").toUpperCase(); this._a = new Map(); this.style = {}; this.textContent = ""; }
          get attributes() { return Array.from(this._a.entries()).map(([name, value]) => ({ name, value })); }
          get childElementCount() { return this.children.length; }
          getAttribute(n) { return this._a.has(String(n).toLowerCase()) ? this._a.get(String(n).toLowerCase()) : null; }
          setAttribute(n, v) { this._a.set(String(n).toLowerCase(), String(v)); }
          getAttributeNames() { return Array.from(this._a.keys()); }
          querySelectorAll(sel) {
            const out = [];
            const walk = (n) => {
              if (!n || !n.children) return;
              for (const c of n.children) {
                const match = sel === "*" || c.tagName === sel.toUpperCase() || (sel === "script:not([src])" && c.tagName === "SCRIPT" && !c.getAttribute("src"));
                if (match) out.push(c);
                walk(c);
              }
            };
            walk(this);
            return out;
          }
          getElementsByTagName(t) { return this.querySelectorAll(t); }
          remove() { if (this.parentNode) this.parentNode.removeChild(this); }
        }
        class HTMLElement extends Element {}
        class HTMLAnchorElement extends HTMLElement { constructor() { super("a"); } get href() { return this.getAttribute("href") || ""; } set href(v) { this.setAttribute("href", v); } }
        class HTMLIFrameElement extends HTMLElement { constructor() { super("iframe"); } get contentWindow() { return globalThis.__ifr36; } }
        class Document extends Node {
          constructor() { super(9); this.readyState = "complete"; this.baseURI = "https://app.example/home"; this.documentElement = new Element("html"); this.head = new Element("head"); this.body = new Element("body"); const initBtn = new Element("button"); initBtn._a.set("onclick", "void 0"); this.body.children.push(initBtn); initBtn.parentNode = this.body; this.documentElement.children.push(this.head, this.body); this.head.parentNode = this.documentElement; this.body.parentNode = this.documentElement; }
          createElement(t) { const u = String(t).toLowerCase(); if (u === "iframe") return new HTMLIFrameElement(); if (u === "a") return new HTMLAnchorElement(); return new HTMLElement(t); }
          querySelector() { return null; }
          querySelectorAll(s) { return this.documentElement.querySelectorAll(s); }
          getElementsByTagName(t) { return this.documentElement.getElementsByTagName(t); }
          addEventListener() {}
        }
        class VmResponse {
          constructor(body, init = {}) {
            this._body = typeof body === "string" ? body : "";
            this._rawBody = body;
            this._status = init.status ?? 200;
            this._headers = init.headers instanceof Headers ? init.headers : new Headers(init.headers || {});
            this._redirected = Boolean(init.redirected);
            this._url = init.url || "https://app.example/api";
            this._type = init.type || "basic";
            if (body instanceof FormData) {
              const parts = [];
              for (const [k, v] of body.entries()) parts.push(String(k) + "=" + String(v));
              this._fdBytes = new TextEncoder().encode(parts.join("&"));
              if (!this._headers.has("content-type")) this._headers.set("content-type", "multipart/form-data; boundary=mock");
            }
          }
          get ok() { return this._status >= 200 && this._status < 300; }
          get status() { return this._status; }
          get headers() { return this._headers; }
          get redirected() { return this._redirected; }
          get url() { return this._url; }
          get type() { return this._type; }
          clone() { return new VmResponse(this._body, { status: this._status, headers: this._headers, redirected: this._redirected, url: this._url, type: this._type }); }
          async json() { return JSON.parse(this._body); }
          async text() { return this._body; }
          async arrayBuffer() { return this._fdBytes ? this._fdBytes.buffer.slice(this._fdBytes.byteOffset, this._fdBytes.byteOffset + this._fdBytes.byteLength) : new TextEncoder().encode(this._body).buffer; }
        }
        class XMLHttpRequest extends EventTarget {
          constructor() { super(); this._rs = 0; this._st = 0; this.timeout = 0; this.statusText = ""; this.responseType = ""; this.response = ""; this.responseText = ""; this._rh = {}; this.upload = new EventTarget(); this._aborted = false; }
          get readyState() { return this._rs; }
          get status() { return this._st; }
          open(m, u) { this._m = m; this._u = u; this._rs = 1; }
          setRequestHeader() {}
          abort() { this._aborted = true; this._rs = 0; }
          getResponseHeader(n) { return this._rh[String(n).toLowerCase()] ?? null; }
          getAllResponseHeaders() { return ""; }
          send(b) {
            globalThis.__recInnerTmo(this.timeout);
            const rawLen = b == null ? 0 : (typeof b.byteLength === "number" ? b.byteLength : new TextEncoder().encode(String(b)).byteLength);
            globalThis.__recInnerBodyLen(rawLen);
            const finish = () => {
              if (this._aborted) return;
              this.dispatchEvent(new ProgressEvent("loadstart"));
              if (b != null) {
                const len = b.byteLength || 0;
                this.upload.dispatchEvent(new ProgressEvent("loadstart", { lengthComputable: len > 0, loaded: 0, total: len }));
                this.upload.dispatchEvent(new ProgressEvent("load", { lengthComputable: len > 0, loaded: len, total: len }));
                this.upload.dispatchEvent(new ProgressEvent("loadend", { lengthComputable: len > 0, loaded: len, total: len }));
              }
              this._st = 200; this._rs = 4;
              this._rh = { "x-ps-next-canary": "d".repeat(32) };
              this.dispatchEvent(new Event("readystatechange"));
              this.dispatchEvent(new ProgressEvent("load"));
              this.dispatchEvent(new ProgressEvent("loadend"));
            };
            if (globalThis.__xhrInnerDelayMs > 0) setTimeout(finish, globalThis.__xhrInnerDelayMs);
            else queueMicrotask(finish);
          }
        }
        globalThis.Response = VmResponse; globalThis.Event = Event; globalThis.ProgressEvent = ProgressEvent;
        globalThis.EventTarget = EventTarget; globalThis.Node = Node; globalThis.Document = Document;
        globalThis.Element = Element; globalThis.HTMLElement = HTMLElement; globalThis.HTMLAnchorElement = HTMLAnchorElement;
        globalThis.HTMLIFrameElement = HTMLIFrameElement; globalThis.MutationObserver = MutationObserver;
        globalThis.MutationRecord = MutationRecord; globalThis.PerformanceObserver = PerformanceObserver; globalThis.XMLHttpRequest = XMLHttpRequest;
        globalThis.document = new Document(); globalThis.addEventListener = () => {}; globalThis.removeEventListener = () => {}; globalThis.__emitChildMut36 = emitChildMut;
      `;
      const ifr36 = vm.runInContext(`(() => { const o = Function.prototype.toString; Function.prototype.toString = function toString() { if (typeof this === "function" && globalThis.__ok(this)) return "function " + (this.name || "") + "() { [native code] }"; return o.call(this); }; return globalThis; })();`, vm.createContext({
        console: ctx.console, TextEncoder, Headers, Response, setTimeout, clearTimeout,
        __ok: (fn) => Boolean(ctx._nr && ctx._nr.has(fn)) || new Set(["Event","ProgressEvent","EventTarget","Node","Document","Element","HTMLElement","HTMLAnchorElement","HTMLIFrameElement","MutationObserver","MutationRecord","PerformanceObserver","XMLHttpRequest","fetch","observe","takeRecords","disconnect","appendChild","removeChild","getAttribute","setAttribute","setAttributeNS","setAttributeNode","setAttributeNodeNS","getAttributeNames","getElementsByTagName","querySelector","querySelectorAll","createElement","contains","remove","addEventListener","removeEventListener","dispatchEvent","open","send","abort","setRequestHeader","overrideMimeType","getResponseHeader","getAllResponseHeaders","get attributes","get children","get childElementCount","get readyState","get status","get contentWindow","get documentElement","get origin","get pathname","get stack","get headers","get redirected","get url","get type","get target","get addedNodes","get removedNodes","get attributeName","get oldValue","get href","set href","now","getEntriesByType","debug","encode","decode","toString","TextEncoder","TextDecoder","Headers","Request","Response","VmResponse","URL","URLSearchParams","set","get","has","delete","append","clone","json","text","arrayBuffer","generateKey","exportKey","importKey","deriveBits","deriveKey","verify","sign","digest","getRandomValues","setTimeout","clearTimeout"]).has(fn.name),
      }));
      ctx.__ifr36 = ifr36;
      vm.runInContext(bootJs, ctx, { filename: "https://app.example/home" });
      ifr36.Event = ctx.Event; ifr36.EventTarget = ctx.EventTarget; ifr36.MutationObserver = ctx.MutationObserver; ifr36.MutationRecord = ctx.MutationRecord; ifr36.PerformanceObserver = ctx.PerformanceObserver; ifr36.Response = ctx.Response;
      ctx.__hostFetch36 = async (input, init) => {
        const u = typeof input === "string" ? input : input.url;
        if (u.endsWith("/__proxysnare/boot")) {
          bootCalls += 1;
          bootStarted();
          if (gateBoot) {
            if (init && init.signal) {
              if (init.signal.aborted) bootAborted = true;
              else init.signal.addEventListener("abort", () => { bootAborted = true; }, { once: true });
            }
            await new Promise((resolve) => {
              releaseBoot = () => { bootGateReleased = true; resolve(); };
            });
          } else if (bootDelayMs > 0) {
            await new Promise((resolve, reject) => {
              const t = setTimeout(resolve, bootDelayMs);
              if (init && init.signal) {
                init.signal.addEventListener("abort", () => { clearTimeout(t); reject(new Error("BOOT_ABORTED")); }, { once: true });
              }
            });
          }
          const b = eng.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
          return new ctx.Response(JSON.stringify(b), { status: 200, headers: { "content-type": "application/json" } });
        }
        if (u.endsWith("/__proxysnare/handshake")) {
          hsCalls += 1;
          if (failSecondHs && hsCalls === 2) {
            return new ctx.Response(JSON.stringify({ ok: false, error: "TEMP_FAIL" }), { status: 503, headers: { "content-type": "application/json" } });
          }
          const p = JSON.parse(String((init && init.body) || "{}"));
          const hsBind = crypto.createHash("sha256").update(`${p.guardHash || ""}|${p.cdpActive ? "1" : "0"}|${p.browserProof?.d || ""}`).digest("hex");
          const sess = eng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: p.clientPubB64, bootToken: p.bootToken, hsBind });
          return new ctx.Response(JSON.stringify(sess), { status: 200, headers: { "content-type": "application/json" } });
        }
        const h = new Headers(init && init.headers);
        seenHeaders.push({ path: new URL(u, "https://app.example").pathname, sid: h.get("X-PS-Session") || "", ctx: h.get("X-PS-Ctx") || "" });
        return new ctx.Response("ok", { status: 200, headers: { "x-ps-next-canary": "e".repeat(32) } });
      };
      vm.runInContext(`globalThis.fetch = function fetch(i, o) { return globalThis.__hostFetch36(i, o); }; _nr.add(globalThis.fetch);`, ctx);
      vm.runInContext(src, ctx, { filename: "https://app.example/__proxysnare/guard.js" });
      return {
        ctx, seenHeaders, seenInnerTimeouts, seenInnerBodyLens,
        bootStartedP,
        isBootReleased: () => bootGateReleased,
        wasBootAborted: () => bootAborted,
        releaseBoot: () => releaseBoot && releaseBoot(),
        firstDeriveStartedP, firstDeriveDoneP,
        releaseFirstDerive: () => releaseFirstDerive && releaseFirstDerive(),
        getHsCalls: () => hsCalls,
        getBootCalls: () => bootCalls,
      };
    };

    // (#5) Protected POST reports exact encoded byte length in upload.loadstart for sync string ("abc" -> 3) AND async FormData!
    {
      const vm5 = buildVm36();
      const xSync = new vm5.ctx.XMLHttpRequest();
      const upSyncLs = [];
      xSync.upload.addEventListener("loadstart", (ev) => upSyncLs.push({ lc: ev.lengthComputable, loaded: ev.loaded, total: ev.total }));
      const doneSync = new Promise((r) => xSync.addEventListener("loadend", r, { once: true }));
      xSync.open("POST", "/api/up-abc", true);
      xSync.send("abc");
      await wait36(doneSync, 1500, "Pass-36 #5 sync POST hung");
      assert.deepEqual(
        upSyncLs,
        [{ lc: true, loaded: 0, total: 3 }],
        `Pass-36 #5: Protected POST 'abc' MUST report exact upload byte length=3 in upload.loadstart (got ${JSON.stringify(upSyncLs)})`
      );
      assert.equal(vm5.seenInnerBodyLens[0], 3);

      const xAsync = new vm5.ctx.XMLHttpRequest();
      const upAsyncLs = [];
      xAsync.upload.addEventListener("loadstart", (ev) => upAsyncLs.push({ lc: ev.lengthComputable, loaded: ev.loaded, total: ev.total }));
      const doneAsync = new Promise((r) => xAsync.addEventListener("loadend", r, { once: true }));
      const fd = new vm5.ctx.FormData();
      fd.append("k", "value");
      xAsync.open("POST", "/api/up-fd", true);
      xAsync.send(fd);
      await wait36(doneAsync, 1500, "Pass-36 #5 FormData POST hung");
      assert.equal(upAsyncLs.length, 1, `Pass-36 #5: Async FormData upload MUST fire upload.loadstart exactly once (got ${JSON.stringify(upAsyncLs)})`);
      assert.equal(upAsyncLs[0].lc, true);
      assert.equal(vm5.seenInnerBodyLens.length, 2);
      assert.ok(vm5.seenInnerBodyLens[1] > 0);
      assert.equal(
        upAsyncLs[0].total,
        vm5.seenInnerBodyLens[1],
        `Pass-37 #11: Async FormData upload.loadstart total (${upAsyncLs[0].total}) MUST equal finalized body byte length sent to XMLHttpRequest.send (${vm5.seenInnerBodyLens[1]})`
      );
    }

    // (#6) XHR timeout applies across pending cold handshake AND carries remaining budget into inner XHR!
    {
      const vmTmo = buildVm36({ gateBoot: true });
      const xSlow = new vmTmo.ctx.XMLHttpRequest();
      const evs = [];
      for (const e of ["loadstart", "timeout", "error", "load", "loadend"]) {
        xSlow.addEventListener(e, () => evs.push(e));
      }
      const doneSlow = new Promise((r) => xSlow.addEventListener("loadend", r, { once: true }));
      xSlow.open("GET", "/api/tmo-during-hs", true);
      xSlow.timeout = 40;
      xSlow.send();
      try {
        await wait36(vmTmo.bootStartedP, 500, "Pass-37 #8: gated /boot did not start");
        await wait36(doneSlow, 500, "Pass-36 #6: XHR timeout during pending cold handshake MUST fire while boot gate is still pending");
        assert.equal(vmTmo.isBootReleased(), false, "Pass-37 #8: XHR timeout MUST fire BEFORE boot gate is released");
        assert.equal(vmTmo.wasBootAborted(), true, "Pass-37 #8: XHR timeout MUST signal abort to pending /boot");
        assert.deepEqual(evs, ["loadstart", "timeout", "loadend"], `Pass-36 #6: Timed-out XHR during handshake MUST fire loadstart, timeout, loadend once (got ${JSON.stringify(evs)})`);
        assert.equal(vmTmo.seenInnerTimeouts.length, 0, "Pass-36 #6: Timed-out handshake XHR MUST cancel before opening inner XHR");
      } finally {
        vmTmo.releaseBoot();
      }

      // Remaining budget check: cold boot takes ~50ms out of 250ms budget -> inner XHR receives reduced remaining timeout!
      const vmRem = buildVm36({ bootDelayMs: 55 });
      const xRem = new vmRem.ctx.XMLHttpRequest();
      const doneRem = new Promise((r) => xRem.addEventListener("loadend", r, { once: true }));
      xRem.open("GET", "/api/tmo-rem", true);
      xRem.timeout = 250;
      xRem.send();
      await wait36(doneRem, 1000, "Pass-36 #6 remaining budget XHR hung");
      assert.equal(vmRem.seenInnerTimeouts.length, 1);
      assert.ok(
        vmRem.seenInnerTimeouts[0] > 0 && vmRem.seenInnerTimeouts[0] <= 210,
        `Pass-36 #6: Inner XHR MUST inherit remaining timeout budget after handshake delay (got ${vmRem.seenInnerTimeouts[0]}ms out of 250ms)`
      );
    }

    // (#7) External <script src="..."> with inline onload handler set before insertion MUST latch ce=1 via childList observer,
    //      while plain <script src="..."> stays ce=0!
    {
      const vm7 = buildVm36();
      // Plain external script without onload (attributes set prior to insertion, observed via childList MutationRecord) -> ce=0!
      vm.runInContext(`
        const sPlain = new HTMLElement("script");
        sPlain._a.set("src", "/static/plain.js");
        document.head.children.push(sPlain);
        sPlain.parentNode = document.head;
        globalThis.__emitChildMut36(document.head, [sPlain]);
      `, vm7.ctx);
      await new Promise((r) => setTimeout(r, 15));
      await runCleanVmMicrotask(vm7.ctx, `Promise.resolve().then(function onclick() { return window.fetch("/api/ext-plain", { method: "POST", body: "{}" }); });`, "https://app.example/home");
      const plainH = vm7.seenHeaders.find((h) => h.path === "/api/ext-plain");
      assert.ok(plainH && plainH.ctx.includes("ce=0"), `Pass-36 #7: Plain external <script src=...> MUST remain ce=0 (got ${JSON.stringify(plainH)})`);

      // External script WITH inline onload attribute set before insertion -> childList observer MUST latch ce=1!
      vm.runInContext(`
        const sOnload = new HTMLElement("script");
        sOnload._a.set("src", "/static/evil.js");
        sOnload._a.set("onload", "pwn()");
        document.head.children.push(sOnload);
        sOnload.parentNode = document.head;
        globalThis.__emitChildMut36(document.head, [sOnload]);
      `, vm7.ctx);
      await new Promise((r) => setTimeout(r, 15));
      await runCleanVmMicrotask(vm7.ctx, `Promise.resolve().then(function onclick() { return window.fetch("/api/ext-onload", { method: "POST", body: "{}" }); });`, "https://app.example/home");
      const onloadH = vm7.seenHeaders.find((h) => h.path === "/api/ext-onload");
      assert.ok(onloadH && onloadH.ctx.includes("ce=1"), `Pass-36 #7: External <script src=... onload=...> MUST latch ce=1 (got ${JSON.stringify(onloadH)})`);
    }

    // (#8) Detached aborted initializer (after 50ms wait) MUST be marked cancelled so it CANNOT publish its session after replacement takes ownership!
    {
      const vm8 = buildVm36({ delayFirstDerive: true, failSecondHs: true });
      const ac1 = new vm8.ctx.AbortController();
      const f1 = vm8.ctx.fetch("/api/init-1", { method: "POST", body: "{}", signal: ac1.signal });
      await wait36(vm8.firstDeriveStartedP, 1000, "First init did not reach deriveBits");
      // Abort last caller AFTER /handshake response has been read (while deriveBits is pending)
      ac1.abort(new Error("ABORT_AFTER_HS"));
      await assert.rejects(() => wait36(f1, 500, "f1 did not abort"), /ABORT_AFTER_HS/);

      // Second caller waits 50ms, detaches prevRec (marking prevRec.cancelled = true), starts replacement handshake #2 which fails (503)
      const f2 = vm8.ctx.fetch("/api/init-2", { method: "POST", body: "{}" });
      await assert.rejects(
        () => wait36(f2, 1000, "f2 did not fail on 503 replacement handshake"),
        /PROXYSNARE_HANDSHAKE_FAILED_503/
      );
      assert.equal(vm8.getHsCalls(), 2);

      // Now let detached first initializer finish deriving its key — it MUST NOT publish its session!
      vm8.releaseFirstDerive();
      await wait36(vm8.firstDeriveDoneP, 500, "detached deriveBits did not finish");
      await new Promise((r) => setTimeout(r, 25));

      // Third caller MUST start a fresh 3rd handshake rather than reusing the detached first initializer's session!
      const f3 = await wait36(vm8.ctx.fetch("/api/init-3", { method: "POST", body: "{}" }), 1500, "f3 hung");
      assert.equal(f3.status, 200);
      assert.equal(
        vm8.getHsCalls(),
        3,
        `Pass-36 #8: Detached initializer MUST NOT publish session after replacement took ownership (hsCalls=${vm8.getHsCalls()})`
      );
    }
  });
});

test("57. Pass-37 audit regressions: plain-write fence reset retry, storeTimeoutMs timer-limit validation, bounded/cancellable shared writes (CAS, boot claim, handshake persist), post-send xhr.timeout updates, upload timeout suppression, abortable Fetch stream/Request body prep, and inherited RequestInit.signal forwarding", async (t) => {
  const wait37 = (p, ms, msg) => {
    let tid;
    return Promise.race([
      p,
      new Promise((_, rej) => { tid = setTimeout(() => rej(new Error(msg || "timeout")), ms); }),
    ]).finally(() => clearTimeout(tid));
  };
  const makeSignedReq37 = (engine, rec, { method = "GET", url = "/api/data", body = "", seq = 1, canary, nonce }) => {
    const ts = String(Date.now());
    const ctxHdr = "ce=0;cdp=0;ug=1;ga=10;ik=0";
    const keyHex = Buffer.from(rec.keyB64, "base64").toString("hex");
    const proof = engine.signRequest({
      sessionKeyHex: keyHex,
      method,
      pathWithQuery: url,
      body,
      seq: String(seq),
      ts,
      nonce,
      canary,
      ctx: ctxHdr,
    });
    return {
      method,
      url,
      body,
      socket: { remoteAddress: "127.0.0.1" },
      headers: makeBrowserHeaders({
        "sec-fetch-site": "same-origin",
        "sec-fetch-mode": "cors",
        "x-ps-session": rec.sessionId,
        "x-ps-seq": String(seq),
        "x-ps-ts": ts,
        "x-ps-nonce": nonce,
        "x-ps-canary": canary,
        "x-ps-ctx": ctxHdr,
        "x-ps-proof": proof,
      }),
    };
  };
  const runMw37 = async (mw, reqObj) => {
    let status = 0;
    let body = null;
    let dispatched = false;
    let nextErr = null;
    const outHdrs = {};
    const res = {
      statusCode: 0,
      headersSent: false,
      writableEnded: false,
      setHeader(k, v) { outHdrs[String(k).toLowerCase()] = v; },
      getHeader(k) { return outHdrs[String(k).toLowerCase()]; },
      writeHead(st, h) {
        status = st;
        this.statusCode = st;
        if (h) for (const [k, v] of Object.entries(h)) outHdrs[String(k).toLowerCase()] = v;
        this.headersSent = true;
      },
      end(b) { body = b === undefined ? "" : String(b); this.writableEnded = true; },
    };
    const handled = await mw(reqObj, res, (err) => {
      if (err !== undefined && err !== null) {
        nextErr = err;
        return;
      }
      dispatched = true;
      status = 200;
      res.statusCode = 200;
      res.writableEnded = true;
    });
    return { handled, status, body, headers: outHdrs, dispatched, nextErr };
  };

  await t.test("57.1 (#5, #6, #7) Middleware plain-write fence reset retry, storeTimeoutMs range validation, and bounded/cancellable shared writes", { timeout: 10000 }, async () => {
    // (#6) Reject storeTimeoutMs above Node's 32-bit timer limit (including derived outer commit-queue timeout)!
    assert.throws(
      () => createProxySnareMiddleware({ mode: "strict", secret: "pass37-timeout-limit-secret-32by", protectedPaths: ["/api"], storeTimeoutMs: 2147483648 }),
      RangeError,
      "Pass-37 #6: storeTimeoutMs=2147483648 MUST throw RangeError"
    );
    assert.throws(
      () => createProxySnareMiddleware({ mode: "strict", secret: "pass37-timeout-limit-secret-32by", protectedPaths: ["/api"], storeTimeoutMs: 1_073_741_824 }),
      RangeError,
      "Pass-37 #6: storeTimeoutMs exceeding floor(2147483647/2) MUST throw RangeError for derived outer commit timeout"
    );
    assert.doesNotThrow(
      () => createProxySnareMiddleware({ mode: "strict", secret: "pass37-timeout-limit-secret-32by", protectedPaths: ["/api"], storeTimeoutMs: 1_073_741_823 }),
      "Pass-37 #6: max valid storeTimeoutMs (1_073_741_823) MUST be accepted"
    );
    assert.doesNotThrow(
      () => createProxySnareMiddleware({ mode: "strict", secret: "pass37-timeout-limit-secret-32by", protectedPaths: ["/api"], storeTimeoutMs: 5 }),
      "Pass-37 #6: small storeTimeoutMs (< 10) MUST preserve existing fallback behavior"
    );

    // (#5) Plain-write fence retries store.reset() after first reset() returns false and recovers once reset() confirms retirement!
    {
      const backing = new Map();
      let setCalls = 0;
      let resetCalls = 0;
      let allowReset = false;
      const plainResetStore = {
        async get(k) { return backing.has(k) ? structuredClone(backing.get(k)) : null; },
        set(k, v) {
          if (k.startsWith("ps:sess:")) {
            setCalls += 1;
            if (setCalls === 1) {
              // Permanently unsettled write — only reset() returning true can retire the fence!
              return new Promise(() => {});
            }
          }
          backing.set(k, structuredClone(v));
          return Promise.resolve();
        },
        async reset() {
          resetCalls += 1;
          return allowReset;
        },
      };
      const mw5 = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass37-plain-fence-reset-32bytes",
        protectedPaths: ["/api"],
        store: plainResetStore,
        singleWorkerStore: true,
        storeTimeoutMs: 25,
      });
      const s5 = mw5.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const rec5 = mw5.engine.exportSessionRecord(s5.sessionId);
      backing.set(`ps:sess:${s5.sessionId}`, structuredClone(rec5));

      // Request 1 stalls in plain set -> triggers reset #1 which returns false -> fence stays in place.
      const r1 = await wait37(runMw37(mw5, makeSignedReq37(mw5.engine, rec5, { seq: 1, canary: s5.canary, nonce: "p37_pf_n000001" })), 500, "r1 hung");
      assert.equal(r1.status, 503);
      assert.equal(r1.dispatched, false);
      assert.equal(resetCalls, 1);

      // Wait past reset throttle cooldown while reset() still returns false -> fence MUST remain and request 2 MUST return 503.
      await new Promise((r) => setTimeout(r, 35));
      const r2 = await wait37(runMw37(mw5, makeSignedReq37(mw5.engine, rec5, { seq: 1, canary: s5.canary, nonce: "p37_pf_n000002" })), 500, "r2 hung");
      assert.equal(r2.status, 503);
      assert.equal(r2.dispatched, false);
      assert.ok(resetCalls >= 2, `Pass-37 #5: Later valid transition on fenced plain write MUST retry reset() (resetCalls=${resetCalls})`);

      // Adapter recovers: next reset() confirms retirement (true) -> Request 3 retires fence and commits cleanly!
      allowReset = true;
      await new Promise((r) => setTimeout(r, 35));
      const r3 = await wait37(runMw37(mw5, makeSignedReq37(mw5.engine, rec5, { seq: 1, canary: s5.canary, nonce: "p37_pf_n000003" })), 500, "r3 hung");
      assert.equal(r3.dispatched, true, `Pass-37 #5: Confirmed reset() MUST retire fence and commit (status=${r3.status} body=${r3.body})`);
      assert.equal(r3.nextErr, null);
      assert.equal(r3.status, 200);
      assert.ok(typeof r3.headers["x-ps-next-canary"] === "string" && r3.headers["x-ps-next-canary"] !== s5.canary);
      assert.equal(backing.get(`ps:sess:${s5.sessionId}`).lastSeq, 1);
    }

    // (#7a) Bounded, cancellable CAS write (no reset()): receives AbortSignal, retains write slot until settled, then frees slot!
    {
      const backing = new Map();
      let casCalls = 0;
      let casAbortSeen = false;
      let releaseCas = null;
      const casWriteStore = {
        supportsAbortSignal: true,
        async get(k) { return backing.has(k) ? structuredClone(backing.get(k)) : null; },
        async set(k, v) { backing.set(k, structuredClone(v)); },
        compareAndSet(k, expected, next, _ttl, opts) {
          if (k.startsWith("ps:sess:")) {
            casCalls += 1;
            if (casCalls === 1) {
              if (opts && opts.signal) {
                opts.signal.addEventListener("abort", () => { casAbortSeen = true; }, { once: true });
              }
              return new Promise((resolve) => {
                releaseCas = () => resolve(false);
              });
            }
          }
          const cur = backing.has(k) ? backing.get(k) : null;
          if (expected === null && cur !== null) return Promise.resolve(false);
          backing.set(k, structuredClone(next));
          return Promise.resolve(true);
        },
      };
      const mw7a = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass37-bounded-cas-secret-32byte",
        protectedPaths: ["/api"],
        store: casWriteStore,
        storeTimeoutMs: 25,
        maxPendingSharedWrites: 1,
      });
      const s7 = mw7a.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const rec7 = mw7a.engine.exportSessionRecord(s7.sessionId);
      backing.set(`ps:sess:${s7.sessionId}`, structuredClone(rec7));

      const r1 = await wait37(runMw37(mw7a, makeSignedReq37(mw7a.engine, rec7, { seq: 1, canary: s7.canary, nonce: "p37_cw_n000001" })), 500, "cas r1 hung");
      assert.equal(r1.status, 503);
      assert.equal(r1.dispatched, false);
      assert.equal(casAbortSeen, true, "Pass-37 #7: Stalled CAS write MUST receive and abort its AbortSignal");
      assert.equal(casCalls, 1);

      // While CAS write is still unsettled, maxPendingSharedWrites=1 MUST reject a 2nd request without launching another CAS write!
      const r2 = await wait37(runMw37(mw7a, makeSignedReq37(mw7a.engine, rec7, { seq: 1, canary: s7.canary, nonce: "p37_cw_n000002" })), 500, "cas r2 hung");
      assert.equal(r2.status, 503);
      assert.equal(r2.dispatched, false);
      assert.match(String(r2.body || ""), /SHARED_STORE_WRITE_SATURATED/);
      assert.equal(casCalls, 1, `Pass-37 #7: Unsettled CAS write MUST hold write slot (casCalls=${casCalls})`);

      // Settling the stalled CAS frees the slot -> next transition succeeds!
      releaseCas();
      await new Promise((r) => setTimeout(r, 15));
      const r3 = await wait37(runMw37(mw7a, makeSignedReq37(mw7a.engine, rec7, { seq: 1, canary: s7.canary, nonce: "p37_cw_n000003" })), 500, "cas r3 hung");
      assert.equal(r3.dispatched, true, `Pass-37 #7: Settling CAS MUST free slot and allow next transition (status=${r3.status} body=${r3.body})`);
      assert.equal(r3.nextErr, null);
      assert.equal(r3.status, 200);
      assert.equal(casCalls, 2);
      assert.equal(backing.get(`ps:sess:${s7.sessionId}`).lastSeq, 1);
    }

    // (#7b) Bounded, cancellable boot-claim and handshake session persistence writes retain their slot even after failed handshake deletes local session!
    {
      const backing = new Map();
      let hsSetCalls = 0;
      let hsSetAborted = false;
      let releaseHsSet = null;
      let bootClaimCalls = 0;
      let bootClaimAborted = false;
      let releaseBootClaim = null;
      let stallBootClaim = true;
      const hsWriteStore = {
        supportsAbortSignal: true,
        async get(k) { return backing.has(k) ? structuredClone(backing.get(k)) : null; },
        set(k, v, _ttl, opts) {
          if (k.startsWith("ps:sess:")) {
            hsSetCalls += 1;
            if (hsSetCalls === 1) {
              if (opts && opts.signal) {
                opts.signal.addEventListener("abort", () => { hsSetAborted = true; }, { once: true });
              }
              return new Promise((resolve) => {
                releaseHsSet = () => { backing.set(k, structuredClone(v)); resolve(); };
              });
            }
          }
          backing.set(k, structuredClone(v));
          return Promise.resolve();
        },
        setIfNotExists(k, v, _ttl, opts) {
          if (k.startsWith("ps:bt:")) {
            bootClaimCalls += 1;
            if (stallBootClaim && bootClaimCalls === 1) {
              if (opts && opts.signal) {
                opts.signal.addEventListener("abort", () => { bootClaimAborted = true; }, { once: true });
              }
              return new Promise((resolve) => {
                releaseBootClaim = () => resolve(false);
              });
            }
          }
          if (backing.has(k)) return Promise.resolve(false);
          backing.set(k, structuredClone(v));
          return Promise.resolve(true);
        },
      };
      const mw7b = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass37-bounded-hs-secret-32bytes",
        protectedPaths: ["/api"],
        store: hsWriteStore,
        storeTimeoutMs: 25,
        maxPendingSharedWrites: 1,
        requireGuardIntegrity: false,
        requireBootToken: true,
        handshakePowBits: 0,
      });
      const mkHsReq = () => {
        const boot = mw7b.engine.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
        const ecdh = crypto.createECDH("prime256v1");
        ecdh.generateKeys();
        return {
          method: "POST",
          url: "/__proxysnare/handshake",
          rawBody: Buffer.from(JSON.stringify({
            protocol: "PS_ECDH_V2",
            clientPubB64: ecdh.getPublicKey().toString("base64"),
            bootToken: boot.bootToken,
            powNonce: "0",
            guardHash: mw7b.guardHash,
            cdpActive: false,
          })),
          socket: { remoteAddress: "127.0.0.1" },
          headers: makeBrowserHeaders({ "host": "app.example", "content-type": "application/json", "origin": "https://app.example", "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors" }),
        };
      };

      // Boot-token claim stall: receives AbortSignal, returns 503, and holds write slot until settled!
      const hb1 = await wait37(runMw37(mw7b, mkHsReq()), 500, "boot claim r1 hung");
      assert.equal(hb1.status, 503);
      assert.equal(bootClaimAborted, true, "Pass-37 #7: Stalled boot claim MUST receive and abort AbortSignal");
      const hb2 = await wait37(runMw37(mw7b, mkHsReq()), 500, "boot claim r2 hung");
      assert.equal(hb2.status, 503);
      assert.match(String(hb2.body || ""), /SHARED_STORE_WRITE_SATURATED/);
      assert.equal(bootClaimCalls, 1);

      // Settle boot claim -> slot frees -> next handshake reaches extStore.set(ps:sess:...) and stalls there!
      stallBootClaim = false;
      releaseBootClaim();
      await new Promise((r) => setTimeout(r, 15));

      const hs1 = await wait37(runMw37(mw7b, mkHsReq()), 500, "hs persist r1 hung");
      assert.equal(hs1.status, 503);
      assert.equal(hsSetAborted, true, "Pass-37 #7: Stalled handshake session persist MUST receive and abort AbortSignal");
      assert.equal(hsSetCalls, 1);

      // Deleting the local session on failed handshake MUST NOT release the unsettled store write slot!
      const hs2 = await wait37(runMw37(mw7b, mkHsReq()), 500, "hs persist r2 hung");
      assert.equal(hs2.status, 503);
      assert.match(String(hs2.body || ""), /SHARED_STORE_WRITE_SATURATED/);
      assert.equal(hsSetCalls, 1, "Pass-37 #7: Failed handshake MUST keep pending extStore.set slot occupied until settled");

      // Settling handshake persist frees the slot -> subsequent handshake succeeds with 200!
      releaseHsSet();
      await new Promise((r) => setTimeout(r, 15));
      const hs3 = await wait37(runMw37(mw7b, mkHsReq()), 500, "hs persist r3 hung");
      assert.equal(hs3.status, 200, `Pass-37 #7: Settling handshake write MUST free slot for next handshake (got ${hs3.status} ${hs3.body})`);
      assert.equal(hsSetCalls, 2);
    }
  });

  await t.test("57.2 (#1, #2, #3, #4) Browser guard post-send xhr.timeout updates, upload abort suppression on timeout, abortable Fetch stream/Request body prep, and inherited RequestInit.signal", { timeout: 10000 }, async () => {
    const buildVm37 = ({ xhrInnerDelayMs = 0, hangXhrInner = false, gateXhrInner = false, dispatchUploadAbortOnInnerAbort = false, stallProtectedFetch = false, manualClock = false } = {}) => {
      const eng = createProxySnareEngine({
        mode: "strict",
        secret: "pass37-browser-guard-secret-32by",
        protectedPaths: ["/api"],
        requireGuardIntegrity: false,
        requireBootToken: true,
      });
      const src = buildBrowserGuardScript({
        basePath: "/__proxysnare",
        protectedPaths: ["/api"],
        mode: "strict",
        antiCdp: false,
        blockConsoleEval: true,
        requireGuardIntegrity: false,
        requireBootToken: true,
      });
      const seenInnerTimeoutUpdates = [];
      const seenInnerTimeoutSetterCalls = [];
      const seenFetchSignals = [];
      const seenProtectedPaths = [];
      let innerAborts = 0;
      let innerSendStarted;
      const innerSendStartedP = new Promise((r) => { innerSendStarted = r; });
      let releaseInnerXhr = null;
      let clockNowMs = 10_000;
      let nextTimerId = 1;
      const timerQueue = new Map();
      const clockNow = () => (manualClock ? clockNowMs : Date.now());
      const vmSetTimeout = manualClock
        ? function setTimeout(fn, delay = 0, ...args) {
            const id = nextTimerId++;
            const d = Number(delay);
            const due = clockNowMs + (Number.isFinite(d) && d > 0 ? d : 0);
            timerQueue.set(id, { id, fn, args, due });
            return id;
          }
        : setTimeout;
      const vmClearTimeout = manualClock
        ? function clearTimeout(id) {
            timerQueue.delete(id);
          }
        : clearTimeout;
      const advanceClock = (deltaMs) => {
        const target = clockNowMs + Math.max(0, Number(deltaMs) || 0);
        for (;;) {
          let nextEntry = null;
          for (const entry of timerQueue.values()) {
            if (entry.due <= target && (!nextEntry || entry.due < nextEntry.due || (entry.due === nextEntry.due && entry.id < nextEntry.id))) {
              nextEntry = entry;
            }
          }
          if (!nextEntry) break;
          timerQueue.delete(nextEntry.id);
          clockNowMs = nextEntry.due;
          if (typeof nextEntry.fn === "function") nextEntry.fn(...nextEntry.args);
        }
        clockNowMs = target;
      };
      const cryptoWrap = { subtle: crypto.webcrypto.subtle, getRandomValues: (b) => crypto.webcrypto.getRandomValues(b) };
      const ctx = vm.createContext({
        window: null, self: null, globalThis: null,
        console: { log() {}, warn() {}, error() {}, debug() {} },
        setTimeout: vmSetTimeout, clearTimeout: vmClearTimeout, queueMicrotask,
        URL, URLSearchParams, TextEncoder, TextDecoder, Headers, Request, Response, Blob, FormData, ReadableStream, DOMException, AbortController,
        crypto: cryptoWrap,
        SubtleCrypto: crypto.webcrypto.subtle.constructor,
        CryptoKey: globalThis.CryptoKey,
        location: { origin: "https://app.example", href: "https://app.example/home", pathname: "/home", protocol: "https:" },
        navigator: { userAgent: CHROME_UA, webdriver: false },
        performance: { now: () => clockNow(), getEntriesByType: (tp) => (tp === "navigation" ? [{ name: "https://app.example/home" }] : [{ name: "https://app.example/app.js", initiatorType: "script", responseEnd: 10, transferSize: 500 }]) },
        __clockNow: clockNow,
        __recInnerTmoSet: (v) => seenInnerTimeoutUpdates.push(v),
        __recInnerTmoSetterOnly: (v) => seenInnerTimeoutSetterCalls.push(v),
        __onInnerSendStarted: (rel) => { releaseInnerXhr = rel; innerSendStarted(); },
        __onInnerAbort: () => { innerAborts += 1; },
        __xhrInnerDelayMs: xhrInnerDelayMs,
        __hangXhrInner: hangXhrInner,
        __gateXhrInner: gateXhrInner,
        __dispatchUpAbtOnAbort: dispatchUploadAbortOnInnerAbort,
      });
      ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
      const bootJs = `
        const _nr = new Set(); globalThis._nr = _nr;
        const origTs = Function.prototype.toString;
        const domOk = new Set(["Event","ProgressEvent","EventTarget","Node","Document","Element","HTMLElement","HTMLAnchorElement","HTMLIFrameElement","MutationObserver","MutationRecord","PerformanceObserver","XMLHttpRequest","AbortController","ReadableStream","fetch","observe","takeRecords","disconnect","appendChild","removeChild","getAttribute","setAttribute","getAttributeNames","getElementsByTagName","querySelector","querySelectorAll","createElement","contains","remove","addEventListener","removeEventListener","dispatchEvent","open","send","abort","setRequestHeader","overrideMimeType","getResponseHeader","getAllResponseHeaders","get attributes","get children","get childElementCount","get readyState","get status","get timeout","set timeout","get contentWindow","get documentElement","get origin","get pathname","get stack","get headers","get redirected","get url","get type","get target","get addedNodes","get removedNodes","get attributeName","get oldValue","get href","set href","now","getEntriesByType","debug","encode","decode","toString","TextEncoder","TextDecoder","Headers","Request","Response","VmResponse","URL","URLSearchParams","set","get","has","delete","append","clone","json","text","arrayBuffer","generateKey","exportKey","importKey","deriveBits","deriveKey","verify","sign","digest","getRandomValues","setTimeout","clearTimeout"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nr.has(this) || domOk.has(this.name))) return "function " + (this.name || "") + "() { [native code] }";
          return origTs.call(this);
        };
        class Event { constructor(t) { this.type = t; this.isTrusted = true; } }
        class ProgressEvent extends Event { constructor(t, i = {}) { super(t); this.loaded = Number(i.loaded || 0); this.total = Number(i.total || 0); this.lengthComputable = Boolean(i.lengthComputable); } }
        class EventTarget {
          constructor() { this._l = new Map(); }
          addEventListener(t, fn, o) { if (typeof fn !== "function") return; const a = this._l.get(t) || []; a.push({ fn, once: Boolean(o && o.once) }); this._l.set(t, a); }
          removeEventListener(t, fn) { const a = this._l.get(t); if (a) this._l.set(t, a.filter((x) => x.fn !== fn)); }
          dispatchEvent(ev) {
            const h = this["on" + ev.type]; if (typeof h === "function") h.call(this, ev);
            const a = (this._l.get(ev.type) || []).slice();
            for (const it of a) { if (it.once) this.removeEventListener(ev.type, it.fn); it.fn.call(this, ev); }
            return true;
          }
        }
        class MutationRecord { constructor(i) { this._i = i; } get type() { return this._i.type; } get target() { return this._i.target; } get addedNodes() { return this._i.addedNodes; } get removedNodes() { return this._i.removedNodes; } get attributeName() { return this._i.attributeName; } get oldValue() { return this._i.oldValue; } }
        class MutationObserver { constructor() {} observe() {} takeRecords() { return []; } disconnect() {} }
        class PerformanceObserver { constructor() {} observe() {} takeRecords() { return []; } disconnect() {} }
        class Node extends EventTarget {
          constructor(nt = 1) { super(); this.nodeType = nt; this.children = []; this.childNodes = this.children; this.parentNode = null; }
          appendChild(c) { c.parentNode = this; this.children.push(c); return c; }
          removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) this.children.splice(i, 1); c.parentNode = null; return c; }
          contains(n) { let cur = n; while (cur) { if (cur === this) return true; cur = cur.parentNode; } return false; }
        }
        class Element extends Node {
          constructor(tag) { super(1); this.tagName = String(tag || "DIV").toUpperCase(); this._a = new Map(); this.style = {}; this.textContent = ""; }
          get attributes() { return Array.from(this._a.entries()).map(([name, value]) => ({ name, value })); }
          get childElementCount() { return this.children.length; }
          getAttribute(n) { return this._a.has(String(n).toLowerCase()) ? this._a.get(String(n).toLowerCase()) : null; }
          setAttribute(n, v) { this._a.set(String(n).toLowerCase(), String(v)); }
          getAttributeNames() { return Array.from(this._a.keys()); }
          querySelectorAll() { return []; }
          getElementsByTagName() { return []; }
          remove() { if (this.parentNode) this.parentNode.removeChild(this); }
        }
        class HTMLElement extends Element {}
        class HTMLAnchorElement extends HTMLElement { constructor() { super("a"); } get href() { return this.getAttribute("href") || ""; } set href(v) { this.setAttribute("href", v); } }
        class HTMLIFrameElement extends HTMLElement { constructor() { super("iframe"); } get contentWindow() { return globalThis.__ifr37; } }
        class Document extends Node {
          constructor() { super(9); this.readyState = "complete"; this.baseURI = "https://app.example/home"; this.documentElement = new Element("html"); this.head = new Element("head"); this.body = new Element("body"); this.documentElement.children.push(this.head, this.body); this.head.parentNode = this.documentElement; this.body.parentNode = this.documentElement; }
          createElement(t) { const u = String(t).toLowerCase(); if (u === "iframe") return new HTMLIFrameElement(); if (u === "a") return new HTMLAnchorElement(); return new HTMLElement(t); }
          querySelector() { return null; }
          querySelectorAll() { return []; }
          getElementsByTagName() { return []; }
          addEventListener() {}
        }
        class VmResponse {
          constructor(body, init = {}) {
            this._body = typeof body === "string" ? body : "";
            this._status = init.status ?? 200;
            this._headers = init.headers instanceof Headers ? init.headers : new Headers(init.headers || {});
            this._redirected = Boolean(init.redirected);
            this._url = init.url || "https://app.example/api";
            this._type = init.type || "basic";
          }
          get ok() { return this._status >= 200 && this._status < 300; }
          get status() { return this._status; }
          get headers() { return this._headers; }
          get redirected() { return this._redirected; }
          get url() { return this._url; }
          get type() { return this._type; }
          clone() { return new VmResponse(this._body, { status: this._status, headers: this._headers, redirected: this._redirected, url: this._url, type: this._type }); }
          async json() { return JSON.parse(this._body); }
          async text() { return this._body; }
        }
        class XMLHttpRequest extends EventTarget {
          constructor() { super(); this._rs = 0; this._st = 0; this._tmo = 0; this._sentBody = null; this._tid = null; this._tmoTid = null; this._sendStart = 0; this._done = false; this.statusText = ""; this.responseType = ""; this.response = ""; this.responseText = ""; this._rh = {}; this.upload = new EventTarget(); this._aborted = false; }
          get readyState() { return this._rs; }
          get status() { return this._st; }
          get timeout() { return this._tmo; }
          _armOwnTimeout() {
            if (this._tmoTid) { clearTimeout(this._tmoTid); this._tmoTid = null; }
            if (!this._isInner || this._aborted || this._done || !(this._tmo > 0)) return;
            const rem = Math.max(0, this._tmo - (globalThis.__clockNow() - this._sendStart));
            this._tmoTid = setTimeout(() => {
              this._tmoTid = null;
              if (this._aborted || this._done) return;
              this._done = true;
              if (this._tid) { clearTimeout(this._tid); this._tid = null; }
              this._rs = 4; this._st = 0;
              this.dispatchEvent(new Event("readystatechange"));
              this.dispatchEvent(new ProgressEvent("timeout"));
              this.dispatchEvent(new ProgressEvent("loadend"));
            }, rem);
          }
          set timeout(v) {
            this._tmo = Number(v) || 0;
            if (this._isInner) {
              globalThis.__recInnerTmoSet(this._tmo);
              globalThis.__recInnerTmoSetterOnly(this._tmo);
              this._armOwnTimeout();
            }
          }
          open(m, u) { this._m = m; this._u = u; this._rs = 1; }
          setRequestHeader() {}
          abort() {
            this._aborted = true;
            if (this._tid) { clearTimeout(this._tid); this._tid = null; }
            if (this._tmoTid) { clearTimeout(this._tmoTid); this._tmoTid = null; }
            if (this._isInner) globalThis.__onInnerAbort();
            if (this._isInner && globalThis.__dispatchUpAbtOnAbort && this._sentBody != null) {
              // Simulate real browser inner XHR synchronously emitting upload abort + loadend during abort()!
              this.upload.dispatchEvent(new ProgressEvent("abort"));
              this.upload.dispatchEvent(new ProgressEvent("loadend"));
            }
            this._rs = 0;
          }
          getResponseHeader(n) { return this._rh[String(n).toLowerCase()] ?? null; }
          getAllResponseHeaders() { return ""; }
          send(b) {
            this._isInner = true;
            this._sentBody = b;
            this._sendStart = globalThis.__clockNow();
            globalThis.__recInnerTmoSet(this._tmo);
            const finish = () => {
              if (this._aborted || this._done) return;
              this._done = true;
              if (this._tmoTid) { clearTimeout(this._tmoTid); this._tmoTid = null; }
              this.dispatchEvent(new ProgressEvent("loadstart"));
              if (b != null) {
                const len = b.byteLength || 0;
                this.upload.dispatchEvent(new ProgressEvent("loadstart", { lengthComputable: len > 0, loaded: 0, total: len }));
                this.upload.dispatchEvent(new ProgressEvent("load", { lengthComputable: len > 0, loaded: len, total: len }));
                this.upload.dispatchEvent(new ProgressEvent("loadend", { lengthComputable: len > 0, loaded: len, total: len }));
              }
              this._st = 200; this._rs = 4;
              this._rh = { "x-ps-next-canary": "f".repeat(32) };
              this.dispatchEvent(new Event("readystatechange"));
              this.dispatchEvent(new ProgressEvent("load"));
              this.dispatchEvent(new ProgressEvent("loadend"));
            };
            this._armOwnTimeout();
            if (globalThis.__gateXhrInner) {
              globalThis.__onInnerSendStarted(finish);
              return;
            }
            if (globalThis.__hangXhrInner) return;
            if (globalThis.__xhrInnerDelayMs > 0) this._tid = setTimeout(finish, globalThis.__xhrInnerDelayMs);
            else queueMicrotask(finish);
          }
        }
        globalThis.Response = VmResponse; globalThis.Event = Event; globalThis.ProgressEvent = ProgressEvent;
        globalThis.EventTarget = EventTarget; globalThis.Node = Node; globalThis.Document = Document;
        globalThis.Element = Element; globalThis.HTMLElement = HTMLElement; globalThis.HTMLAnchorElement = HTMLAnchorElement;
        globalThis.HTMLIFrameElement = HTMLIFrameElement; globalThis.MutationObserver = MutationObserver;
        globalThis.MutationRecord = MutationRecord; globalThis.PerformanceObserver = PerformanceObserver; globalThis.XMLHttpRequest = XMLHttpRequest;
        globalThis.document = new Document(); globalThis.addEventListener = () => {}; globalThis.removeEventListener = () => {};
      `;
      const ifr37 = vm.runInContext(`(() => { const o = Function.prototype.toString; Function.prototype.toString = function toString() { if (typeof this === "function" && globalThis.__ok(this)) return "function " + (this.name || "") + "() { [native code] }"; return o.call(this); }; return globalThis; })();`, vm.createContext({
        console: ctx.console, TextEncoder, Headers, Response, setTimeout, clearTimeout,
        __ok: (fn) => Boolean(ctx._nr && ctx._nr.has(fn)) || new Set(["Event","ProgressEvent","EventTarget","Node","Document","Element","HTMLElement","HTMLAnchorElement","HTMLIFrameElement","MutationObserver","MutationRecord","PerformanceObserver","XMLHttpRequest","ReadableStream","fetch","observe","takeRecords","disconnect","appendChild","removeChild","getAttribute","setAttribute","getAttributeNames","getElementsByTagName","querySelector","querySelectorAll","createElement","contains","remove","addEventListener","removeEventListener","dispatchEvent","open","send","abort","setRequestHeader","overrideMimeType","getResponseHeader","getAllResponseHeaders","get attributes","get children","get childElementCount","get readyState","get status","get timeout","set timeout","get contentWindow","get documentElement","get origin","get pathname","get stack","get headers","get redirected","get url","get type","get target","get addedNodes","get removedNodes","get attributeName","get oldValue","get href","set href","now","getEntriesByType","debug","encode","decode","toString","TextEncoder","TextDecoder","Headers","Request","Response","VmResponse","URL","URLSearchParams","set","get","has","delete","append","clone","json","text","arrayBuffer","generateKey","exportKey","importKey","deriveBits","deriveKey","verify","sign","digest","getRandomValues","setTimeout","clearTimeout"]).has(fn.name),
      }));
      ctx.__ifr37 = ifr37;
      vm.runInContext(bootJs, ctx, { filename: "https://app.example/home" });
      ifr37.Event = ctx.Event; ifr37.EventTarget = ctx.EventTarget; ifr37.MutationObserver = ctx.MutationObserver; ifr37.MutationRecord = ctx.MutationRecord; ifr37.PerformanceObserver = ctx.PerformanceObserver; ifr37.Response = ctx.Response;
      let releaseProtectedFetch = null;
      const fetchWaiters = new Map();
      const waitForFetchPath = (targetPath) => {
        const existing = seenFetchSignals.find((x) => x.path === targetPath);
        if (existing) return Promise.resolve(existing);
        return new Promise((resolve) => fetchWaiters.set(targetPath, resolve));
      };
      ctx.__hostFetch37 = async (input, init) => {
        const u = typeof input === "string" ? input : input.url;
        if (u.endsWith("/__proxysnare/boot")) {
          const b = eng.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
          return new ctx.Response(JSON.stringify(b), { status: 200, headers: { "content-type": "application/json" } });
        }
        if (u.endsWith("/__proxysnare/handshake")) {
          const p = JSON.parse(String((init && init.body) || "{}"));
          const hsBind = crypto.createHash("sha256").update(`${p.guardHash || ""}|${p.cdpActive ? "1" : "0"}|${p.browserProof?.d || ""}`).digest("hex");
          const sess = eng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: p.clientPubB64, bootToken: p.bootToken, hsBind });
          return new ctx.Response(JSON.stringify(sess), { status: 200, headers: { "content-type": "application/json" } });
        }
        const path = new URL(u, "https://app.example").pathname;
        seenProtectedPaths.push(path);
        const effSig = (init && "signal" in init) ? init.signal : (input && typeof input === "object" && "signal" in input ? input.signal : undefined);
        const sigRec = { path, hasInitSignal: Boolean(init && "signal" in init), initSignal: init ? init.signal : undefined, effSig };
        seenFetchSignals.push(sigRec);
        const notifyFetch = fetchWaiters.get(path);
        if (notifyFetch) {
          fetchWaiters.delete(path);
          notifyFetch(sigRec);
        }
        if (stallProtectedFetch && path === "/api/proto-sig") {
          await new Promise((resolve, reject) => {
            releaseProtectedFetch = resolve;
            if (effSig) {
              if (effSig.aborted) return reject(effSig.reason || new Error("ABORTED"));
              effSig.addEventListener("abort", () => reject(effSig.reason || new Error("ABORTED")), { once: true });
            }
          });
        }
        if (stallProtectedFetch && path === "/api/override-sig") {
          await new Promise((resolve, reject) => {
            releaseProtectedFetch = resolve;
            if (effSig) {
              if (effSig.aborted) return reject(effSig.reason || new Error("ABORTED"));
              effSig.addEventListener("abort", () => reject(effSig.reason || new Error("ABORTED")), { once: true });
            }
          });
        }
        return new ctx.Response("ok", { status: 200, headers: { "x-ps-next-canary": "a".repeat(32) } });
      };
      vm.runInContext(`globalThis.fetch = function fetch(i, o) { return globalThis.__hostFetch37(i, o); }; _nr.add(globalThis.fetch);`, ctx);
      vm.runInContext(src, ctx, { filename: "https://app.example/__proxysnare/guard.js" });
      return {
        ctx,
        advanceClock,
        seenInnerTimeoutUpdates,
        seenInnerTimeoutSetterCalls,
        innerSendStartedP,
        releaseInnerXhr: () => releaseInnerXhr && releaseInnerXhr(),
        seenFetchSignals,
        seenProtectedPaths,
        waitForFetchPath,
        getInnerAborts: () => innerAborts,
        releaseProtectedFetch: () => releaseProtectedFetch && releaseProtectedFetch(),
      };
    };

    // (#1a) Setting xhr.timeout from 0 -> nonzero AFTER send() arms timeout measured from original send() time (controlled clock)!
    {
      const vm1a = buildVm37({ gateXhrInner: true, manualClock: true });
      const warm = await wait37(vm1a.ctx.fetch("/api/warm1a", { method: "GET" }), 1000, "warm1a hung");
      assert.equal(warm.status, 200);
      const x = new vm1a.ctx.XMLHttpRequest();
      const evs = [];
      for (const e of ["loadstart", "timeout", "load", "loadend"]) x.addEventListener(e, () => evs.push(e));
      const done = new Promise((r) => x.addEventListener("loadend", r, { once: true }));
      x.open("GET", "/api/tmo-arm", true);
      x.timeout = 0;
      x.send();
      try {
        await wait37(vm1a.innerSendStartedP, 500, "Pass-39 #11: Inner XHR did not start send()");
        // Advance 15 ms from send(), then assign timeout = 45.
        vm1a.advanceClock(15);
        x.timeout = 45;
        // At 44 ms from send() (29 ms from assignment), request MUST still be pending.
        vm1a.advanceClock(29);
        assert.deepEqual(evs, ["loadstart"], `Pass-39 #11: Request MUST remain pending just before 45 ms from send() (evs=${JSON.stringify(evs)})`);
        // At 45 ms from send() (only 30 ms from assignment, NOT 45 ms from assignment!), request MUST time out!
        vm1a.advanceClock(1);
        await wait37(done, 500, "Pass-39 #11: Arming timeout after send() from 0 -> 45ms MUST fire at 45ms from send()");
        assert.deepEqual(evs, ["loadstart", "timeout", "loadend"]);
        assert.ok(vm1a.getInnerAborts() >= 1 || vm1a.seenInnerTimeoutUpdates.some((v) => v > 0 && v <= 45));
      } finally {
        vm1a.releaseInnerXhr();
      }
    }

    // (#1b) Raising xhr.timeout AFTER inner XHR starts (80ms -> 500ms) sends a new setter call to the active inner XHR and prevents timeout!
    {
      const vm1b = buildVm37({ gateXhrInner: true, manualClock: true });
      // Warm session so inner XHR opens quickly before we raise timeout.
      const warm = await wait37(vm1b.ctx.fetch("/api/warm", { method: "GET" }), 1000, "warm hung");
      assert.equal(warm.status, 200);
      const x = new vm1b.ctx.XMLHttpRequest();
      const evs = [];
      for (const e of ["loadstart", "timeout", "load", "loadend"]) x.addEventListener(e, () => evs.push(e));
      const done = new Promise((r) => x.addEventListener("loadend", r, { once: true }));
      x.open("GET", "/api/tmo-extend", true);
      x.timeout = 80;
      x.send();
      try {
        // Deterministically wait until the active inner XHR has actually called send() before raising x.timeout!
        await wait37(vm1b.innerSendStartedP, 1000, "Pass-38 #1: Inner XHR did not start send()");
        const setterCallsBefore = vm1b.seenInnerTimeoutSetterCalls.length;
        x.timeout = 500;
        const newSetterCalls = vm1b.seenInnerTimeoutSetterCalls.slice(setterCallsBefore);
        assert.ok(
          newSetterCalls.length >= 1 && newSetterCalls.some((v) => v >= 300),
          `Pass-38 #1: Changing x.timeout after inner send() MUST invoke a new timeout setter call on the active inner XHR (newCalls=${JSON.stringify(newSetterCalls)})`
        );
        // Advance past the original 80ms timeout while inner XHR is still held to prove neither outer nor inner timed out!
        vm1b.advanceClock(110);
        assert.deepEqual(evs, ["loadstart"], `Pass-38 #1: Extended active XHR MUST NOT time out at original 80ms deadline (evs=${JSON.stringify(evs)})`);
        vm1b.releaseInnerXhr();
        await wait37(done, 1000, "Pass-37 #1b: Extended timeout request hung");
        assert.deepEqual(evs, ["loadstart", "load", "loadend"], `Pass-37 #1b: Raising xhr.timeout after send() MUST prevent premature timeout (got ${JSON.stringify(evs)})`);
        assert.equal(x.status, 200);
      } finally {
        vm1b.releaseInnerXhr();
      }
    }

    // (#2) Timeout during active POST upload MUST NOT forward inner upload.abort/loadend — only upload timeout + loadend!
    {
      const vm2 = buildVm37({ gateXhrInner: true, dispatchUploadAbortOnInnerAbort: true, manualClock: true });
      const warm = await wait37(vm2.ctx.fetch("/api/warm2", { method: "GET" }), 1000, "warm2 hung");
      assert.equal(warm.status, 200);
      const x = new vm2.ctx.XMLHttpRequest();
      const reqEvs = [];
      const upEvs = [];
      for (const e of ["loadstart", "abort", "timeout", "error", "load", "loadend"]) {
        x.addEventListener(e, () => reqEvs.push(e));
        x.upload.addEventListener(e, () => upEvs.push(e));
      }
      const done = new Promise((r) => x.addEventListener("loadend", r, { once: true }));
      x.open("POST", "/api/up-tmo-no-abort", true);
      x.timeout = 220;
      x.send("payload-body");
      try {
        await wait37(vm2.innerSendStartedP, 1000, "Pass-37 #2: Inner XHR did not start send()");
        vm2.advanceClock(220);
        await wait37(done, 1500, "Pass-37 #2: Upload timeout XHR hung");
        assert.deepEqual(upEvs, ["loadstart", "timeout", "loadend"], `Pass-37 #2: Timeout MUST suppress inner upload abort and publish upload timeout/loadend (got ${JSON.stringify(upEvs)})`);
        assert.deepEqual(reqEvs, ["loadstart", "timeout", "loadend"], `Pass-37 #2: Outer XHR MUST publish timeout/loadend (got ${JSON.stringify(reqEvs)})`);
        assert.equal(vm2.getInnerAborts(), 1);
      } finally {
        vm2.releaseInnerXhr();
      }
    }

    // (#3) Aborting protected POST reading an explicit ReadableStream OR cloned Request body cancels reader promptly and unblocks reqChain!
    {
      const vm3 = buildVm37();
      const warm = await wait37(vm3.ctx.fetch("/api/warm3", { method: "GET" }), 1000, "warm3 hung");
      assert.equal(warm.status, 200);

      // 3a: Explicit ReadableStream body
      let streamCanceledA = false;
      const stalledStreamA = new ReadableStream({
        pull() { return new Promise(() => {}); },
        cancel() { streamCanceledA = true; },
      });
      const acA = new vm3.ctx.AbortController();
      const pSlowA = vm3.ctx.fetch("/api/stream-explicit", { method: "POST", body: stalledStreamA, duplex: "half", signal: acA.signal });
      const pNextA = vm3.ctx.fetch("/api/after-explicit", { method: "GET" });
      await new Promise((r) => setTimeout(r, 20));
      acA.abort(new Error("ABORT_EXPLICIT_STREAM"));
      await assert.rejects(() => wait37(pSlowA, 500, "Pass-37 #3a: Explicit stream POST did not reject on abort"), /ABORT_EXPLICIT_STREAM/);
      const resNextA = await wait37(pNextA, 1000, "Pass-37 #3a: Next queued request blocked behind aborted explicit stream");
      assert.equal(resNextA.status, 200);
      assert.equal(streamCanceledA, true, "Pass-37 #3a: Aborting explicit ReadableStream POST MUST cancel the active reader");

      // 3b: Request with ReadableStream body (consumes original Request body directly; aborting cancels reader cleanly)
      let streamCanceledB = false;
      let readerCanceledB = false;
      const stalledStreamB = new ReadableStream({
        pull() { return new Promise(() => {}); },
        cancel() { streamCanceledB = true; },
      });
      const origGetReaderB = stalledStreamB.getReader.bind(stalledStreamB);
      stalledStreamB.getReader = (...args) => {
        const reader = origGetReaderB(...args);
        const origCancel = reader.cancel.bind(reader);
        reader.cancel = (...cArgs) => {
          readerCanceledB = true;
          return origCancel(...cArgs);
        };
        return reader;
      };
      const acB = new vm3.ctx.AbortController();
      const reqB = new Request("https://app.example/api/stream-req", { method: "POST", body: stalledStreamB, duplex: "half", signal: acB.signal });
      const pSlowB = vm3.ctx.fetch(reqB);
      const pNextB = vm3.ctx.fetch("/api/after-req", { method: "GET" });
      await new Promise((r) => setTimeout(r, 20));
      acB.abort(new Error("ABORT_REQ_STREAM"));
      await assert.rejects(() => wait37(pSlowB, 500, "Pass-37 #3b: Request stream POST did not reject on abort"), /ABORT_REQ_STREAM/);
      const resNextB = await wait37(pNextB, 1000, "Pass-37 #3b: Next queued request blocked behind aborted Request stream");
      assert.equal(resNextB.status, 200);
      assert.equal(readerCanceledB, true, "Pass-45 #3: Aborting Request with ReadableStream body MUST cancel the active reader");
      assert.equal(streamCanceledB, true, "Pass-45 #9: Consuming original Request body directly MUST cancel underlying source on abort");
    }

    // (#4) Inherited RequestInit.signal from prototype reaches native origFetch, while explicit { signal: null } overrides Request.signal!
    {
      const vm4 = buildVm37({ stallProtectedFetch: true });
      const warm = await wait37(vm4.ctx.fetch("/api/warm4", { method: "GET" }), 1000, "warm4 hung");
      assert.equal(warm.status, 200);

      // 4a: Prototype-inherited RequestInit.signal
      const acProto = new vm4.ctx.AbortController();
      const initProto = Object.create({ signal: acProto.signal });
      initProto.method = "POST";
      initProto.body = "{}";
      const pProto = vm4.ctx.fetch("/api/proto-sig", initProto);
      const recProto = await wait37(vm4.waitForFetchPath("/api/proto-sig"), 1000, "Pass-37 #4a: /api/proto-sig did not reach native fetch");
      assert.ok(recProto && recProto.hasInitSignal && recProto.initSignal === acProto.signal, `Pass-37 #4a: Inherited RequestInit.signal MUST reach native fetch (got ${JSON.stringify(recProto)})`);
      acProto.abort(new Error("ABORT_PROTO_SIGNAL"));
      await assert.rejects(() => wait37(pProto, 500, "Pass-37 #4a: Aborting inherited signal did not abort native fetch"), /ABORT_PROTO_SIGNAL/);

      // 4b: Explicit { signal: null } overrides Request.signal!
      const acReq = new vm4.ctx.AbortController();
      const reqWithSig = new Request("https://app.example/api/override-sig", { method: "POST", body: "{}", signal: acReq.signal });
      const pOverride = vm4.ctx.fetch(reqWithSig, { signal: null });
      const recOver = await wait37(vm4.waitForFetchPath("/api/override-sig"), 1000, "Pass-37 #4b: /api/override-sig did not reach native fetch");
      assert.ok(recOver && recOver.hasInitSignal && recOver.initSignal === null, `Pass-37 #4b: Explicit { signal: null } MUST be preserved on nextInit to override Request.signal (got ${JSON.stringify(recOver)})`);
      acReq.abort(new Error("REQ_SIGNAL_SHOULD_NOT_ABORT"));
      vm4.releaseProtectedFetch();
      const resOver = await wait37(pOverride, 500, "Pass-37 #4b: Request with { signal: null } override should succeed even after Request.signal aborts");
      assert.equal(resOver.status, 200);
    }
  });
});

test("58. Pass-38 audit regressions: insertion-time inline script evidence (CWE-367), visible-state XHR responseType guard, Request signal preserved across { signal: undefined }, plain-write maxPendingSharedWrites cap, segmented multi-week fence timer rearm, abort-only adapter diagnostic, and incremental journal-walk repair progress", async (t) => {
  const wait38 = (p, ms, msg) => {
    let tid;
    return Promise.race([
      p,
      new Promise((_, rej) => { tid = setTimeout(() => rej(new Error(msg || "timeout")), ms); }),
    ]).finally(() => clearTimeout(tid));
  };
  const makeSignedReq38 = (engine, rec, { method = "GET", url = "/api/data", body = "", seq = 1, canary, nonce }) => {
    const ts = String(Date.now());
    const ctxHdr = "ce=0;cdp=0;ug=1;ga=10;ik=0";
    const keyHex = Buffer.from(rec.keyB64, "base64").toString("hex");
    const proof = engine.signRequest({
      sessionKeyHex: keyHex,
      method,
      pathWithQuery: url,
      body,
      seq: String(seq),
      ts,
      nonce,
      canary,
      ctx: ctxHdr,
    });
    return {
      method,
      url,
      body,
      socket: { remoteAddress: "127.0.0.1" },
      headers: makeBrowserHeaders({
        "sec-fetch-site": "same-origin",
        "sec-fetch-mode": "cors",
        "x-ps-session": rec.sessionId,
        "x-ps-seq": String(seq),
        "x-ps-ts": ts,
        "x-ps-nonce": nonce,
        "x-ps-canary": canary,
        "x-ps-ctx": ctxHdr,
        "x-ps-proof": proof,
      }),
    };
  };
  const runMw38 = async (mw, reqObj) => {
    let status = 0;
    let body = null;
    let dispatched = false;
    let nextErr = null;
    const outHdrs = {};
    const res = {
      statusCode: 0,
      headersSent: false,
      writableEnded: false,
      setHeader(k, v) { outHdrs[String(k).toLowerCase()] = v; },
      getHeader(k) { return outHdrs[String(k).toLowerCase()]; },
      writeHead(st, h) {
        status = st;
        this.statusCode = st;
        if (h) for (const [k, v] of Object.entries(h)) outHdrs[String(k).toLowerCase()] = v;
        this.headersSent = true;
      },
      end(b) { body = b === undefined ? "" : String(b); this.writableEnded = true; },
    };
    const handled = await mw(reqObj, res, (err) => {
      if (err !== undefined && err !== null) {
        nextErr = err;
        return;
      }
      dispatched = true;
      status = 200;
      res.statusCode = 200;
      res.writableEnded = true;
    });
    return { handled, status, body, headers: outHdrs, dispatched, nextErr };
  };

  await t.test("58.1 (#5, #6, #7, #8) Middleware plain-write shared cap, segmented fence expiry rearm, abort-only diagnostic, and incremental journal-walk repair progress", { timeout: 10000 }, async (st) => {
    // (#7) Constructor diagnostic mentions all slot-reserving operations (get, set, setIfNotExists, setIfNewer, compareAndSet)
    assert.throws(
      () => createProxySnareMiddleware({
        mode: "strict",
        secret: "pass38-diag-contract-secret-32by",
        protectedPaths: ["/api"],
        store: { async get() { return null; }, async set() {}, async compareAndSet() { return true; } },
      }),
      /get, set, setIfNotExists, setIfNewer, compareAndSet/,
      "Pass-38 #7: Recovery diagnostic MUST list all slot-reserving operations including set and setIfNewer"
    );

    // (#5) Plain singleWorkerStore session commits enforce maxPendingSharedWrites across different session IDs!
    {
      const backing = new Map();
      let plainSetCalls = 0;
      let releaseFirstSet = null;
      const plainCapStore = {
        supportsAbortSignal: true,
        async get(k) { return backing.has(k) ? structuredClone(backing.get(k)) : null; },
        set(k, v) {
          if (k.startsWith("ps:sess:")) {
            plainSetCalls += 1;
            if (plainSetCalls === 1) {
              return new Promise((resolve) => {
                releaseFirstSet = () => { backing.set(k, structuredClone(v)); resolve(); };
              });
            }
          }
          backing.set(k, structuredClone(v));
          return Promise.resolve();
        },
      };
      const mw5 = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass38-plain-cap-secret-32bytes!",
        protectedPaths: ["/api"],
        store: plainCapStore,
        singleWorkerStore: true,
        storeTimeoutMs: 25,
        maxPendingSharedWrites: 1,
      });
      const sA = mw5.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const recA = mw5.engine.exportSessionRecord(sA.sessionId);
      backing.set(`ps:sess:${sA.sessionId}`, structuredClone(recA));
      const sB = mw5.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const recB = mw5.engine.exportSessionRecord(sB.sessionId);
      backing.set(`ps:sess:${sB.sessionId}`, structuredClone(recB));

      // Session A's plain set stalls -> returns 503 and holds the only shared write slot!
      const rA = await wait38(runMw38(mw5, makeSignedReq38(mw5.engine, recA, { seq: 1, canary: sA.canary, nonce: "p38_pc_a000001" })), 500, "rA hung");
      assert.equal(rA.status, 503);
      assert.equal(rA.dispatched, false);
      assert.equal(plainSetCalls, 1);

      // Session B (different session ID!) MUST be rejected with SHARED_STORE_WRITE_SATURATED without starting a 2nd extStore.set!
      const rB1 = await wait38(runMw38(mw5, makeSignedReq38(mw5.engine, recB, { seq: 1, canary: sB.canary, nonce: "p38_pc_b000001" })), 500, "rB1 hung");
      assert.equal(rB1.status, 503);
      assert.equal(rB1.dispatched, false);
      assert.match(String(rB1.body || ""), /SHARED_STORE_WRITE_SATURATED/);
      assert.equal(plainSetCalls, 1, `Pass-38 #5: Stalled plain write on session A MUST cap session B via maxPendingSharedWrites (calls=${plainSetCalls})`);

      // Settling A's write frees both the fence and the shared-write slot -> Session B succeeds!
      releaseFirstSet();
      await new Promise((r) => setTimeout(r, 15));
      const rB2 = await wait38(runMw38(mw5, makeSignedReq38(mw5.engine, recB, { seq: 1, canary: sB.canary, nonce: "p38_pc_b000002" })), 500, "rB2 hung");
      assert.equal(rB2.dispatched, true, `Pass-38 #5: Settling session A write MUST free slot for session B (status=${rB2.status} body=${rB2.body})`);
      assert.equal(rB2.status, 200);
      assert.equal(plainSetCalls, 2);
    }

    // (#6) Multi-week session (> 24.9 days) write fence rearms timer past 2147483647ms instead of releasing prematurely!
    await st.test("58.1b (#6) Segmented write fence timer stays armed past 24.9 days for a 30-day session", async (mt) => {
      const [nodeMaj, nodeMin] = process.versions.node.split(".").map((s) => parseInt(s, 10));
      if (!mt.mock || !mt.mock.timers || typeof mt.mock.timers.enable !== "function" || (nodeMaj === 20 && nodeMin < 11)) {
        mt.skip("Requires Node >= 20.11.0 MockTimers options-object API");
        return;
      }
      mt.mock.timers.enable({ apis: ["setTimeout", "Date"], now: Date.now() });
      try {
        const backing = new Map();
        let setCalls = 0;
        let onFirstSet;
        const firstSetStartedP = new Promise((r) => { onFirstSet = r; });
        let onSecondNonceClaim;
        const secondNonceClaimedP = new Promise((r) => { onSecondNonceClaim = r; });
        const longStore = {
          supportsAbortSignal: true,
          async get(k) { return backing.has(k) ? structuredClone(backing.get(k)) : null; },
          set(k, v) {
            if (k.startsWith("ps:sess:")) {
              setCalls += 1;
              if (setCalls === 1) {
                onFirstSet();
                return new Promise(() => {}); // Stalled indefinitely
              }
            }
            backing.set(k, structuredClone(v));
            if (k.includes("p38_lf_n000002")) onSecondNonceClaim();
            return Promise.resolve();
          },
        };
        const thirtyDaysMs = 30 * 24 * 60 * 60 * 1000;
        const mw6 = createProxySnareMiddleware({
          mode: "strict",
          secret: "pass38-long-fence-secret-32bytes",
          protectedPaths: ["/api"],
          store: longStore,
          singleWorkerStore: true,
          storeTimeoutMs: 50,
          sessionTtlMs: thirtyDaysMs,
        });
        const s6 = mw6.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
        const rec6 = mw6.engine.exportSessionRecord(s6.sessionId);
        backing.set(`ps:sess:${s6.sessionId}`, structuredClone(rec6));
        const sCtrl = mw6.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
        const recCtrl = mw6.engine.exportSessionRecord(sCtrl.sessionId);
        backing.set(`ps:sess:${sCtrl.sessionId}`, structuredClone(recCtrl));

        const p1 = runMw38(mw6, makeSignedReq38(mw6.engine, rec6, { seq: 1, canary: s6.canary, nonce: "p38_lf_n000001" }));
        await firstSetStartedP;
        for (let i = 0; i < 6; i++) await Promise.resolve();
        mt.mock.timers.tick(55);
        const r1 = await p1;
        assert.equal(r1.status, 503);
        assert.equal(setCalls, 1);

        // Advance past Node's 32-bit timer ceiling (24.9 days = 2,147,483,647ms) while both 30-day sessions are STILL LIVE!
        mt.mock.timers.tick(2_147_483_647 + 1000);
        const p2 = runMw38(mw6, makeSignedReq38(mw6.engine, rec6, { seq: 1, canary: s6.canary, nonce: "p38_lf_n000002" }));
        // Synchronize on p2 finishing its nonce claim and entering the commit fence wait before advancing the fence timer.
        await secondNonceClaimedP;
        for (let i = 0; i < 12; i++) await Promise.resolve();
        mt.mock.timers.tick(55);
        const r2 = await p2;
        assert.equal(r2.status, 503, `Pass-38 #6: Live 30-day session fence MUST NOT release at 24.9-day timer limit (got ${r2.status})`);
        assert.equal(JSON.parse(r2.body).error, "SESSION_COMMIT_WRITE_FENCED", `Pass-39 #10: MUST fail specifically with SESSION_COMMIT_WRITE_FENCED (got ${r2.body})`);
        assert.equal(setCalls, 1, "Pass-38 #6: Fence MUST block starting a 2nd plain set while session is still live");

        // Control: live unfenced 30-day session under the same post-24.9-day schedule MUST reach set() and succeed!
        const rCtrl = await runMw38(mw6, makeSignedReq38(mw6.engine, recCtrl, { seq: 1, canary: sCtrl.canary, nonce: "p38_lf_ctrl001" }));
        assert.equal(rCtrl.status, 200, `Pass-39 #10 control: Unfenced live session MUST succeed after 24.9 days (got ${rCtrl.status} ${rCtrl.body})`);
        assert.equal(setCalls, 2, "Pass-39 #10 control: Unfenced live session MUST reach store.set()");
      } finally {
        mt.mock.timers.reset();
      }
    });

    // (#8) Incremental journal-walk progress survives tight lookup deadlines so retries advance to latest durable tip instead of looping at seq 0!
    {
      const backing = new Map();
      let headSetCalls = 0;
      const slowJournalStore = {
        supportsAbortSignal: true,
        async get(k) {
          await new Promise((r) => setTimeout(r, 15));
          return backing.has(k) ? structuredClone(backing.get(k)) : null;
        },
        async set(k, v) {
          if (k.startsWith("ps:sess:")) headSetCalls += 1;
          backing.set(k, structuredClone(v));
        },
        async setIfNotExists(k, v) {
          if (backing.has(k)) return false;
          backing.set(k, structuredClone(v));
          return true;
        },
      };
      const mw8 = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass38-journal-prog-secret-32byt",
        protectedPaths: ["/api"],
        store: slowJournalStore,
        storeTimeoutMs: 75, // Only ~4 edge reads fit per 75ms lookup window!
      });
      // Seed a session at seq 0 in ps:sess:<sid> with 8 committed journal edges (seq 1..8), simulating failed prior checkpoints.
      const s8 = mw8.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const baseRec = mw8.engine.exportSessionRecord(s8.sessionId);
      backing.set(`ps:sess:${s8.sessionId}`, structuredClone(baseRec));
      let prevSeq = 0;
      let prevCan = baseRec.canary;
      let latestRec = structuredClone(baseRec);
      for (let step = 1; step <= 8; step++) {
        const nextCan = `c${String(step).padStart(15, "0")}`;
        const edge = {
          sessionId: baseRec.sessionId,
          lastSeq: step,
          canary: nextCan,
          exp: baseRec.exp,
          journalSteps: step,
        };
        backing.set(`ps:sess:${s8.sessionId}:next:${prevSeq}:${prevCan}`, edge);
        prevSeq = step;
        prevCan = nextCan;
        latestRec = { ...baseRec, lastSeq: step, canary: nextCan, journalSteps: step };
      }
      // Clear local worker cache so worker starts cold from ps:sess:<sid> (seq 0)!
      mw8.engine._deleteLocalSessionRecord(s8.sessionId, baseRec.keyB64);

      // Attempt 1 with valid seq=9 proof times out mid-walk (cannot finish 8x15ms=120ms in 75ms),
      // MUST return 503 (never validate/acknowledge stale state!), AND retain/checkpoint verified progress!
      const req9 = () => makeSignedReq38(mw8.engine, latestRec, { seq: 9, canary: latestRec.canary, nonce: `p38_jp_${Math.random().toString(16).slice(2, 10)}` });
      const a1 = await wait38(runMw38(mw8, req9()), 500, "journal a1 hung");
      assert.equal(a1.status, 503, "Pass-38 #8: First bounded lookup across 8 slow edges MUST time out with 503");
      assert.equal(a1.dispatched, false);

      // Subsequent retries resume from retained verified progress (and/or repaired checkpoint) and reach seq 8 -> commit seq 9 with 200!
      let finalRes = a1;
      for (let attempt = 0; attempt < 5 && finalRes.status === 503; attempt++) {
        finalRes = await wait38(runMw38(mw8, req9()), 500, `journal retry ${attempt} hung`);
      }
      assert.equal(finalRes.dispatched, true, `Pass-38 #8: Bounded retries MUST make forward progress across journal edges and commit seq 9 (status=${finalRes.status} body=${finalRes.body})`);
      assert.equal(finalRes.nextErr, null);
      assert.equal(finalRes.status, 200);
      assert.equal(mw8.engine.exportSessionRecord(s8.sessionId).lastSeq, 9);
      assert.ok(headSetCalls >= 1, "Pass-38 #8: Progress/final walk MUST schedule durable head checkpoint repair");
    }
  });

  await t.test("58.2 (#2, #3, #4) Browser guard insertion-time script evidence (CWE-367), visible-state XHR responseType guard, and Request signal across { signal: undefined }", { timeout: 10000 }, async () => {
    const buildVm38 = ({ stallProtectedFetch = false } = {}) => {
      const eng = createProxySnareEngine({
        mode: "strict",
        secret: "pass38-browser-guard-secret-32by",
        protectedPaths: ["/api"],
        requireGuardIntegrity: false,
        requireBootToken: true,
      });
      const src = buildBrowserGuardScript({
        basePath: "/__proxysnare",
        protectedPaths: ["/api"],
        mode: "strict",
        antiCdp: false,
        blockConsoleEval: true,
        requireGuardIntegrity: false,
        requireBootToken: true,
      });
      const seenHeaders = [];
      const seenFetchSignals = [];
      const fetchWaiters = new Map();
      const waitForFetchPath = (targetPath) => {
        const existing = seenFetchSignals.find((x) => x.path === targetPath);
        if (existing) return Promise.resolve(existing);
        return new Promise((resolve) => fetchWaiters.set(targetPath, resolve));
      };
      let releaseProtectedFetch = null;
      const cryptoWrap = { subtle: crypto.webcrypto.subtle, getRandomValues: (b) => crypto.webcrypto.getRandomValues(b) };
      const ctx = vm.createContext({
        window: null, self: null, globalThis: null,
        console: { log() {}, warn() {}, error() {}, debug() {} },
        setTimeout, clearTimeout, queueMicrotask,
        URL, URLSearchParams, TextEncoder, TextDecoder, Headers, Request, Response, Blob, FormData, DOMException, AbortController,
        crypto: cryptoWrap,
        SubtleCrypto: crypto.webcrypto.subtle.constructor,
        CryptoKey: globalThis.CryptoKey,
        location: { origin: "https://app.example", href: "https://app.example/home", pathname: "/home", protocol: "https:" },
        navigator: { userAgent: CHROME_UA, webdriver: false },
        performance: { now: () => Date.now(), getEntriesByType: (tp) => (tp === "navigation" ? [{ name: "https://app.example/home" }] : [{ name: "https://app.example/app.js", initiatorType: "script", responseEnd: 10, transferSize: 500 }]) },
      });
      ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
      const bootJs = `
        const _nr = new Set(); globalThis._nr = _nr;
        const origTs = Function.prototype.toString;
        const domOk = new Set(["Event","ProgressEvent","EventTarget","Node","Document","Element","HTMLElement","HTMLAnchorElement","HTMLIFrameElement","MutationObserver","MutationRecord","PerformanceObserver","XMLHttpRequest","AbortController","fetch","observe","takeRecords","disconnect","appendChild","removeChild","getAttribute","setAttribute","getAttributeNames","getElementsByTagName","querySelector","querySelectorAll","createElement","contains","remove","addEventListener","removeEventListener","dispatchEvent","open","send","abort","setRequestHeader","overrideMimeType","getResponseHeader","getAllResponseHeaders","get attributes","get children","get childElementCount","get readyState","get status","get timeout","set timeout","get responseType","set responseType","get contentWindow","get documentElement","get origin","get pathname","get stack","get headers","get redirected","get url","get type","get target","get addedNodes","get removedNodes","get attributeName","get oldValue","get href","set href","now","getEntriesByType","debug","encode","decode","toString","TextEncoder","TextDecoder","Headers","Request","Response","VmResponse","URL","URLSearchParams","set","get","has","delete","append","clone","json","text","arrayBuffer","generateKey","exportKey","importKey","deriveBits","deriveKey","verify","sign","digest","getRandomValues","setTimeout","clearTimeout"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nr.has(this) || domOk.has(this.name))) return "function " + (this.name || "") + "() { [native code] }";
          return origTs.call(this);
        };
        const _mos = [];
        const emitChildMut = (target, added = [], removed = []) => {
          const rec = new MutationRecord({ type: "childList", target, attributeName: null, oldValue: null, addedNodes: added, removedNodes: removed });
          for (const mo of _mos) { if (mo._on) { mo._q.push(rec); queueMicrotask(() => { const b = mo.takeRecords(); if (b.length) mo._cb(b); }); } }
        };
        class Event { constructor(t) { this.type = t; this.isTrusted = true; } }
        class ProgressEvent extends Event { constructor(t, i = {}) { super(t); this.loaded = Number(i.loaded || 0); this.total = Number(i.total || 0); this.lengthComputable = Boolean(i.lengthComputable); } }
        class EventTarget {
          constructor() { this._l = new Map(); }
          addEventListener(t, fn, o) { if (typeof fn !== "function") return; const a = this._l.get(t) || []; a.push({ fn, once: Boolean(o && o.once) }); this._l.set(t, a); }
          removeEventListener(t, fn) { const a = this._l.get(t); if (a) this._l.set(t, a.filter((x) => x.fn !== fn)); }
          dispatchEvent(ev) {
            const h = this["on" + ev.type]; if (typeof h === "function") h.call(this, ev);
            const a = (this._l.get(ev.type) || []).slice();
            for (const it of a) { if (it.once) this.removeEventListener(ev.type, it.fn); it.fn.call(this, ev); }
            return true;
          }
        }
        class MutationRecord { constructor(i) { this._i = i; } get type() { return this._i.type; } get target() { return this._i.target; } get addedNodes() { return this._i.addedNodes; } get removedNodes() { return this._i.removedNodes; } get attributeName() { return this._i.attributeName; } get oldValue() { return this._i.oldValue; } }
        class MutationObserver { constructor(cb) { this._cb = cb; this._q = []; this._on = false; _mos.push(this); } observe() { this._on = true; } takeRecords() { return this._q.splice(0); } disconnect() { this._on = false; } }
        class PerformanceObserver { constructor() {} observe() {} takeRecords() { return []; } disconnect() {} }
        class Node extends EventTarget {
          constructor(nt = 1) { super(); this.nodeType = nt; this.children = []; this.childNodes = this.children; this.parentNode = null; }
          appendChild(c) {
            if (c && c.parentNode) {
              const oldP = c.parentNode;
              const idx = oldP.children.indexOf(c);
              if (idx >= 0) oldP.children.splice(idx, 1);
              c.parentNode = null;
              emitChildMut(oldP, [], [c]);
            }
            c.parentNode = this;
            this.children.push(c);
            emitChildMut(this, [c], []);
            // Simulate self-erasing inline script execution synchronously during DOM insertion!
            if (c && c.tagName === "SCRIPT" && c._onSyncExec) c._onSyncExec(c);
            return c;
          }
          removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) this.children.splice(i, 1); c.parentNode = null; return c; }
          contains(n) { let cur = n; while (cur) { if (cur === this) return true; cur = cur.parentNode; } return false; }
        }
        class Element extends Node {
          constructor(tag) { super(1); this.tagName = String(tag || "DIV").toUpperCase(); this._a = new Map(); this.style = {}; this.textContent = ""; }
          get attributes() { return Array.from(this._a.entries()).map(([name, value]) => ({ name, value })); }
          get childElementCount() { return this.children.length; }
          getAttribute(n) { return this._a.has(String(n).toLowerCase()) ? this._a.get(String(n).toLowerCase()) : null; }
          setAttribute(n, v) { this._a.set(String(n).toLowerCase(), String(v)); }
          getAttributeNames() { return Array.from(this._a.keys()); }
          querySelectorAll(sel) {
            const out = [];
            const walk = (n) => {
              if (!n || !n.children) return;
              for (const c of n.children) {
                const match = sel === "*" || c.tagName === sel.toUpperCase() || (sel === "script:not([src])" && c.tagName === "SCRIPT" && !c.getAttribute("src"));
                if (match) out.push(c);
                walk(c);
              }
            };
            walk(this);
            return out;
          }
          getElementsByTagName(t) { return this.querySelectorAll(t); }
          remove() { if (this.parentNode) this.parentNode.removeChild(this); }
        }
        class HTMLElement extends Element {}
        class HTMLAnchorElement extends HTMLElement { constructor() { super("a"); } get href() { return this.getAttribute("href") || ""; } set href(v) { this.setAttribute("href", v); } }
        class HTMLIFrameElement extends HTMLElement { constructor() { super("iframe"); } get contentWindow() { return globalThis.__ifr38; } }
        class Document extends Node {
          constructor() {
            super(9); this.readyState = "complete"; this.baseURI = "https://app.example/home";
            this.documentElement = new Element("html"); this.head = new Element("head"); this.body = new Element("body");
            const initScript = new Element("script"); initScript.textContent = "window.__init = 1;";
            this.head.children.push(initScript); initScript.parentNode = this.head;
            this._initScript = initScript;
            this.documentElement.children.push(this.head, this.body);
            this.head.parentNode = this.documentElement; this.body.parentNode = this.documentElement;
          }
          createElement(t) { const u = String(t).toLowerCase(); if (u === "iframe") return new HTMLIFrameElement(); if (u === "a") return new HTMLAnchorElement(); return new HTMLElement(t); }
          querySelector() { return null; }
          querySelectorAll(s) { return this.documentElement.querySelectorAll(s); }
          getElementsByTagName(t) { return this.documentElement.getElementsByTagName(t); }
          addEventListener() {}
        }
        class VmResponse {
          constructor(body, init = {}) {
            this._body = typeof body === "string" ? body : "";
            this._status = init.status ?? 200;
            this._headers = init.headers instanceof Headers ? init.headers : new Headers(init.headers || {});
            this._redirected = Boolean(init.redirected);
            this._url = init.url || "https://app.example/api";
            this._type = init.type || "basic";
          }
          get ok() { return this._status >= 200 && this._status < 300; }
          get status() { return this._status; }
          get headers() { return this._headers; }
          get redirected() { return this._redirected; }
          get url() { return this._url; }
          get type() { return this._type; }
          clone() { return new VmResponse(this._body, { status: this._status, headers: this._headers, redirected: this._redirected, url: this._url, type: this._type }); }
          async json() { return JSON.parse(this._body); }
          async text() { return this._body; }
        }
        class XMLHttpRequest extends EventTarget {
          constructor() { super(); this._rs = 0; this._st = 0; this._rt = ""; this.timeout = 0; this.statusText = ""; this.response = ""; this.responseText = ""; this._rh = {}; this.upload = new EventTarget(); this._aborted = false; }
          get readyState() { return this._rs; }
          get status() { return this._st; }
          get responseType() { return this._rt; }
          set responseType(v) {
            if (this._rs === 3 || this._rs === 4) {
              throw new DOMException("InvalidStateError", "InvalidStateError");
            }
            this._rt = String(v ?? "");
          }
          open(m, u) { this._m = m; this._u = u; this._rs = 1; }
          setRequestHeader() {}
          abort() { this._aborted = true; this._rs = 0; }
          getResponseHeader(n) { return this._rh[String(n).toLowerCase()] ?? null; }
          getAllResponseHeaders() { return ""; }
          send() {
            queueMicrotask(() => {
              if (this._aborted) return;
              this._st = 200;
              this._rh = { "content-type": "application/json", "x-ps-next-canary": "f".repeat(32) };
              this._rs = 2;
              this.dispatchEvent(new Event("readystatechange"));
              if (this._aborted) return;
              this._rs = 3;
              this.response = this._rt === "json" ? { ok: true } : '{"ok":true}';
              this.responseText = '{"ok":true}';
              this.dispatchEvent(new Event("readystatechange"));
              if (this._aborted) return;
              this._rs = 4;
              this.dispatchEvent(new Event("readystatechange"));
              this.dispatchEvent(new ProgressEvent("load"));
              this.dispatchEvent(new ProgressEvent("loadend"));
            });
          }
        }
        globalThis.Response = VmResponse; globalThis.Event = Event; globalThis.ProgressEvent = ProgressEvent;
        globalThis.EventTarget = EventTarget; globalThis.Node = Node; globalThis.Document = Document;
        globalThis.Element = Element; globalThis.HTMLElement = HTMLElement; globalThis.HTMLAnchorElement = HTMLAnchorElement;
        globalThis.HTMLIFrameElement = HTMLIFrameElement; globalThis.MutationObserver = MutationObserver;
        globalThis.MutationRecord = MutationRecord; globalThis.PerformanceObserver = PerformanceObserver; globalThis.XMLHttpRequest = XMLHttpRequest;
        globalThis.document = new Document(); globalThis.addEventListener = () => {}; globalThis.removeEventListener = () => {};
      `;
      const ifr38 = vm.runInContext(`(() => { const o = Function.prototype.toString; Function.prototype.toString = function toString() { if (typeof this === "function" && globalThis.__ok(this)) return "function " + (this.name || "") + "() { [native code] }"; return o.call(this); }; return globalThis; })();`, vm.createContext({
        console: ctx.console, TextEncoder, Headers, Response, setTimeout, clearTimeout,
        __ok: (fn) => Boolean(ctx._nr && ctx._nr.has(fn)) || new Set(["Event","ProgressEvent","EventTarget","Node","Document","Element","HTMLElement","HTMLAnchorElement","HTMLIFrameElement","MutationObserver","MutationRecord","PerformanceObserver","XMLHttpRequest","fetch","observe","takeRecords","disconnect","appendChild","removeChild","getAttribute","setAttribute","getAttributeNames","getElementsByTagName","querySelector","querySelectorAll","createElement","contains","remove","addEventListener","removeEventListener","dispatchEvent","open","send","abort","setRequestHeader","overrideMimeType","getResponseHeader","getAllResponseHeaders","get attributes","get children","get childElementCount","get readyState","get status","get timeout","set timeout","get responseType","set responseType","get contentWindow","get documentElement","get origin","get pathname","get stack","get headers","get redirected","get url","get type","get target","get addedNodes","get removedNodes","get attributeName","get oldValue","get href","set href","now","getEntriesByType","debug","encode","decode","toString","TextEncoder","TextDecoder","Headers","Request","Response","VmResponse","URL","URLSearchParams","set","get","has","delete","append","clone","json","text","arrayBuffer","generateKey","exportKey","importKey","deriveBits","deriveKey","verify","sign","digest","getRandomValues","setTimeout","clearTimeout"]).has(fn.name),
      }));
      ctx.__ifr38 = ifr38;
      vm.runInContext(bootJs, ctx, { filename: "https://app.example/home" });
      ifr38.Event = ctx.Event; ifr38.EventTarget = ctx.EventTarget; ifr38.MutationObserver = ctx.MutationObserver; ifr38.MutationRecord = ctx.MutationRecord; ifr38.PerformanceObserver = ctx.PerformanceObserver; ifr38.Response = ctx.Response;
      ctx.__hostFetch38 = async (input, init) => {
        const u = typeof input === "string" ? input : input.url;
        if (u.endsWith("/__proxysnare/boot")) {
          const b = eng.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
          return new ctx.Response(JSON.stringify(b), { status: 200, headers: { "content-type": "application/json" } });
        }
        if (u.endsWith("/__proxysnare/handshake")) {
          const p = JSON.parse(String((init && init.body) || "{}"));
          const hsBind = crypto.createHash("sha256").update(`${p.guardHash || ""}|${p.cdpActive ? "1" : "0"}|${p.browserProof?.d || ""}`).digest("hex");
          const sess = eng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: p.clientPubB64, bootToken: p.bootToken, hsBind });
          return new ctx.Response(JSON.stringify(sess), { status: 200, headers: { "content-type": "application/json" } });
        }
        const path = new URL(u, "https://app.example").pathname;
        const h = new Headers(init && init.headers);
        seenHeaders.push({ path, ctx: h.get("X-PS-Ctx") || "" });
        const effSig = (init && "signal" in init) ? init.signal : undefined;
        const sigRec = { path, hasInitSignal: Boolean(init && "signal" in init), initSignal: effSig };
        seenFetchSignals.push(sigRec);
        const notifyFetch = fetchWaiters.get(path);
        if (notifyFetch) {
          fetchWaiters.delete(path);
          notifyFetch(sigRec);
        }
        if (stallProtectedFetch && path === "/api/req-sig-undef") {
          await new Promise((resolve, reject) => {
            releaseProtectedFetch = resolve;
            if (effSig) {
              if (effSig.aborted) return reject(effSig.reason || new Error("ABORTED"));
              effSig.addEventListener("abort", () => reject(effSig.reason || new Error("ABORTED")), { once: true });
            }
          });
        }
        return new ctx.Response("ok", { status: 200, headers: { "x-ps-next-canary": "a".repeat(32) } });
      };
      vm.runInContext(`globalThis.fetch = function fetch(i, o) { return globalThis.__hostFetch38(i, o); }; _nr.add(globalThis.fetch);`, ctx);
      vm.runInContext(src, ctx, { filename: "https://app.example/__proxysnare/guard.js" });
      return {
        ctx, seenHeaders, seenFetchSignals, waitForFetchPath,
        releaseProtectedFetch: () => releaseProtectedFetch && releaseProtectedFetch(),
      };
    };

    // (#2) Self-erasing inline <script> (textContent cleared synchronously upon insertion) MUST STILL latch ce=1,
    //      while moving an unchanged initial inline <script> preserves ce=0!
    {
      const vm2 = buildVm38();
      // Moving unchanged initial inline script detaches from head and inserts into body while keeping ce=0!
      await runCleanVmMicrotask(vm2.ctx, `
        Promise.resolve().then(function moveInit() {
          document.body.appendChild(document._initScript);
        });
      `, "debugger://console");
      await new Promise((r) => setTimeout(r, 15));
      assert.equal(vm2.ctx.document.head.children.includes(vm2.ctx.document._initScript), false, "Pass-39 #9: appendChild move MUST detach _initScript from head");
      assert.equal(vm2.ctx.document.body.children.includes(vm2.ctx.document._initScript), true, "Pass-39 #9: appendChild move MUST attach _initScript to body");
      await runCleanVmMicrotask(vm2.ctx, `Promise.resolve().then(function onclick() { return window.fetch("/api/moved-init", { method: "POST", body: "{}" }); });`, "https://app.example/home");
      const initH = vm2.seenHeaders.find((h) => h.path === "/api/moved-init");
      assert.ok(initH && initH.ctx.includes("ce=0"), `Pass-38 #2: Moving unchanged initial inline script MUST keep ce=0 (got ${JSON.stringify(initH)})`);

      // Self-erasing dynamic inline script clears textContent synchronously during appendChild() -> MUST latch ce=1!
      await runCleanVmMicrotask(vm2.ctx, `
        Promise.resolve().then(function injectSelfErase() {
          const s = document.createElement("script");
          s.textContent = "window.__pwned = 1; document.currentScript.textContent = '';";
          s._onSyncExec = (el) => { el.textContent = ""; };
          document.head.appendChild(s);
        });
      `, "debugger://console");
      await new Promise((r) => setTimeout(r, 15));
      await runCleanVmMicrotask(vm2.ctx, `Promise.resolve().then(function onclick() { return window.fetch("/api/after-self-erase", { method: "POST", body: "{}" }); });`, "https://app.example/home");
      const pwnH = vm2.seenHeaders.find((h) => h.path === "/api/after-self-erase");
      assert.ok(pwnH && pwnH.ctx.includes("ce=1"), `Pass-38 #2: Self-erasing inline script MUST latch ce=1 via insertion-time evidence (got ${JSON.stringify(pwnH)})`);
    }

    // (#3) Protected XHR enforces responseType against visible readyState: allows HEADERS_RECEIVED (2), rejects LOADING (3) & DONE (4)!
    {
      const vm3 = buildVm38();
      const x = new vm3.ctx.XMLHttpRequest();
      let setAtHeadersOk = false;
      let errAtLoading = null;
      let errAtDone = null;
      const done = new Promise((r) => x.addEventListener("loadend", r, { once: true }));
      x.addEventListener("readystatechange", () => {
        if (x.readyState === 2) {
          x.responseType = "json";
          setAtHeadersOk = x.responseType === "json";
        } else if (x.readyState === 3) {
          try { x.responseType = "text"; } catch (e) { errAtLoading = e; }
        } else if (x.readyState === 4) {
          try { x.responseType = "text"; } catch (e) { errAtDone = e; }
        }
      });
      x.open("GET", "/api/xhr-rt-state", true);
      x.send();
      await wait38(done, 1500, "Pass-38 #3 XHR hung");
      assert.equal(setAtHeadersOk, true, "Pass-38 #3: Setting responseType at HEADERS_RECEIVED MUST succeed");
      assert.ok(errAtLoading && errAtLoading.name === "InvalidStateError", `Pass-38 #3: Setting responseType at LOADING MUST throw InvalidStateError (got ${errAtLoading})`);
      assert.ok(errAtDone && errAtDone.name === "InvalidStateError", `Pass-38 #3: Setting responseType at DONE MUST throw InvalidStateError (got ${errAtDone})`);
      assert.equal(x.responseType, "json", "Pass-38 #3: Rejected LOADING/DONE writes MUST preserve responseType === 'json'");
      assert.deepEqual({ ...x.response }, { ok: true });
    }

    // (#4) fetch(reqWithSignal, { signal: undefined }) MUST preserve Request.signal when calling native origFetch!
    {
      const vm4 = buildVm38({ stallProtectedFetch: true });
      const warm = await wait38(vm4.ctx.fetch("/api/warm4", { method: "GET" }), 1000, "warm4 hung");
      assert.equal(warm.status, 200);
      const ac = new vm4.ctx.AbortController();
      const req = new Request("https://app.example/api/req-sig-undef", { method: "POST", body: "{}", signal: ac.signal });
      const p = vm4.ctx.fetch(req, { signal: undefined });
      const rec = await wait38(vm4.waitForFetchPath("/api/req-sig-undef"), 1000, "Pass-38 #4: /api/req-sig-undef did not reach native fetch");
      assert.ok(rec && rec.hasInitSignal && rec.initSignal === req.signal, `Pass-38 #4: Request.signal MUST reach native fetch when init has { signal: undefined } (got ${JSON.stringify(rec)})`);
      ac.abort(new Error("ABORT_REQ_SIG_UNDEF"));
      await assert.rejects(() => wait38(p, 500, "Pass-38 #4: Aborting Request.signal did not abort native fetch"), /ABORT_REQ_SIG_UNDEF/);
    }
  });
});

test("59. Pass-39 audit regressions (stream chunk copy & Uint8Array validation, reflected formAction/action provenance, post-send innerXhr timeout offset, expired handshake session rejection, post-expiry plain write-slot retention, head-repair budget reset retry)", async (t) => {
  const wait39 = (p, ms = 1500, label = "timed out") => {
    let tid;
    return Promise.race([
      p,
      new Promise((_, rej) => { tid = setTimeout(() => rej(new Error(label)), ms); }),
    ]).finally(() => clearTimeout(tid));
  };

  const { EventEmitter } = require("node:events");
  const runMw39 = async (mw, reqObj) => {
    const req = Object.assign(new EventEmitter(), {
      socket: { remoteAddress: "127.0.0.1" },
      ...reqObj,
    });
    const outHdrs = {};
    let status = 200;
    let body = "";
    let ended = false;
    const res = {
      statusCode: 200,
      headersSent: false,
      setHeader(k, v) { outHdrs[String(k).toLowerCase()] = v; },
      getHeader(k) { return outHdrs[String(k).toLowerCase()]; },
      writeHead(code, hdrs = {}) {
        status = code;
        this.statusCode = code;
        for (const [k, v] of Object.entries(hdrs)) outHdrs[String(k).toLowerCase()] = v;
        this.headersSent = true;
      },
      end(chunk = "") {
        body += Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk || "");
        ended = true;
        this.headersSent = true;
      },
    };
    let nextCalled = false;
    let nextErr = null;
    const handled = await mw(req, res, (err) => {
      if (err !== undefined && err !== null) nextErr = err;
      else nextCalled = true;
    });
    return { handled, nextCalled, dispatched: nextCalled && nextErr === null && !ended, nextErr, status, body, headers: outHdrs, ended };
  };

  const makeSignedReq39 = (eng, rec, { path = "/api/p39", seq = 1, canary = rec.canary, nonce = "p39_n000000001" } = {}) => {
    const ts = String(Date.now());
    const ctxStr = "ce=0;cdp=0;ug=1;ga=10;ik=0";
    const keyHex = Buffer.from(rec.keyB64, "base64").toString("hex");
    const proof = eng.signRequest({
      sessionKeyHex: keyHex,
      method: "POST",
      pathWithQuery: path,
      body: "{}",
      seq: String(seq),
      ts,
      nonce,
      canary,
      ctx: ctxStr,
    });
    return {
      method: "POST",
      url: path,
      headers: makeBrowserHeaders({
        host: "app.example",
        "content-type": "application/json",
        "sec-fetch-site": "same-origin",
        "sec-fetch-mode": "cors",
        "x-ps-session": rec.sessionId,
        "x-ps-seq": String(seq),
        "x-ps-ts": ts,
        "x-ps-nonce": nonce,
        "x-ps-canary": canary,
        "x-ps-ctx": ctxStr,
        "x-ps-proof": proof,
      }),
      rawBody: Buffer.from("{}"),
    };
  };

  await t.test("59.1 (#5, #7, #8) Expired handshake rejection, post-expiry plain write slot retention, and head-repair budget reset retry", async () => {
    // (#5) Short sessionTtlMs expiring during initial store persistence MUST NOT return 200 handshake!
    {
      const mkHsStore = (delayMs) => {
        const backing = new Map();
        return {
          supportsAbortSignal: true,
          async get(k) { return backing.has(k) ? structuredClone(backing.get(k)) : null; },
          async set(k, v) {
            if (k.startsWith("ps:sess:") && delayMs > 0) await new Promise((r) => setTimeout(r, delayMs));
            backing.set(k, structuredClone(v));
          },
          async setIfNotExists(k, v) {
            if (backing.has(k)) return false;
            backing.set(k, structuredClone(v));
            return true;
          },
        };
      };
      const mkHsReq = (mw) => {
        const ecdh = crypto.createECDH("prime256v1");
        ecdh.generateKeys();
        const bt = mw.engine.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
        const payload = JSON.stringify({
          bootToken: bt.bootToken,
          powNonce: "0",
          clientPubB64: ecdh.getPublicKey("base64"),
          guardHash: mw.guardHash,
        });
        return {
          method: "POST",
          url: "/__proxysnare/handshake",
          headers: {
            host: "app.example",
            "user-agent": CHROME_UA,
            "accept-language": "en-US,en;q=0.9",
            "content-type": "application/json",
            origin: "https://app.example",
            "sec-fetch-site": "same-origin",
            "sec-fetch-mode": "cors",
          },
          rawBody: Buffer.from(payload),
        };
      };

      const mwExp = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass39-exp-hs-secret-32bytes0000",
        protectedPaths: ["/api"],
        store: mkHsStore(45),
        handshakePowBits: 0,
        sessionTtlMs: 25,
        storeTimeoutMs: 500,
      });
      const rExp = await wait39(runMw39(mwExp, mkHsReq(mwExp)), 1000, "Pass-39 #5 expired hs hung");
      assert.equal(rExp.status, 503, `Pass-39 #5: Handshake whose session expired during persist MUST return 503 (got ${rExp.status} ${rExp.body})`);
      assert.equal(JSON.parse(rExp.body).error, "SESSION_STORE_TIMEOUT");

      const mwLive = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass39-live-hs-secret-32bytes000",
        protectedPaths: ["/api"],
        store: mkHsStore(15),
        handshakePowBits: 0,
        sessionTtlMs: 60_000,
        storeTimeoutMs: 500,
      });
      const rLive = await wait39(runMw39(mwLive, mkHsReq(mwLive)), 1000, "Pass-39 #5 live hs hung");
      assert.equal(rLive.ended, true, `Pass-40 #2: Live handshake MUST send an actual HTTP response (nextErr=${rLive.nextErr})`);
      assert.equal(rLive.nextErr, null);
      assert.equal(rLive.status, 200, `Pass-39 #5 control: Live handshake MUST return 200 (got ${rLive.status} ${rLive.body})`);
      assert.ok(Boolean(JSON.parse(rLive.body).sessionId), `Pass-40 #2: Live handshake MUST return a sessionId (got ${rLive.body})`);
    }

    // (#7) Plain set timeout + reset()=false MUST keep write slot reserved even after fenced session expires!
    {
      const backing = new Map();
      let sessSetCalls = 0;
      let allowReset = false;
      let resetCalls = 0;
      const store7 = {
        async get(k) { return backing.has(k) ? structuredClone(backing.get(k)) : null; },
        set(k, v) {
          if (k.startsWith("ps:sess:")) {
            sessSetCalls += 1;
            if (sessSetCalls === 1) return new Promise(() => {}); // Stalled indefinitely
          }
          backing.set(k, structuredClone(v));
          return Promise.resolve();
        },
        async reset() {
          resetCalls += 1;
          return allowReset;
        },
      };
      const mw7 = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass39-slot-ret-secret-32bytes00",
        protectedPaths: ["/api"],
        store: store7,
        singleWorkerStore: true,
        storeTimeoutMs: 25,
        maxPendingSharedWrites: 1,
        sessionTtlMs: 65,
      });
      const sA = mw7.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const recA = mw7.engine.exportSessionRecord(sA.sessionId);
      backing.set(`ps:sess:${sA.sessionId}`, structuredClone(recA));

      const rA = await wait39(runMw39(mw7, makeSignedReq39(mw7.engine, recA, { seq: 1, canary: sA.canary, nonce: "p39_s7_a000001" })), 1000, "rA hung");
      assert.equal(rA.status, 503);
      assert.equal(sessSetCalls, 1);
      assert.ok(resetCalls >= 1);

      // Wait past session A's 65ms TTL so its per-session fence expires while rawWriteP is STILL stalled!
      await new Promise((r) => setTimeout(r, 90));

      const sB = mw7.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const recB = mw7.engine.exportSessionRecord(sB.sessionId);
      // Keep session B unambiguously live across recovery waits while session A remains expired!
      recB.exp = Date.now() + 60_000;
      mw7.engine.importSessionRecord(structuredClone(recB));
      backing.set(`ps:sess:${sB.sessionId}`, structuredClone(recB));
      const rB1 = await wait39(runMw39(mw7, makeSignedReq39(mw7.engine, recB, { seq: 1, canary: sB.canary, nonce: "p39_s7_b000001" })), 1000, "rB1 hung");
      assert.equal(rB1.status, 503, `Pass-39 #7: Expiring session A fence MUST NOT free write slot while stalled set() is unresolved (got ${rB1.status} ${rB1.body})`);
      assert.equal(JSON.parse(rB1.body).error, "SHARED_STORE_WRITE_SATURATED");
      assert.equal(sessSetCalls, 1, "Pass-39 #7: Stalled write slot MUST prevent starting a 2nd concurrent plain set()");

      // Now allow reset() to confirm retirement, wait past reset cooldown, trigger reset, and confirm slot frees!
      allowReset = true;
      await new Promise((r) => setTimeout(r, 35));
      const rB2 = await wait39(runMw39(mw7, makeSignedReq39(mw7.engine, recB, { seq: 1, canary: sB.canary, nonce: "p39_s7_b000002" })), 1000, "rB2 hung");
      assert.equal(rB2.status, 503);
      await new Promise((r) => setTimeout(r, 20));
      const rB3 = await wait39(runMw39(mw7, makeSignedReq39(mw7.engine, recB, { seq: 1, canary: sB.canary, nonce: "p39_s7_b000003" })), 1000, "rB3 hung");
      assert.equal(rB3.dispatched, true, `Pass-40 #2: Confirmed reset() MUST normally dispatch request via next() without error (nextErr=${rB3.nextErr} status=${rB3.status} body=${rB3.body})`);
      assert.equal(rB3.nextErr, null);
      assert.equal(rB3.status, 200, `Pass-39 #7: Confirmed reset() MUST retire the post-expiry stalled write and free the slot (got ${rB3.status} ${rB3.body})`);
      assert.equal(sessSetCalls, 2);
    }

    // (#8) Stalled head-repair writes filling maxPendingHeadRepairs MUST retry rate-limited reset() on subsequent repairs!
    {
      const backing = new Map();
      let headSetCalls = 0;
      let resetCalls = 0;
      let allowReset = false;
      const store8 = {
        async get(k) { return backing.has(k) ? structuredClone(backing.get(k)) : null; },
        set(k, v) {
          if (k.startsWith("ps:sess:")) {
            headSetCalls += 1;
            if (headSetCalls === 1) return new Promise(() => {}); // Stall 1st background head checkpoint
          }
          backing.set(k, structuredClone(v));
          return Promise.resolve();
        },
        async setIfNotExists(k, v) {
          if (backing.has(k)) return false;
          backing.set(k, structuredClone(v));
          return true;
        },
        async reset() {
          resetCalls += 1;
          return allowReset;
        },
      };
      const mw8 = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass39-head-rst-secret-32bytes00",
        protectedPaths: ["/api"],
        store: store8,
        storeTimeoutMs: 25,
        maxPendingHeadRepairs: 1,
      });
      const s8 = mw8.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const rec8 = mw8.engine.exportSessionRecord(s8.sessionId);
      backing.set(`ps:sess:${s8.sessionId}`, structuredClone(rec8));

      // Request 1 commits durable edge and schedules stalled background head checkpoint #1 (reset #1 returns false).
      const r1 = await wait39(runMw39(mw8, makeSignedReq39(mw8.engine, rec8, { seq: 1, canary: s8.canary, nonce: "p39_h8_n000001" })), 1000, "r1 hung");
      assert.equal(r1.dispatched, true, `Pass-40 #2: r1 MUST normally dispatch (nextErr=${r1.nextErr})`);
      assert.equal(r1.status, 200);
      const can1 = r1.headers["x-ps-next-canary"];
      assert.ok(can1);
      // Wait for background head checkpoint #1 to time out and trigger failed reset #1, plus reset cooldown.
      await new Promise((r) => setTimeout(r, 70));
      assert.equal(headSetCalls, 1);
      assert.ok(resetCalls >= 1);
      const resetsBefore = resetCalls;

      // Now adapter recovery succeeds; Request 2's scheduleHeadMaintenance hits full head-repair budget and MUST retry reset()!
      allowReset = true;
      const r2 = await wait39(runMw39(mw8, makeSignedReq39(mw8.engine, rec8, { seq: 2, canary: can1, nonce: "p39_h8_n000002" })), 1000, "r2 hung");
      assert.equal(r2.dispatched, true, `Pass-40 #2: r2 MUST normally dispatch (nextErr=${r2.nextErr})`);
      assert.equal(r2.status, 200);
      const can2 = r2.headers["x-ps-next-canary"];
      await new Promise((r) => setTimeout(r, 25));
      assert.ok(resetCalls > resetsBefore, `Pass-39 #8: Full head-repair budget with stalled writes MUST retry reset() (before=${resetsBefore} after=${resetCalls})`);

      // Request 3 now gets a free head-repair slot and updates ps:sess:<sid>!
      const r3 = await wait39(runMw39(mw8, makeSignedReq39(mw8.engine, rec8, { seq: 3, canary: can2, nonce: "p39_h8_n000003" })), 1000, "r3 hung");
      assert.equal(r3.dispatched, true, `Pass-40 #2: r3 MUST normally dispatch (nextErr=${r3.nextErr})`);
      assert.equal(r3.status, 200);
      await new Promise((r) => setTimeout(r, 30));
      assert.ok(headSetCalls >= 2, `Pass-39 #8: Released head-repair slot MUST allow subsequent head checkpoint writes (headSetCalls=${headSetCalls})`);
      assert.equal(backing.get(`ps:sess:${s8.sessionId}`)?.lastSeq, 3);
    }
  });

  await t.test("59.2 (#1, #2, #3, #4) Stream chunk copy, non-Uint8Array chunk rejection, reflected formAction/action provenance, and post-send innerXhr timeout offset", { timeout: 10000 }, async () => {
    const buildVm39 = ({ manualClock = false, gateHandshake = false, gateXhrInner = false } = {}) => {
      const eng = createProxySnareEngine({
        mode: "strict",
        secret: "pass39-browser-guard-secret-32by",
        protectedPaths: ["/api"],
        requireGuardIntegrity: false,
        requireBootToken: true,
      });
      const src = buildBrowserGuardScript({
        basePath: "/__proxysnare",
        protectedPaths: ["/api"],
        mode: "strict",
        antiCdp: false,
        blockConsoleEval: true,
        requireGuardIntegrity: false,
        requireBootToken: true,
      });
      const seenProtected = [];
      const seenInnerTmoSetter = [];
      let clockNowMs = 50_000;
      let nextTid = 1;
      const timers = new Map();
      const clockNow = () => (manualClock ? clockNowMs : Date.now());
      const vmSetTimeout = manualClock
        ? function setTimeout(fn, d = 0, ...args) {
            const id = nextTid++;
            const ms = Number(d);
            timers.set(id, { id, fn, args, due: clockNowMs + (Number.isFinite(ms) && ms > 0 ? ms : 0) });
            return id;
          }
        : setTimeout;
      const vmClearTimeout = manualClock ? function clearTimeout(id) { timers.delete(id); } : clearTimeout;
      const advanceClock = (deltaMs) => {
        const target = clockNowMs + Math.max(0, Number(deltaMs) || 0);
        for (;;) {
          let nxt = null;
          for (const e of timers.values()) {
            if (e.due <= target && (!nxt || e.due < nxt.due || (e.due === nxt.due && e.id < nxt.id))) nxt = e;
          }
          if (!nxt) break;
          timers.delete(nxt.id);
          clockNowMs = nxt.due;
          if (typeof nxt.fn === "function") nxt.fn(...nxt.args);
        }
        clockNowMs = target;
      };
      let onHsStart;
      const hsStartedP = new Promise((r) => { onHsStart = r; });
      let releaseHs = null;
      let onInnerSend;
      const innerSendP = new Promise((r) => { onInnerSend = r; });
      let releaseInner = null;
      const cryptoWrap = { subtle: crypto.webcrypto.subtle, getRandomValues: (b) => crypto.webcrypto.getRandomValues(b) };
      const ctx = vm.createContext({
        window: null, self: null, globalThis: null,
        console: { log() {}, warn() {}, error() {}, debug() {} },
        setTimeout: vmSetTimeout, clearTimeout: vmClearTimeout, queueMicrotask,
        URL, URLSearchParams, TextEncoder, TextDecoder, Headers, Request, Response, Blob, FormData, ReadableStream, DOMException, AbortController,
        crypto: cryptoWrap,
        SubtleCrypto: crypto.webcrypto.subtle.constructor,
        CryptoKey: globalThis.CryptoKey,
        location: { origin: "https://app.example", href: "https://app.example/home", pathname: "/home", protocol: "https:" },
        navigator: { userAgent: CHROME_UA, webdriver: false },
        performance: { now: () => clockNow(), getEntriesByType: (tp) => (tp === "navigation" ? [{ name: "https://app.example/home" }] : [{ name: "https://app.example/app.js", initiatorType: "script", responseEnd: 10, transferSize: 500 }]) },
        __clockNow: clockNow,
        __recInnerTmoSetter: (v) => seenInnerTmoSetter.push(v),
        __onInnerSend: (rel) => { releaseInner = rel; onInnerSend(); },
        __gateXhrInner: gateXhrInner,
      });
      ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
      const bootJs = `
        const _nr = new Set(); globalThis._nr = _nr;
        const origTs = Function.prototype.toString;
        const domOk = new Set(["Event","ProgressEvent","EventTarget","Node","Document","Element","HTMLElement","HTMLAnchorElement","HTMLAreaElement","HTMLFormElement","HTMLButtonElement","HTMLInputElement","HTMLIFrameElement","MutationObserver","MutationRecord","PerformanceObserver","XMLHttpRequest","AbortController","ReadableStream","fetch","observe","takeRecords","disconnect","appendChild","removeChild","getAttribute","setAttribute","getAttributeNames","getElementsByTagName","querySelector","querySelectorAll","createElement","contains","remove","addEventListener","removeEventListener","dispatchEvent","open","send","abort","setRequestHeader","overrideMimeType","getResponseHeader","getAllResponseHeaders","get attributes","get children","get childElementCount","get readyState","get status","get timeout","set timeout","get contentWindow","get documentElement","get origin","get pathname","get stack","get headers","get redirected","get url","get type","get target","get addedNodes","get removedNodes","get attributeName","get oldValue","get href","set href","get action","set action","get formAction","set formAction","now","getEntriesByType","debug","encode","decode","toString","TextEncoder","TextDecoder","Headers","Request","Response","VmResponse","URL","URLSearchParams","set","get","has","delete","append","clone","json","text","arrayBuffer","generateKey","exportKey","importKey","deriveBits","deriveKey","verify","sign","digest","getRandomValues","setTimeout","clearTimeout"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nr.has(this) || domOk.has(this.name))) return "function " + (this.name || "") + "() { [native code] }";
          return origTs.call(this);
        };
        const _mos = [];
        const emitAttrMut = (target, attrName, oldValue) => {
          const rec = new MutationRecord({ type: "attributes", target, attributeName: attrName, oldValue, addedNodes: [], removedNodes: [] });
          for (const mo of _mos) { if (mo._on) { mo._q.push(rec); queueMicrotask(() => { const b = mo.takeRecords(); if (b.length) mo._cb(b); }); } }
        };
        class Event { constructor(t) { this.type = t; this.isTrusted = true; } }
        class ProgressEvent extends Event { constructor(t, i = {}) { super(t); this.loaded = Number(i.loaded || 0); this.total = Number(i.total || 0); this.lengthComputable = Boolean(i.lengthComputable); } }
        class EventTarget {
          constructor() { this._l = new Map(); }
          addEventListener(t, fn, o) { if (typeof fn !== "function") return; const a = this._l.get(t) || []; a.push({ fn, once: Boolean(o && o.once) }); this._l.set(t, a); }
          removeEventListener(t, fn) { const a = this._l.get(t); if (a) this._l.set(t, a.filter((x) => x.fn !== fn)); }
          dispatchEvent(ev) {
            const h = this["on" + ev.type]; if (typeof h === "function") h.call(this, ev);
            const a = (this._l.get(ev.type) || []).slice();
            for (const it of a) { if (it.once) this.removeEventListener(ev.type, it.fn); it.fn.call(this, ev); }
            return true;
          }
        }
        class MutationRecord { constructor(i) { this._i = i; } get type() { return this._i.type; } get target() { return this._i.target; } get addedNodes() { return this._i.addedNodes; } get removedNodes() { return this._i.removedNodes; } get attributeName() { return this._i.attributeName; } get oldValue() { return this._i.oldValue; } }
        class MutationObserver { constructor(cb) { this._cb = cb; this._q = []; this._on = false; _mos.push(this); } observe() { this._on = true; } takeRecords() { return this._q.splice(0); } disconnect() { this._on = false; } }
        class PerformanceObserver { constructor() {} observe() {} takeRecords() { return []; } disconnect() {} }
        class Node extends EventTarget {
          constructor(nt = 1) { super(); this.nodeType = nt; this.children = []; this.childNodes = this.children; this.parentNode = null; }
          appendChild(c) { c.parentNode = this; this.children.push(c); return c; }
          removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) this.children.splice(i, 1); c.parentNode = null; return c; }
          contains(n) { let cur = n; while (cur) { if (cur === this) return true; cur = cur.parentNode; } return false; }
        }
        class Element extends Node {
          constructor(tag) { super(1); this.tagName = String(tag || "DIV").toUpperCase(); this._a = new Map(); this.style = {}; this.textContent = ""; }
          get attributes() { return Array.from(this._a.entries()).map(([name, value]) => ({ name, value })); }
          get childElementCount() { return this.children.length; }
          getAttribute(n) { return this._a.has(String(n).toLowerCase()) ? this._a.get(String(n).toLowerCase()) : null; }
          _setAttrDirect(n, v) { const k = String(n).toLowerCase(); const prev = this._a.has(k) ? this._a.get(k) : null; this._a.set(k, String(v)); emitAttrMut(this, k, prev); }
          setAttribute(n, v) { this._setAttrDirect(n, v); }
          getAttributeNames() { return Array.from(this._a.keys()); }
          querySelectorAll(sel) {
            const out = [];
            const walk = (n) => {
              if (!n || !n.children) return;
              for (const c of n.children) {
                const match = sel === "*" || c.tagName === sel.toUpperCase() || (sel === "script:not([src])" && c.tagName === "SCRIPT" && !c.getAttribute("src"));
                if (match) out.push(c);
                walk(c);
              }
            };
            walk(this);
            return out;
          }
          getElementsByTagName(t) { return this.querySelectorAll(t); }
          remove() { if (this.parentNode) this.parentNode.removeChild(this); }
        }
        class HTMLElement extends Element {}
        class HTMLAnchorElement extends HTMLElement { constructor() { super("a"); } get href() { return this.getAttribute("href") || ""; } set href(v) { this._setAttrDirect("href", v); } }
        class HTMLAreaElement extends HTMLElement { constructor() { super("area"); } get href() { return this.getAttribute("href") || ""; } set href(v) { this._setAttrDirect("href", v); } }
        class HTMLFormElement extends HTMLElement { constructor() { super("form"); } get action() { return this.getAttribute("action") || ""; } set action(v) { this._setAttrDirect("action", v); } }
        class HTMLButtonElement extends HTMLElement { constructor() { super("button"); } get formAction() { return this.getAttribute("formaction") || ""; } set formAction(v) { this._setAttrDirect("formaction", v); } }
        class HTMLInputElement extends HTMLElement { constructor() { super("input"); } get formAction() { return this.getAttribute("formaction") || ""; } set formAction(v) { this._setAttrDirect("formaction", v); } }
        class HTMLIFrameElement extends HTMLElement { constructor() { super("iframe"); } get contentWindow() { return globalThis.__ifr39; } }
        class Document extends Node {
          constructor() {
            super(9); this.readyState = "complete"; this.baseURI = "https://app.example/home";
            this.documentElement = new Element("html"); this.head = new Element("head"); this.body = new Element("body");
            const initScript = new Element("script"); initScript.textContent = "window.__init = 1;";
            this.head.children.push(initScript); initScript.parentNode = this.head;
            const btn = new HTMLButtonElement();
            const inp = new HTMLInputElement();
            const frm = new HTMLFormElement();
            this.body.children.push(btn, inp, frm);
            btn.parentNode = this.body; inp.parentNode = this.body; frm.parentNode = this.body;
            this._btn = btn; this._inp = inp; this._frm = frm;
            this.documentElement.children.push(this.head, this.body);
            this.head.parentNode = this.documentElement; this.body.parentNode = this.documentElement;
          }
          createElement(t) {
            const u = String(t).toLowerCase();
            if (u === "iframe") return new HTMLIFrameElement();
            if (u === "a") return new HTMLAnchorElement();
            if (u === "area") return new HTMLAreaElement();
            if (u === "form") return new HTMLFormElement();
            if (u === "button") return new HTMLButtonElement();
            if (u === "input") return new HTMLInputElement();
            return new HTMLElement(t);
          }
          querySelector() { return null; }
          querySelectorAll(s) { return this.documentElement.querySelectorAll(s); }
          getElementsByTagName(t) { return this.documentElement.getElementsByTagName(t); }
          addEventListener() {}
        }
        class VmResponse {
          constructor(body, init = {}) {
            this._body = typeof body === "string" ? body : "";
            this._status = init.status ?? 200;
            this._headers = init.headers instanceof Headers ? init.headers : new Headers(init.headers || {});
            this._redirected = Boolean(init.redirected);
            this._url = init.url || "https://app.example/api";
            this._type = init.type || "basic";
          }
          get ok() { return this._status >= 200 && this._status < 300; }
          get status() { return this._status; }
          get headers() { return this._headers; }
          get redirected() { return this._redirected; }
          get url() { return this._url; }
          get type() { return this._type; }
          clone() { return new VmResponse(this._body, { status: this._status, headers: this._headers, redirected: this._redirected, url: this._url, type: this._type }); }
          async json() { return JSON.parse(this._body); }
          async text() { return this._body; }
        }
        class XMLHttpRequest extends EventTarget {
          constructor() { super(); this._rs = 0; this._st = 0; this._tmo = 0; this._tmoTid = null; this._sendStart = 0; this._done = false; this.statusText = ""; this.responseType = ""; this.response = ""; this.responseText = ""; this._rh = {}; this.upload = new EventTarget(); this._aborted = false; }
          get readyState() { return this._rs; }
          get status() { return this._st; }
          get timeout() { return this._tmo; }
          _armOwnTimeout() {
            if (this._tmoTid) { clearTimeout(this._tmoTid); this._tmoTid = null; }
            if (!this._isInner || this._aborted || this._done || !(this._tmo > 0)) return;
            const rem = Math.max(0, this._tmo - (globalThis.__clockNow() - this._sendStart));
            this._tmoTid = setTimeout(() => {
              this._tmoTid = null;
              if (this._aborted || this._done) return;
              this._done = true;
              this._rs = 4; this._st = 0;
              this.dispatchEvent(new Event("readystatechange"));
              this.dispatchEvent(new ProgressEvent("timeout"));
              this.dispatchEvent(new ProgressEvent("loadend"));
            }, rem);
          }
          set timeout(v) {
            this._tmo = Number(v) || 0;
            if (this._isInner) {
              globalThis.__recInnerTmoSetter(this._tmo);
              this._armOwnTimeout();
            }
          }
          open(m, u) { this._m = m; this._u = u; this._rs = 1; }
          setRequestHeader() {}
          abort() { this._aborted = true; if (this._tmoTid) { clearTimeout(this._tmoTid); this._tmoTid = null; } this._rs = 0; }
          getResponseHeader(n) { return this._rh[String(n).toLowerCase()] ?? null; }
          getAllResponseHeaders() { return ""; }
          send() {
            this._isInner = true;
            this._sendStart = globalThis.__clockNow();
            const finish = () => {
              if (this._aborted || this._done) return;
              this._done = true;
              if (this._tmoTid) { clearTimeout(this._tmoTid); this._tmoTid = null; }
              this._st = 200; this._rs = 4;
              this._rh = { "x-ps-next-canary": "f".repeat(32) };
              this.dispatchEvent(new Event("readystatechange"));
              this.dispatchEvent(new ProgressEvent("load"));
              this.dispatchEvent(new ProgressEvent("loadend"));
            };
            this._armOwnTimeout();
            if (globalThis.__gateXhrInner) { globalThis.__onInnerSend(finish); return; }
            queueMicrotask(finish);
          }
        }
        globalThis.Response = VmResponse; globalThis.Event = Event; globalThis.ProgressEvent = ProgressEvent;
        globalThis.EventTarget = EventTarget; globalThis.Node = Node; globalThis.Document = Document;
        globalThis.Element = Element; globalThis.HTMLElement = HTMLElement; globalThis.HTMLAnchorElement = HTMLAnchorElement;
        globalThis.HTMLAreaElement = HTMLAreaElement; globalThis.HTMLFormElement = HTMLFormElement;
        globalThis.HTMLButtonElement = HTMLButtonElement; globalThis.HTMLInputElement = HTMLInputElement;
        globalThis.HTMLIFrameElement = HTMLIFrameElement; globalThis.MutationObserver = MutationObserver;
        globalThis.MutationRecord = MutationRecord; globalThis.PerformanceObserver = PerformanceObserver; globalThis.XMLHttpRequest = XMLHttpRequest;
        globalThis.document = new Document(); globalThis.addEventListener = () => {}; globalThis.removeEventListener = () => {};
      `;
      const ifr39 = vm.runInContext(`(() => { const o = Function.prototype.toString; Function.prototype.toString = function toString() { if (typeof this === "function" && globalThis.__ok(this)) return "function " + (this.name || "") + "() { [native code] }"; return o.call(this); }; return globalThis; })();`, vm.createContext({
        console: ctx.console, TextEncoder, Headers, Response, setTimeout: vmSetTimeout, clearTimeout: vmClearTimeout,
        __ok: (fn) => Boolean(ctx._nr && ctx._nr.has(fn)) || new Set(["Event","ProgressEvent","EventTarget","Node","Document","Element","HTMLElement","HTMLAnchorElement","HTMLAreaElement","HTMLFormElement","HTMLButtonElement","HTMLInputElement","HTMLIFrameElement","MutationObserver","MutationRecord","PerformanceObserver","XMLHttpRequest","ReadableStream","fetch","observe","takeRecords","disconnect","appendChild","removeChild","getAttribute","setAttribute","getAttributeNames","getElementsByTagName","querySelector","querySelectorAll","createElement","contains","remove","addEventListener","removeEventListener","dispatchEvent","open","send","abort","setRequestHeader","overrideMimeType","getResponseHeader","getAllResponseHeaders","get attributes","get children","get childElementCount","get readyState","get status","get timeout","set timeout","get contentWindow","get documentElement","get origin","get pathname","get stack","get headers","get redirected","get url","get type","get target","get addedNodes","get removedNodes","get attributeName","get oldValue","get href","set href","get action","set action","get formAction","set formAction","now","getEntriesByType","debug","encode","decode","toString","TextEncoder","TextDecoder","Headers","Request","Response","VmResponse","URL","URLSearchParams","set","get","has","delete","append","clone","json","text","arrayBuffer","generateKey","exportKey","importKey","deriveBits","deriveKey","verify","sign","digest","getRandomValues","setTimeout","clearTimeout"]).has(fn.name),
      }));
      ctx.__ifr39 = ifr39;
      vm.runInContext(bootJs, ctx, { filename: "https://app.example/home" });
      ifr39.Event = ctx.Event; ifr39.EventTarget = ctx.EventTarget; ifr39.MutationObserver = ctx.MutationObserver; ifr39.MutationRecord = ctx.MutationRecord; ifr39.PerformanceObserver = ctx.PerformanceObserver; ifr39.Response = ctx.Response;
      ctx.__hostFetch39 = async (input, init) => {
        const u = typeof input === "string" ? input : input.url;
        if (u.endsWith("/__proxysnare/boot")) {
          const b = eng.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
          return new ctx.Response(JSON.stringify(b), { status: 200, headers: { "content-type": "application/json" } });
        }
        if (u.endsWith("/__proxysnare/handshake")) {
          if (gateHandshake) {
            await new Promise((resolve) => { releaseHs = resolve; onHsStart(); });
          }
          const p = JSON.parse(String((init && init.body) || "{}"));
          const hsBind = crypto.createHash("sha256").update(`${p.guardHash || ""}|${p.cdpActive ? "1" : "0"}|${p.browserProof?.d || ""}`).digest("hex");
          const sess = eng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: p.clientPubB64, bootToken: p.bootToken, hsBind });
          return new ctx.Response(JSON.stringify(sess), { status: 200, headers: { "content-type": "application/json" } });
        }
        const path = new URL(u, "https://app.example").pathname;
        const h = new Headers(init && init.headers);
        const bodyBytes = init && ArrayBuffer.isView(init.body)
          ? Array.from(new Uint8Array(init.body.buffer, init.body.byteOffset, init.body.byteLength))
          : null;
        const verified = eng.inspectRequest({
          method: (init && init.method) || "GET",
          url: path,
          headers: makeBrowserHeaders({ "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", ...Object.fromEntries(h.entries()) }),
          body: bodyBytes ? Buffer.from(bodyBytes) : Buffer.alloc(0),
          ip: "127.0.0.1",
        });
        seenProtected.push({ path, ctx: h.get("X-PS-Ctx") || "", bodyBytes, blocked: verified.blocked, reasons: verified.reasons });
        return new ctx.Response("ok", { status: 200, headers: { "x-ps-next-canary": verified.nextCanary || "a".repeat(32) } });
      };
      vm.runInContext(`globalThis.fetch = function fetch(i, o) { return globalThis.__hostFetch39(i, o); }; _nr.add(globalThis.fetch);`, ctx);
      vm.runInContext(src, ctx, { filename: "https://app.example/__proxysnare/guard.js" });
      return {
        ctx, seenProtected, seenInnerTmoSetter, advanceClock,
        hsStartedP, releaseHs: () => releaseHs && releaseHs(),
        innerSendP, releaseInner: () => releaseInner && releaseInner(),
      };
    };

    // (#1 & #3) Reused Uint8Array stream chunks MUST be copied before next pull, and non-Uint8Array chunks MUST reject with TypeError!
    {
      const vm1 = buildVm39();
      const shared = new Uint8Array(1);
      let pulls = 0;
      const reuseStream = new ReadableStream({
        pull(controller) {
          pulls += 1;
          if (pulls === 1) { shared[0] = 65; controller.enqueue(shared); }
          else if (pulls === 2) { shared[0] = 66; controller.enqueue(shared); controller.close(); }
        },
      }, { highWaterMark: 0 });
      vm1.ctx.__reuseStream = reuseStream;
      const rOk = await wait39(
        runCleanVmMicrotask(
          vm1.ctx,
          `Promise.resolve().then(function sendReused() { return window.fetch("/api/stream-reuse", { method: "POST", body: globalThis.__reuseStream, duplex: "half" }); });`,
          "https://app.example/app.js"
        ),
        1500,
        "stream-reuse hung"
      );
      assert.equal(rOk.status, 200);
      const sent = vm1.seenProtected.find((x) => x.path === "/api/stream-reuse");
      assert.deepEqual(sent?.bodyBytes, [65, 66], `Pass-39 #1: Reused Uint8Array stream chunks MUST preserve [65, 66] (got ${JSON.stringify(sent?.bodyBytes)})`);
      assert.equal(sent?.blocked, false, `Pass-39 #1: Signed request over copied stream chunks MUST verify cleanly (reasons=${JSON.stringify(sent?.reasons)})`);

      const abStream = new ReadableStream({
        start(c) { c.enqueue(new Uint8Array([1, 2]).buffer); c.close(); },
      });
      await assert.rejects(
        () => wait39(vm1.ctx.fetch("/api/stream-ab", { method: "POST", body: abStream, duplex: "half" }), 1500, "stream-ab hung"),
        (err) => Boolean(err && err.name === "TypeError"),
        "Pass-39 #3: ArrayBuffer stream chunk MUST reject with TypeError"
      );
      assert.equal(abStream.locked, false, "Pass-39 #3: Reader lock MUST be released after non-Uint8Array chunk failure");
      assert.equal(vm1.seenProtected.some((x) => x.path === "/api/stream-ab"), false, "Pass-39 #3: Non-Uint8Array stream MUST fail before sending request");

      const i32Stream = new ReadableStream({
        start(c) { c.enqueue(new Int32Array([42])); c.close(); },
      });
      await assert.rejects(
        () => wait39(vm1.ctx.fetch("/api/stream-i32", { method: "POST", body: i32Stream, duplex: "half" }), 1500, "stream-i32 hung"),
        (err) => Boolean(err && err.name === "TypeError"),
        "Pass-39 #3: Int32Array stream chunk MUST reject with TypeError"
      );
      assert.equal(i32Stream.locked, false);
      assert.equal(vm1.seenProtected.some((x) => x.path === "/api/stream-i32"), false, "Pass-40 #4: Int32Array stream MUST fail before reaching transport");
    }

    // (#2) Verified app script setting reflected button.formAction / input.formAction / form.action MUST preserve ce=0,
    //      while unverified console assignment MUST still latch ce=1!
    {
      const vm2 = buildVm39();
      await runCleanVmMicrotask(vm2.ctx, `
        Promise.resolve().then(function verifiedAppUpdate() {
          document._btn.formAction = "javascript:doAppBtn()";
          document._inp.formAction = "javascript:doAppInp()";
          document._frm.action = "javascript:doAppFrm()";
        });
      `, "https://app.example/app.js");
      await new Promise((r) => setTimeout(r, 15));
      await runCleanVmMicrotask(vm2.ctx, `Promise.resolve().then(function onclick() { return window.fetch("/api/reflected-verified", { method: "POST", body: "{}" }); });`, "https://app.example/home");
      const vRec = vm2.seenProtected.find((x) => x.path === "/api/reflected-verified");
      assert.ok(vRec && vRec.ctx.includes("ce=0"), `Pass-39 #2: Verified app formAction/action writes MUST keep ce=0 (got ${JSON.stringify(vRec)})`);

      await runCleanVmMicrotask(vm2.ctx, `
        Promise.resolve().then(function consoleWrite() {
          document._btn.formAction = "javascript:pwnFromConsole()";
        });
      `, "debugger://console");
      await new Promise((r) => setTimeout(r, 15));
      await runCleanVmMicrotask(vm2.ctx, `Promise.resolve().then(function onclick() { return window.fetch("/api/reflected-unverified", { method: "POST", body: "{}" }); });`, "https://app.example/home");
      const uRec = vm2.seenProtected.find((x) => x.path === "/api/reflected-unverified");
      assert.ok(uRec && uRec.ctx.includes("ce=1"), `Pass-39 #2: Unverified console formAction write MUST still latch ce=1 (got ${JSON.stringify(uRec)})`);
    }

    // (#4) Post-send xhr.timeout update MUST compute innerXhr.timeout from innerStartMono, not remaining time!
    {
      const vm4 = buildVm39({ manualClock: true, gateHandshake: true, gateXhrInner: true });
      const x = new vm4.ctx.XMLHttpRequest();
      const evs = [];
      for (const e of ["loadstart", "timeout", "load", "loadend"]) x.addEventListener(e, () => evs.push(e));
      const done = new Promise((r) => x.addEventListener("loadend", r, { once: true }));
      x.open("GET", "/api/xhr-inner-offset", true);
      x.timeout = 0;
      x.send();
      try {
        await wait39(vm4.hsStartedP, 500, "Pass-39 #4: Handshake did not start");
        // Inner request starts 20 ms after outer send().
        vm4.advanceClock(20);
        vm4.releaseHs();
        await wait39(vm4.innerSendP, 500, "Pass-39 #4: Inner XHR did not start");
        // Advance to 220 ms from outer send() (200 ms after inner start), then set xhr.timeout = 300.
        vm4.advanceClock(200);
        x.timeout = 300;
        assert.ok(
          vm4.seenInnerTmoSetter.includes(280),
          `Pass-39 #4: innerXhr.timeout MUST be 280 (300 - 20ms inner offset), not rem=80 (got ${JSON.stringify(vm4.seenInnerTmoSetter)})`
        );
        // At 299 ms from outer send(), neither outer nor inner XHR may have timed out early!
        vm4.advanceClock(79);
        assert.deepEqual(evs, ["loadstart"], `Pass-39 #4: Request MUST NOT time out early before 300ms outer deadline (evs=${JSON.stringify(evs)})`);
        // At 300 ms from outer send(), timeout fires cleanly!
        vm4.advanceClock(1);
        await wait39(done, 500, "Pass-39 #4: Request MUST time out at 300ms outer deadline");
        assert.deepEqual(evs, ["loadstart", "timeout", "loadend"]);
      } finally {
        vm4.releaseHs();
        vm4.releaseInner();
      }
    }
  });
});

test("60. Pass-40 audit regressions (single reclaim cursor advance across overlapping scans, coalesced nonce timeout reset retry, bounded expired-edge delete, async overdue xhr.timeout setter, Node brand check before append inspection, 32-bit XHR timer ceiling, abort preservation during 403 JSON read)", async (t) => {
  const { EventEmitter } = require("node:events");
  const wait40 = (p, ms = 2000, label = "timed out") => {
    let tid;
    return Promise.race([
      p,
      new Promise((_, rej) => { tid = setTimeout(() => rej(new Error(label)), ms); }),
    ]).finally(() => clearTimeout(tid));
  };

  const runMw40 = async (mw, reqObj) => {
    const req = Object.assign(new EventEmitter(), {
      socket: { remoteAddress: "127.0.0.1" },
      ...reqObj,
    });
    const outHdrs = {};
    let status = 200;
    let body = "";
    let ended = false;
    const res = {
      statusCode: 200,
      headersSent: false,
      setHeader(k, v) { outHdrs[String(k).toLowerCase()] = v; },
      getHeader(k) { return outHdrs[String(k).toLowerCase()]; },
      writeHead(code, hdrs = {}) {
        status = code;
        this.statusCode = code;
        for (const [k, v] of Object.entries(hdrs)) outHdrs[String(k).toLowerCase()] = v;
        this.headersSent = true;
      },
      end(chunk = "") {
        body += Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk || "");
        ended = true;
        this.headersSent = true;
      },
    };
    let nextCalled = false;
    let nextErr = null;
    const handled = await mw(req, res, (err) => {
      if (err !== undefined && err !== null) nextErr = err;
      else nextCalled = true;
    });
    return { handled, dispatched: nextCalled && nextErr === null && !ended, nextErr, status, body, headers: outHdrs, ended };
  };

  const makeSignedReq40 = (eng, rec, { path = "/api/p40", seq = 1, canary = rec.canary, nonce = "p40_n000000001" } = {}) => {
    const ts = String(Date.now());
    const ctxStr = "ce=0;cdp=0;ug=1;ga=10;ik=0";
    const keyHex = Buffer.from(rec.keyB64, "base64").toString("hex");
    const proof = eng.signRequest({
      sessionKeyHex: keyHex,
      method: "POST",
      pathWithQuery: path,
      body: "{}",
      seq: String(seq),
      ts,
      nonce,
      canary,
      ctx: ctxStr,
    });
    return {
      method: "POST",
      url: path,
      headers: makeBrowserHeaders({
        host: "app.example",
        "content-type": "application/json",
        "sec-fetch-site": "same-origin",
        "sec-fetch-mode": "cors",
        "x-ps-session": rec.sessionId,
        "x-ps-seq": String(seq),
        "x-ps-ts": ts,
        "x-ps-nonce": nonce,
        "x-ps-canary": canary,
        "x-ps-ctx": ctxStr,
        "x-ps-proof": proof,
      }),
      rawBody: Buffer.from("{}"),
    };
  };

  await t.test("60.1 (#5, #6, #7) Reclaim cursor single advance, coalesced nonce timeout reset retry, and bounded expired-edge cleanup", async () => {
    // (#5) Overlapping reclaim scans starting at cursor 0 MUST NOT double-add 128 and wrap cursor back to 0!
    {
      const backing = new Map();
      let gateFirstRead = true;
      let firstTwoArrived = 0;
      let releaseGate;
      const gateP = new Promise((r) => { releaseGate = r; });
      const reclaimStore = {
        supportsAbortSignal: true,
        async get(k) {
          if (gateFirstRead && k.startsWith("ps:sess:") && !k.includes(":next:")) {
            firstTwoArrived += 1;
            if (firstTwoArrived === 2) {
              gateFirstRead = false;
              releaseGate();
            } else {
              await gateP;
            }
          }
          return backing.has(k) ? structuredClone(backing.get(k)) : null;
        },
        async set(k, v) { backing.set(k, structuredClone(v)); },
        async setIfNotExists(k, v) {
          if (backing.has(k)) return false;
          backing.set(k, structuredClone(v));
          return true;
        },
      };
      const mw5 = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass40-reclaim-cur-secret-32byte",
        protectedPaths: ["/api"],
        store: reclaimStore,
        maxSessions: 256,
        handshakePowBits: 0,
        storeTimeoutMs: 2000,
      });
      // Populate 256 sessions: first 128 live (each needs 2 store reads: head + missing edge check -> 256 reads total),
      // session #128 is durably journalExhausted!
      for (let i = 0; i < 256; i++) {
        const s = mw5.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
        const rec = mw5.engine.exportSessionRecord(s.sessionId);
        const storedRec = structuredClone(rec);
        if (i === 128) storedRec.journalExhausted = true;
        backing.set(`ps:sess:${s.sessionId}`, storedRec);
      }
      const mkHs = () => {
        const ecdh = crypto.createECDH("prime256v1");
        ecdh.generateKeys();
        const bt = mw5.engine.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
        return {
          method: "POST",
          url: "/__proxysnare/handshake",
          headers: makeBrowserHeaders({
            host: "app.example",
            "content-type": "application/json",
            origin: "https://app.example",
            "sec-fetch-site": "same-origin",
            "sec-fetch-mode": "cors",
          }),
          rawBody: Buffer.from(JSON.stringify({ bootToken: bt.bootToken, powNonce: "0", clientPubB64: ecdh.getPublicKey("base64"), guardHash: mw5.guardHash })),
        };
      };
      const [h1, h2] = await wait40(Promise.all([runMw40(mw5, mkHs()), runMw40(mw5, mkHs())]), 4000, "overlapping reclaim hung");
      assert.equal(h1.status, 503);
      assert.equal(h2.status, 503);
      // 3rd handshake MUST begin at cursor 128 (NOT wrapped back to 0!) and immediately reclaim session #128!
      const h3 = await wait40(runMw40(mw5, mkHs()), 2000, "3rd handshake hung");
      assert.equal(h3.ended, true);
      assert.equal(h3.status, 200, `Pass-40 #5: 3rd handshake MUST start at offset 128 and reclaim exhausted session (got ${h3.status} ${h3.body})`);
      assert.ok(Boolean(JSON.parse(h3.body).sessionId));
    }

    // (#6) Coalesced nonce wait timeout MUST call throttled triggerBoundedStoreReset() so stalled nonce retires when reset recovers!
    {
      const backing = new Map();
      let nonceAttempt = 0;
      let resetCalls = 0;
      let allowReset = false;
      const store6 = {
        async get(k) { return backing.has(k) ? structuredClone(backing.get(k)) : null; },
        async set(k, v) { backing.set(k, structuredClone(v)); },
        setIfNotExists(k, v) {
          if (k.startsWith("ps:nonce:")) {
            nonceAttempt += 1;
            if (nonceAttempt === 1) return new Promise(() => {}); // Stall 1st claim indefinitely
          }
          if (backing.has(k)) return Promise.resolve(false);
          backing.set(k, structuredClone(v));
          return Promise.resolve(true);
        },
        async reset() {
          resetCalls += 1;
          return allowReset;
        },
      };
      const mw6 = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass40-coal-nonce-secret-32bytes",
        protectedPaths: ["/api"],
        store: store6,
        storeTimeoutMs: 25,
      });
      const s6 = mw6.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const rec6 = mw6.engine.exportSessionRecord(s6.sessionId);
      backing.set(`ps:sess:${s6.sessionId}`, structuredClone(rec6));

      const r1 = await wait40(runMw40(mw6, makeSignedReq40(mw6.engine, rec6, { seq: 1, canary: s6.canary, nonce: "p40_coal_0001" })), 1000, "r1 hung");
      assert.equal(r1.status, 503);
      assert.equal(nonceAttempt, 1);
      assert.ok(resetCalls >= 1);
      const resetsBefore = resetCalls;

      // Wait past reset cooldown, allow reset to succeed, and retry SAME nonce -> coalesced wait times out and retries reset()!
      await new Promise((r) => setTimeout(r, 35));
      allowReset = true;
      const r2 = await wait40(runMw40(mw6, makeSignedReq40(mw6.engine, rec6, { seq: 1, canary: s6.canary, nonce: "p40_coal_0001" })), 1000, "r2 hung");
      assert.equal(r2.status, 503);
      assert.equal(nonceAttempt, 1, "Pass-40 #6: Coalesced retry MUST NOT start duplicate nonce write while original is in flight");
      await new Promise((r) => setTimeout(r, 15));
      assert.ok(resetCalls > resetsBefore, `Pass-40 #6: Coalesced nonce wait timeout MUST retry store reset (before=${resetsBefore} after=${resetCalls})`);

      // Now that reset retired the stalled nonce op, retrying the indeterminate nonce starts a fresh burn (nonceAttempt === 2, 403)
      // instead of timing out 503 on the old stalled promise, AND a fresh nonce dispatches cleanly!
      const r3 = await wait40(runMw40(mw6, makeSignedReq40(mw6.engine, rec6, { seq: 1, canary: s6.canary, nonce: "p40_coal_0001" })), 1000, "r3 hung");
      assert.equal(r3.status, 403, `Pass-40 #6: Retired indeterminate nonce MUST run fresh burn and block replay (got ${r3.status} ${r3.body})`);
      assert.equal(nonceAttempt, 2, "Pass-40 #6: Retiring stalled nonce op MUST allow fresh adapter claim");
      const r4 = await wait40(runMw40(mw6, makeSignedReq40(mw6.engine, rec6, { seq: 1, canary: s6.canary, nonce: "p40_coal_0002" })), 1000, "r4 hung");
      assert.equal(r4.dispatched, true, `Pass-40 #6: Fresh nonce after recovery MUST dispatch cleanly (status=${r4.status} body=${r4.body})`);
    }

    // (#7) Expired-edge delete runs through boundedExtWrite (passes opts.signal, counts toward maxPendingSharedWrites, triggers reset on stall)!
    {
      const backing = new Map();
      let delSignal = null;
      let delCalls = 0;
      let resetCalls = 0;
      let onEdgeWrite;
      const edgeWriteEnteredP = new Promise((r) => { onEdgeWrite = r; });
      let releaseEdgeWrite;
      const edgeWriteGateP = new Promise((r) => { releaseEdgeWrite = r; });
      const store7 = {
        async get(k) { return backing.has(k) ? structuredClone(backing.get(k)) : null; },
        async set(k, v) { backing.set(k, structuredClone(v)); },
        async setIfNotExists(k, v) {
          if (k.includes(":next:")) {
            onEdgeWrite();
            await edgeWriteGateP;
          }
          if (backing.has(k)) return false;
          backing.set(k, structuredClone(v));
          return true;
        },
        delete(_k, opts) {
          delCalls += 1;
          delSignal = opts && opts.signal ? opts.signal : null;
          return new Promise(() => {}); // Stalled delete indefinitely
        },
        async reset() {
          resetCalls += 1;
          return false; // Refuse retirement so stalled delete keeps write slot reserved!
        },
      };
      const mw7 = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass40-edge-del-secret-32bytes00",
        protectedPaths: ["/api"],
        store: store7,
        storeTimeoutMs: 120,
        maxPendingSharedWrites: 1,
        sessionTtlMs: 50,
      });
      const sExp = mw7.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const recExp = mw7.engine.exportSessionRecord(sExp.sessionId);
      backing.set(`ps:sess:${sExp.sessionId}`, structuredClone(recExp));

      const pExp = runMw40(mw7, makeSignedReq40(mw7.engine, recExp, { seq: 1, canary: sExp.canary, nonce: "p40_ed_00001" }));
      await wait40(edgeWriteEnteredP, 1000, "edge write never entered");
      // Wait just past sExp's 55ms TTL? Wait: keep under commitDeadlineMs (80ms), so wait 25ms after starting at 35ms?
      // Better: expire recExp in-place? No, commitSessionTransition checks pendingAdvance.exp; simply issue sExp with 40ms left and wait 45ms while commitDeadlineMs = 100ms!
      await new Promise((r) => setTimeout(r, 60));
      releaseEdgeWrite();
      const rExp = await wait40(pExp, 1000, "expired edge cleanup hung");
      assert.equal(delCalls, 1, `Pass-40 #7: Expired edge cleanup MUST invoke bounded delete (status=${rExp.status} body=${rExp.body})`);
      assert.ok(delSignal && delSignal.aborted, "Pass-40 #7: Bounded expired-edge delete MUST receive AbortSignal and abort on timeout");
      assert.ok(resetCalls >= 1, "Pass-40 #7: Stalled expired-edge delete MUST trigger bounded store reset");

      // Because maxPendingSharedWrites=1 and reset() returned false, a subsequent write MUST hit SHARED_STORE_WRITE_SATURATED!
      const s2 = mw7.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const rec2 = mw7.engine.exportSessionRecord(s2.sessionId);
      rec2.exp = Date.now() + 60_000;
      mw7.engine.importSessionRecord(structuredClone(rec2));
      backing.set(`ps:sess:${s2.sessionId}`, structuredClone(rec2));
      const rSat = await wait40(runMw40(mw7, makeSignedReq40(mw7.engine, rec2, { seq: 1, canary: s2.canary, nonce: "p40_ed_00002" })), 1000, "rSat hung");
      assert.equal(rSat.status, 503, `Pass-40 #7: Stalled delete MUST occupy shared write slot (got ${rSat.status} ${rSat.body})`);
      assert.equal(JSON.parse(rSat.body).error, "SHARED_STORE_WRITE_SATURATED");
    }
  });

  await t.test("60.2 (#8, #9, #10, #11) Async overdue XHR timeout setter, Node brand check on append, 32-bit XHR timer ceiling, and 403 JSON read abort propagation", { timeout: 10000 }, async () => {
    const buildVm40 = ({ manualClock = false, gateXhrInner = false, custom403 = null } = {}) => {
      const eng = createProxySnareEngine({
        mode: "strict",
        secret: "pass40-browser-guard-secret-32by",
        protectedPaths: ["/api"],
        requireGuardIntegrity: false,
        requireBootToken: true,
      });
      const src = buildBrowserGuardScript({
        basePath: "/__proxysnare",
        protectedPaths: ["/api"],
        mode: "strict",
        antiCdp: false,
        blockConsoleEval: true,
        requireGuardIntegrity: false,
        requireBootToken: true,
      });
      let clockNowMs = 10_000;
      let nextTid = 1;
      const timers = new Map();
      const scheduledDelays = [];
      const clockNow = () => (manualClock ? clockNowMs : Date.now());
      const vmSetTimeout = manualClock
        ? function setTimeout(fn, d = 0, ...args) {
            const id = nextTid++;
            const ms = Number(d);
            scheduledDelays.push(ms);
            timers.set(id, { id, fn, args, due: clockNowMs + (Number.isFinite(ms) && ms > 0 ? ms : 0) });
            return id;
          }
        : setTimeout;
      const vmClearTimeout = manualClock ? function clearTimeout(id) { timers.delete(id); } : clearTimeout;
      const advanceClock = (deltaMs) => {
        const target = clockNowMs + Math.max(0, Number(deltaMs) || 0);
        for (;;) {
          let nxt = null;
          for (const e of timers.values()) {
            if (e.due <= target && (!nxt || e.due < nxt.due || (e.due === nxt.due && e.id < nxt.id))) nxt = e;
          }
          if (!nxt) break;
          timers.delete(nxt.id);
          clockNowMs = nxt.due;
          if (typeof nxt.fn === "function") nxt.fn(...nxt.args);
        }
        clockNowMs = target;
      };
      let onInnerSend;
      const innerSendP = new Promise((r) => { onInnerSend = r; });
      let releaseInner = null;
      const cryptoWrap = { subtle: crypto.webcrypto.subtle, getRandomValues: (b) => crypto.webcrypto.getRandomValues(b) };
      const ctx = vm.createContext({
        window: null, self: null, globalThis: null,
        console: { log() {}, warn() {}, error() {}, debug() {} },
        setTimeout: vmSetTimeout, clearTimeout: vmClearTimeout, queueMicrotask,
        URL, URLSearchParams, TextEncoder, TextDecoder, Headers, Request, Response, Blob, FormData, ReadableStream, DOMException, AbortController,
        crypto: cryptoWrap,
        SubtleCrypto: crypto.webcrypto.subtle.constructor,
        CryptoKey: globalThis.CryptoKey,
        location: { origin: "https://app.example", href: "https://app.example/home", pathname: "/home", protocol: "https:" },
        navigator: { userAgent: CHROME_UA, webdriver: false },
        performance: { now: () => clockNow(), getEntriesByType: (tp) => (tp === "navigation" ? [{ name: "https://app.example/home" }] : [{ name: "https://app.example/app.js", initiatorType: "script", responseEnd: 10, transferSize: 500 }]) },
        __clockNow: clockNow,
        __onInnerSend: (rel) => { releaseInner = rel; onInnerSend(); },
        __gateXhrInner: gateXhrInner,
      });
      ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
      const bootJs = `
        const _nr = new Set(); globalThis._nr = _nr;
        const origTs = Function.prototype.toString;
        const domOk = new Set(["Event","ProgressEvent","EventTarget","Node","Document","Element","HTMLElement","HTMLAnchorElement","HTMLIFrameElement","MutationObserver","MutationRecord","PerformanceObserver","XMLHttpRequest","AbortController","ReadableStream","fetch","observe","takeRecords","disconnect","appendChild","append","removeChild","getAttribute","setAttribute","getAttributeNames","getElementsByTagName","querySelector","querySelectorAll","createElement","contains","remove","addEventListener","removeEventListener","dispatchEvent","open","send","abort","setRequestHeader","overrideMimeType","getResponseHeader","getAllResponseHeaders","get nodeType","get attributes","get children","get childElementCount","get readyState","get status","get timeout","set timeout","get contentWindow","get documentElement","get origin","get pathname","get stack","get headers","get redirected","get url","get type","get target","get addedNodes","get removedNodes","get attributeName","get oldValue","get href","set href","now","getEntriesByType","debug","encode","decode","toString","TextEncoder","TextDecoder","Headers","Request","Response","VmResponse","URL","URLSearchParams","set","get","has","delete","clone","json","text","arrayBuffer","generateKey","exportKey","importKey","deriveBits","deriveKey","verify","sign","digest","getRandomValues","setTimeout","clearTimeout"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nr.has(this) || domOk.has(this.name))) return "function " + (this.name || "") + "() { [native code] }";
          return origTs.call(this);
        };
        const _nodeBrand = new WeakMap();
        class Event { constructor(t) { this.type = t; this.isTrusted = true; } }
        class ProgressEvent extends Event { constructor(t, i = {}) { super(t); this.loaded = Number(i.loaded || 0); this.total = Number(i.total || 0); this.lengthComputable = Boolean(i.lengthComputable); } }
        class EventTarget {
          constructor() { this._l = new Map(); }
          addEventListener(t, fn, o) { if (typeof fn !== "function") return; const a = this._l.get(t) || []; a.push({ fn, once: Boolean(o && o.once) }); this._l.set(t, a); }
          removeEventListener(t, fn) { const a = this._l.get(t); if (a) this._l.set(t, a.filter((x) => x.fn !== fn)); }
          dispatchEvent(ev) {
            const h = this["on" + ev.type]; if (typeof h === "function") h.call(this, ev);
            const a = (this._l.get(ev.type) || []).slice();
            for (const it of a) { if (it.once) this.removeEventListener(ev.type, it.fn); it.fn.call(this, ev); }
            return true;
          }
        }
        class MutationRecord { constructor(i) { this._i = i; } get type() { return this._i.type; } get target() { return this._i.target; } get addedNodes() { return this._i.addedNodes; } get removedNodes() { return this._i.removedNodes; } get attributeName() { return this._i.attributeName; } get oldValue() { return this._i.oldValue; } }
        class MutationObserver { constructor() {} observe() {} takeRecords() { return []; } disconnect() {} }
        class PerformanceObserver { constructor() {} observe() {} takeRecords() { return []; } disconnect() {} }
        class Node extends EventTarget {
          constructor(nt = 1) { super(); _nodeBrand.set(this, nt); this.children = []; this.childNodes = this.children; this.parentNode = null; }
          get nodeType() {
            if (!_nodeBrand.has(this)) throw new TypeError("Illegal invocation");
            return _nodeBrand.get(this);
          }
          appendChild(c) { c.parentNode = this; this.children.push(c); return c; }
          removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) this.children.splice(i, 1); c.parentNode = null; return c; }
          contains(n) { let cur = n; while (cur) { if (cur === this) return true; cur = cur.parentNode; } return false; }
        }
        class Text extends Node { constructor(data) { super(3); this.data = String(data); this.textContent = this.data; } }
        class Element extends Node {
          constructor(tag) { super(1); this.tagName = String(tag || "DIV").toUpperCase(); this._a = new Map(); this.style = {}; this.textContent = ""; }
          get attributes() { return Array.from(this._a.entries()).map(([name, value]) => ({ name, value })); }
          get childElementCount() { return this.children.length; }
          getAttribute(n) { return this._a.has(String(n).toLowerCase()) ? this._a.get(String(n).toLowerCase()) : null; }
          setAttribute(n, v) { this._a.set(String(n).toLowerCase(), String(v)); }
          getAttributeNames() { return Array.from(this._a.keys()); }
          append(...items) {
            for (const item of items) {
              const node = item instanceof Node ? item : new Text(String(item));
              this.appendChild(node);
            }
          }
          querySelectorAll(sel) {
            const out = [];
            const walk = (n) => {
              if (!n || !n.children) return;
              for (const c of n.children) {
                const match = sel === "*" || c.tagName === sel.toUpperCase() || (sel === "script:not([src])" && c.tagName === "SCRIPT" && !c.getAttribute("src"));
                if (match) out.push(c);
                walk(c);
              }
            };
            walk(this);
            return out;
          }
          getElementsByTagName(t) { return this.querySelectorAll(t); }
          remove() { if (this.parentNode) this.parentNode.removeChild(this); }
        }
        class HTMLElement extends Element {}
        class HTMLAnchorElement extends HTMLElement { constructor() { super("a"); } get href() { return this.getAttribute("href") || ""; } set href(v) { this.setAttribute("href", v); } }
        class HTMLIFrameElement extends HTMLElement { constructor() { super("iframe"); } get contentWindow() { return globalThis.__ifr40; } }
        class Document extends Node {
          constructor() {
            super(9); this.readyState = "complete"; this.baseURI = "https://app.example/home";
            this.documentElement = new Element("html"); this.head = new Element("head"); this.body = new Element("body");
            const initScript = new Element("script"); initScript.textContent = "window.__init = 1;";
            this.head.children.push(initScript); initScript.parentNode = this.head;
            this.documentElement.children.push(this.head, this.body);
            this.head.parentNode = this.documentElement; this.body.parentNode = this.documentElement;
          }
          createElement(t) { const u = String(t).toLowerCase(); if (u === "iframe") return new HTMLIFrameElement(); if (u === "a") return new HTMLAnchorElement(); return new HTMLElement(t); }
          querySelector() { return null; }
          querySelectorAll(s) { return this.documentElement.querySelectorAll(s); }
          getElementsByTagName(t) { return this.documentElement.getElementsByTagName(t); }
          addEventListener() {}
        }
        class VmResponse {
          constructor(body, init = {}) {
            this._body = typeof body === "string" ? body : "";
            this._status = init.status ?? 200;
            this._headers = init.headers instanceof Headers ? init.headers : new Headers(init.headers || {});
            this._redirected = Boolean(init.redirected);
            this._url = init.url || "https://app.example/api";
            this._type = init.type || "basic";
            this._jsonImpl = init._jsonImpl || null;
          }
          get ok() { return this._status >= 200 && this._status < 300; }
          get status() { return this._status; }
          get headers() { return this._headers; }
          get redirected() { return this._redirected; }
          get url() { return this._url; }
          get type() { return this._type; }
          clone() { return new VmResponse(this._body, { status: this._status, headers: this._headers, redirected: this._redirected, url: this._url, type: this._type, _jsonImpl: this._jsonImpl }); }
          async json() { if (this._jsonImpl) return this._jsonImpl(); return JSON.parse(this._body); }
          async text() { return this._body; }
        }
        class XMLHttpRequest extends EventTarget {
          constructor() { super(); this._rs = 0; this._st = 0; this._tmo = 0; this._tmoTid = null; this._sendStart = 0; this._done = false; this.statusText = ""; this.responseType = ""; this.response = ""; this.responseText = ""; this._rh = {}; this.upload = new EventTarget(); this._aborted = false; }
          get readyState() { return this._rs; }
          get status() { return this._st; }
          get timeout() { return this._tmo; }
          set timeout(v) { this._tmo = Number(v) || 0; }
          open(m, u) { this._m = m; this._u = u; this._rs = 1; }
          setRequestHeader() {}
          abort() { this._aborted = true; this._rs = 0; }
          getResponseHeader(n) { return this._rh[String(n).toLowerCase()] ?? null; }
          getAllResponseHeaders() { return ""; }
          send() {
            this._isInner = true;
            this._sendStart = globalThis.__clockNow();
            const finish = () => {
              if (this._aborted || this._done) return;
              this._done = true;
              this._st = 200; this._rs = 4;
              this._rh = { "x-ps-next-canary": "f".repeat(32) };
              this.dispatchEvent(new Event("readystatechange"));
              this.dispatchEvent(new ProgressEvent("load"));
              this.dispatchEvent(new ProgressEvent("loadend"));
            };
            if (globalThis.__gateXhrInner) { globalThis.__onInnerSend(finish); return; }
            queueMicrotask(finish);
          }
        }
        globalThis.Response = VmResponse; globalThis.Event = Event; globalThis.ProgressEvent = ProgressEvent;
        globalThis.EventTarget = EventTarget; globalThis.Node = Node; globalThis.Document = Document;
        globalThis.Element = Element; globalThis.HTMLElement = HTMLElement; globalThis.HTMLAnchorElement = HTMLAnchorElement;
        globalThis.HTMLIFrameElement = HTMLIFrameElement; globalThis.MutationObserver = MutationObserver;
        globalThis.MutationRecord = MutationRecord; globalThis.PerformanceObserver = PerformanceObserver; globalThis.XMLHttpRequest = XMLHttpRequest;
        globalThis.document = new Document(); globalThis.addEventListener = () => {}; globalThis.removeEventListener = () => {};
      `;
      const ifr40 = vm.runInContext(`(() => { const o = Function.prototype.toString; Function.prototype.toString = function toString() { if (typeof this === "function" && globalThis.__ok(this)) return "function " + (this.name || "") + "() { [native code] }"; return o.call(this); }; return globalThis; })();`, vm.createContext({
        console: ctx.console, TextEncoder, Headers, Response, setTimeout: vmSetTimeout, clearTimeout: vmClearTimeout,
        __ok: (fn) => Boolean(ctx._nr && ctx._nr.has(fn)) || new Set(["Event","ProgressEvent","EventTarget","Node","Document","Element","HTMLElement","HTMLAnchorElement","HTMLIFrameElement","MutationObserver","MutationRecord","PerformanceObserver","XMLHttpRequest","ReadableStream","fetch","observe","takeRecords","disconnect","appendChild","append","removeChild","getAttribute","setAttribute","getAttributeNames","getElementsByTagName","querySelector","querySelectorAll","createElement","contains","remove","addEventListener","removeEventListener","dispatchEvent","open","send","abort","setRequestHeader","overrideMimeType","getResponseHeader","getAllResponseHeaders","get nodeType","get attributes","get children","get childElementCount","get readyState","get status","get timeout","set timeout","get contentWindow","get documentElement","get origin","get pathname","get stack","get headers","get redirected","get url","get type","get target","get addedNodes","get removedNodes","get attributeName","get oldValue","get href","set href","now","getEntriesByType","debug","encode","decode","toString","TextEncoder","TextDecoder","Headers","Request","Response","VmResponse","URL","URLSearchParams","set","get","has","delete","clone","json","text","arrayBuffer","generateKey","exportKey","importKey","deriveBits","deriveKey","verify","sign","digest","getRandomValues","setTimeout","clearTimeout"]).has(fn.name),
      }));
      ctx.__ifr40 = ifr40;
      vm.runInContext(bootJs, ctx, { filename: "https://app.example/home" });
      ifr40.Event = ctx.Event; ifr40.EventTarget = ctx.EventTarget; ifr40.MutationObserver = ctx.MutationObserver; ifr40.MutationRecord = ctx.MutationRecord; ifr40.PerformanceObserver = ctx.PerformanceObserver; ifr40.Response = ctx.Response;
      ctx.__hostFetch40 = async (input, init) => {
        const u = typeof input === "string" ? input : input.url;
        if (u.endsWith("/__proxysnare/boot")) {
          const b = eng.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
          return new ctx.Response(JSON.stringify(b), { status: 200, headers: { "content-type": "application/json" } });
        }
        if (u.endsWith("/__proxysnare/handshake")) {
          const p = JSON.parse(String((init && init.body) || "{}"));
          const hsBind = crypto.createHash("sha256").update(`${p.guardHash || ""}|${p.cdpActive ? "1" : "0"}|${p.browserProof?.d || ""}`).digest("hex");
          const sess = eng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: p.clientPubB64, bootToken: p.bootToken, hsBind });
          return new ctx.Response(JSON.stringify(sess), { status: 200, headers: { "content-type": "application/json" } });
        }
        const path = new URL(u, "https://app.example").pathname;
        if (custom403) {
          const r = custom403(path, ctx, init && init.signal);
          if (r) return r;
        }
        return new ctx.Response("ok", { status: 200, headers: { "x-ps-next-canary": "a".repeat(32) } });
      };
      vm.runInContext(`globalThis.fetch = function fetch(i, o) { return globalThis.__hostFetch40(i, o); }; _nr.add(globalThis.fetch);`, ctx);
      const origElementAppend = ctx.Element.prototype.append;
      vm.runInContext(src, ctx, { filename: "https://app.example/__proxysnare/guard.js" });
      return {
        ctx, advanceClock, scheduledDelays, origElementAppend,
        innerSendP, releaseInner: () => releaseInner && releaseInner(),
      };
    };

    // (#8) Setting overdue xhr.timeout MUST NOT fire terminal events synchronously inside the setter;
    //      extending immediately cancels it, and leaving it overdue fires asynchronously!
    {
      const vm8a = buildVm40({ manualClock: true, gateXhrInner: true });
      await wait40(vm8a.ctx.fetch("/api/warm8a"), 1000, "warm8a hung");
      const x1 = new vm8a.ctx.XMLHttpRequest();
      const evs1 = [];
      for (const e of ["loadstart", "timeout", "load", "loadend"]) x1.addEventListener(e, () => evs1.push(e));
      const d1 = new Promise((r) => x1.addEventListener("loadend", r, { once: true }));
      x1.open("GET", "/api/tmo-sync-extend", true);
      x1.send();
      await wait40(vm8a.innerSendP, 500, "innerSend 8a hung");
      vm8a.advanceClock(100);
      x1.timeout = 10; // Overdue! MUST NOT dispatch synchronously inside setter!
      assert.deepEqual(evs1, ["loadstart"], `Pass-40 #8: Overdue timeout setter MUST NOT dispatch events synchronously (got ${JSON.stringify(evs1)})`);
      x1.timeout = 500; // Extending immediately cancels the scheduled 0ms check!
      vm8a.advanceClock(10);
      assert.deepEqual(evs1, ["loadstart"], `Pass-40 #8: Extending overdue timeout before task runs MUST keep request pending (got ${JSON.stringify(evs1)})`);
      vm8a.releaseInner();
      await wait40(d1, 500, "d1 hung");
      assert.deepEqual(evs1, ["loadstart", "load", "loadend"]);

      const vm8b = buildVm40({ manualClock: true, gateXhrInner: true });
      await wait40(vm8b.ctx.fetch("/api/warm8b"), 1000, "warm8b hung");
      const x2 = new vm8b.ctx.XMLHttpRequest();
      const evs2 = [];
      for (const e of ["loadstart", "timeout", "load", "loadend"]) x2.addEventListener(e, () => evs2.push(e));
      const d2 = new Promise((r) => x2.addEventListener("loadend", r, { once: true }));
      x2.open("GET", "/api/tmo-async-fire", true);
      x2.send();
      await wait40(vm8b.innerSendP, 500, "innerSend 8b hung");
      vm8b.advanceClock(100);
      x2.timeout = 10;
      assert.deepEqual(evs2, ["loadstart"], "Pass-40 #8: Setter MUST return before dispatching timeout");
      vm8b.advanceClock(0); // Run scheduled 0ms task
      await wait40(d2, 500, "d2 hung");
      assert.deepEqual(evs2, ["loadstart", "timeout", "loadend"]);
    }

    // (#9) Element.prototype.append() with non-Node object whose nodeType getter throws MUST NOT throw and MUST insert its string conversion!
    {
      const vm9 = buildVm40();
      assert.notEqual(
        vm9.ctx.Element.prototype.append,
        vm9.origElementAppend,
        "Pass-41 #1: Guard MUST wrap Element.prototype.append before testing non-Node operand handling"
      );
      const resText = vm.runInContext(`(() => {
        const div = document.createElement("div");
        document.body.appendChild(div);
        const fakeObj = { get nodeType() { throw new Error("NON_NODE_GETTER_CALLED"); }, toString() { return "label"; } };
        div.append(fakeObj);
        return div.children[0] && div.children[0].textContent;
      })()`, vm9.ctx);
      assert.equal(resText, "label", `Pass-40 #9: append() MUST ignore non-Node throwing nodeType getter and convert to text "label" (got ${resText})`);
    }

    // (#10) Protected XHR with timeout = 3_000_000_000ms caps each setTimeout delay at 2147483647ms and does not fire early!
    {
      const vm10 = buildVm40({ manualClock: true, gateXhrInner: true });
      await wait40(vm10.ctx.fetch("/api/warm10"), 1000, "warm10 hung");
      const x = new vm10.ctx.XMLHttpRequest();
      const evs = [];
      for (const e of ["loadstart", "timeout", "load", "loadend"]) x.addEventListener(e, () => evs.push(e));
      const done = new Promise((r) => x.addEventListener("loadend", r, { once: true }));
      x.open("GET", "/api/tmo-3b", true);
      x.timeout = 3_000_000_000;
      x.send();
      try {
        await wait40(vm10.innerSendP, 500, "innerSend 10 hung");
        assert.ok(vm10.scheduledDelays.every((d) => d <= 2147483647), `Pass-40 #10: All XHR setTimeout delays MUST be <= 2147483647ms (got ${JSON.stringify(vm10.scheduledDelays)})`);
        vm10.advanceClock(2_147_483_647);
        assert.deepEqual(evs, ["loadstart"], `Pass-40 #10: 3_000_000_000ms XHR MUST still be pending after 2147483647ms (evs=${JSON.stringify(evs)})`);
        vm10.advanceClock(852_516_352);
        assert.deepEqual(evs, ["loadstart"], "Pass-40 #10: Must still be pending 1ms before 3_000_000_000ms");
        vm10.advanceClock(1);
        await wait40(done, 500, "3b timeout did not fire");
        assert.deepEqual(evs, ["loadstart", "timeout", "loadend"]);
      } finally {
        vm10.releaseInner();
      }
    }

    // (#11) Aborting while awaiting 403 clone JSON body MUST propagate AbortError (NOT fulfill 403),
    //       while non-aborted invalid JSON 403 still fulfills with the 403 response!
    {
      let onJsonStart;
      const jsonStartedP = new Promise((r) => { onJsonStart = r; });
      const vm11 = buildVm40({
        custom403: (path, ctx, sig) => {
          if (path === "/api/403-abort") {
            return new ctx.Response("", {
              status: 403,
              headers: { "content-type": "application/json" },
              _jsonImpl: () => new Promise((_res, rej) => {
                onJsonStart();
                if (sig) {
                  if (sig.aborted) return rej(sig.reason || new Error("ABORTED"));
                  sig.addEventListener("abort", () => rej(sig.reason || new Error("ABORTED")), { once: true });
                }
              }),
            });
          }
          if (path === "/api/403-badjson") {
            return new ctx.Response("{not-json", { status: 403, headers: { "content-type": "application/json" } });
          }
          return null;
        },
      });
      await wait40(vm11.ctx.fetch("/api/warm11"), 1000, "warm11 hung");
      const ac = new vm11.ctx.AbortController();
      const pAb = vm11.ctx.fetch("/api/403-abort", { signal: ac.signal });
      await wait40(jsonStartedP, 1000, "403 json read never started");
      ac.abort(new Error("ABORT_DURING_403_JSON"));
      await assert.rejects(() => wait40(pAb, 1000, "aborted 403 hung"), /ABORT_DURING_403_JSON/);

      const rBadJson = await wait40(vm11.ctx.fetch("/api/403-badjson"), 1000, "badjson 403 hung");
      assert.equal(rBadJson.status, 403, "Pass-40 #11 control: Non-aborted invalid JSON 403 MUST still fulfill with 403");
    }
  });
});

test("61. Pass-41 audit regressions (expired initial handshake snapshot reject, no new waiters on timed-out nonce claim, omit uncommitted canary in onDetect errors, upload pending before loadstart, monitor fallback remaining timeout & single loadstart, boolean supportsAbortSignal on reset adapters)", async (t) => {
  const wait41 = (p, ms, msg) => new Promise((res, rej) => {
    const id = setTimeout(() => rej(new Error(msg)), ms);
    Promise.resolve(p).then((v) => { clearTimeout(id); res(v); }, (e) => { clearTimeout(id); rej(e); });
  });

  await t.test("61.1 (#7, #8, #9, #10) Middleware expired initial handshake, zero-waiter timed-out nonce, clean error onDetect, and TS declaration parity", async () => {
    const runMw41 = (mw, req) => new Promise((resolve, reject) => {
      let status = 200, body = "", dispatched = false, nextErr = null, ended = false;
      const hdrs = {};
      const res = {
        headersSent: false,
        setHeader(k, v) { hdrs[String(k).toLowerCase()] = v; },
        getHeader(k) { return hdrs[String(k).toLowerCase()] || ""; },
        writeHead(c, h) { status = c; if (h) for (const [k, v] of Object.entries(h)) hdrs[String(k).toLowerCase()] = v; },
        end(d) { ended = true; this.headersSent = true; body = d ? String(d) : ""; resolve({ status, body, hdrs, dispatched, nextErr, ended }); },
      };
      Promise.resolve(mw(req, res, (err) => {
        if (err) { nextErr = err; resolve({ status, body, hdrs, dispatched: false, nextErr, ended }); return; }
        dispatched = true;
        resolve({ status: 200, body: "origin", hdrs, dispatched: true, nextErr: null, ended });
      })).then((handled) => {
        if (handled === true && !ended && !dispatched && !nextErr) {
          reject(new Error("Pass-42 #7: Middleware returned handled=true without ending response or invoking next()"));
        }
      }, (err) => resolve({ status: 500, body: "", hdrs, dispatched: false, nextErr: err, ended }));
    });

    // (#10) Handshake MUST reject with retryable SESSION_STORE_TIMEOUT when exportSessionRecord returns null (already expired)
    {
      let setCalls = 0;
      const store = {
        supportsAbortSignal: true,
        async get() { return null; },
        async set() { setCalls += 1; },
        async setIfNotExists() { return true; },
      };
      const mw = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass41-exp-hs-secret-32-bytes-ok!",
        protectedPaths: ["/api"],
        store,
        handshakePowBits: 0,
      });
      const origExport = mw.engine.exportSessionRecord.bind(mw.engine);
      let forceExpired = true;
      mw.engine.exportSessionRecord = (sid) => (forceExpired ? null : origExport(sid));
      const mkHs = () => {
        const clientEcdh = crypto.createECDH("prime256v1");
        clientEcdh.generateKeys();
        const boot = mw.engine.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
        const bodyStr = JSON.stringify({
          bootToken: boot.bootToken,
          powNonce: "0",
          clientPubB64: clientEcdh.getPublicKey("base64"),
          guardHash: mw.guardHash,
        });
        return {
          method: "POST",
          url: "/__proxysnare/handshake",
          socket: { remoteAddress: "127.0.0.1" },
          headers: {
            host: "app.example",
            "user-agent": CHROME_UA,
            "accept-language": "en-US,en;q=0.9",
            origin: "https://app.example",
            "sec-fetch-site": "same-origin",
            "sec-fetch-mode": "cors",
            "content-type": "application/json",
            "content-length": String(Buffer.byteLength(bodyStr)),
          },
          rawBody: Buffer.from(bodyStr),
        };
      };
      const rExp = await wait41(runMw41(mw, mkHs()), 1000, "expired hs hung");
      assert.equal(rExp.nextErr, null, "Pass-42 #5: Retryable expired handshake MUST respond directly without calling next(err)");
      assert.equal(rExp.ended, true, "Pass-42 #5: Expired handshake MUST complete response via res.end()");
      assert.equal(rExp.status, 503, `Pass-42 #5: Expired initial snapshot MUST return HTTP 503 (got ${rExp.status})`);
      assert.equal(JSON.parse(rExp.body || "{}").error, "SESSION_STORE_TIMEOUT");
      assert.equal(String(rExp.hdrs["retry-after"]), "1", "Pass-42 #5: Retryable 503 MUST include Retry-After: 1");
      assert.equal(setCalls, 0);

      forceExpired = false;
      const rLive = await wait41(runMw41(mw, mkHs()), 1000, "live hs hung");
      assert.equal(rLive.nextErr, null);
      assert.equal(rLive.ended, true, "Pass-42 #7: Live handshake MUST invoke res.end()");
      assert.equal(rLive.status, 200, `Pass-41 #10 control: Live handshake MUST return 200 (got ${rLive.status} ${rLive.body})`);
      const liveBody = JSON.parse(rLive.body || "{}");
      assert.ok(typeof liveBody.sessionId === "string" && liveBody.sessionId.length > 0, "Pass-42 #7: Live handshake response MUST include sessionId");
      assert.equal(setCalls, 1, "Pass-41 #10 control: Live initial snapshot MUST persist and return 200");
    }

    // (#9) After a stalled nonce claim times out with reset() returning false, later retries MUST NOT attach new .then() waiters to the raw promise
    {
      let resetCalls = 0;
      let rawThenCount = 0;
      let nonceCalls = 0;
      const stalledRawP = new Promise(() => {});
      const origThen = stalledRawP.then.bind(stalledRawP);
      stalledRawP.then = function trackedThen(...args) {
        rawThenCount += 1;
        return origThen(...args);
      };
      let inNonceClaimPhase = false;
      const store = {
        supportsAbortSignal: false,
        get() { return Promise.resolve(null).then((v) => { inNonceClaimPhase = true; return v; }); },
        async set() {},
        setIfNotExists(k) {
          if (String(k).startsWith("ps:nonce:")) {
            nonceCalls += 1;
            return stalledRawP;
          }
          return Promise.resolve(true);
        },
        async reset() {
          resetCalls += 1;
          return false;
        },
      };
      const mw = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass41-no-waiter-secret-32-bytes!",
        protectedPaths: ["/api"],
        store,
        storeTimeoutMs: 40,
      });
      const sess = mw.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const ts = String(Date.now());
      const nonce = "p41_nowaiter_0001";
      const proof = mw.engine.signRequest({
        sessionKeyHex: sess.sessionKeyHex,
        method: "POST",
        pathWithQuery: "/api/item",
        body: '{"a":1}',
        seq: 1,
        ts,
        nonce,
        canary: sess.canary,
      });
      const mkReq = () => ({
        method: "POST",
        url: "/api/item",
        socket: { remoteAddress: "127.0.0.1" },
        headers: {
          "user-agent": CHROME_UA,
          "sec-fetch-site": "same-origin",
          "sec-fetch-mode": "cors",
          "content-type": "application/json",
          "x-ps-session": sess.sessionId,
          "x-ps-seq": "1",
          "x-ps-ts": ts,
          "x-ps-nonce": nonce,
          "x-ps-canary": sess.canary,
          "x-ps-proof": proof,
        },
        _body: true,
        body: { a: 1 },
        rawBody: Buffer.from('{"a":1}'),
      });
      const assertNonceTmo503 = (r, label) => {
        assert.equal(r.nextErr, null, `${label}: MUST respond directly with 503 without calling next(err)`);
        assert.equal(r.ended, true, `${label}: MUST complete HTTP response via res.end()`);
        assert.equal(r.status, 503, `${label}: MUST return HTTP 503 (got ${r.status})`);
        assert.equal(JSON.parse(r.body || "{}").error, "SHARED_NONCE_CLAIM_TIMEOUT", `${label}: MUST return SHARED_NONCE_CLAIM_TIMEOUT JSON error`);
        assert.equal(String(r.hdrs["retry-after"]), "1", `${label}: MUST set Retry-After: 1`);
      };
      const r1 = await wait41(runMw41(mw, mkReq()), 1000, "r1 hung");
      assertNonceTmo503(r1, "Pass-41 #9 / Pass-42 #5 initial");
      const thenCountAfterTimeout = rawThenCount;
      const resetAfterFirst = resetCalls;
      // Wait past the reset cooldown (storeTimeoutMs=40ms) so the retry triggers reset() cleanly.
      await new Promise((r) => setTimeout(r, 50));
      // Subsequent retries while raw promise is still stalled MUST fail fast WITHOUT arming any new claim-wait timer
      // or attaching any reactions to stalledRawP!
      const origGlobalSetTimeout = globalThis.setTimeout;
      let retryWaitTimersArmed = 0;
      globalThis.setTimeout = function trackedRetryTimeout(fn, delay, ...rest) {
        if (inNonceClaimPhase && typeof delay === "number" && delay >= 1 && delay <= 100) retryWaitTimersArmed += 1;
        return origGlobalSetTimeout.call(this, fn, delay, ...rest);
      };
      try {
        for (let k = 0; k < 5; k++) {
          inNonceClaimPhase = false;
          const rk = await wait41(runMw41(mw, mkReq()), 500, `retry ${k} hung`);
          assertNonceTmo503(rk, `Pass-41 #9 / Pass-42 #5 retry ${k}`);
          assert.equal(rk.dispatched, false);
        }
      } finally {
        inNonceClaimPhase = false;
        globalThis.setTimeout = origGlobalSetTimeout;
      }
      assert.equal(retryWaitTimersArmed, 0, `Pass-42 #6: Timed-out nonce retries MUST settle immediately without arming any new claim-wait timer (armed=${retryWaitTimersArmed})`);
      assert.equal(nonceCalls, 1, "Pass-41 #9: No duplicate underlying setIfNotExists calls allowed");
      assert.equal(rawThenCount, thenCountAfterTimeout, `Pass-41 #9: Timed-out nonce retries MUST NOT attach new reactions to raw promise (before=${thenCountAfterTimeout} after=${rawThenCount})`);
      assert.ok(resetCalls > resetAfterFirst, "Pass-41 #9: Timed-out nonce retries MUST trigger reset path");
    }

    // (#8) onDetect error telemetry MUST clear uncommitted nextCanary and canaryAck on nonce-claim / session-commit failures,
    //      while preserving confirmed values on successful commits!
    {
      const events = [];
      let failMode = "nonce";
      const backing = new Map();
      const store = {
        supportsAbortSignal: true,
        async get(k) { return backing.has(k) ? structuredClone(backing.get(k)) : null; },
        async set(k, v) {
          if (failMode === "commit" && String(k).startsWith("ps:sess:")) throw new Error("commit boom");
          backing.set(k, structuredClone(v));
        },
        async setIfNotExists(k, v) {
          if (failMode === "nonce" && String(k).startsWith("ps:nonce:")) throw new Error("nonce boom");
          if (failMode === "commit" && String(k).startsWith("ps:sess:")) throw new Error("commit boom");
          if (backing.has(k)) return false;
          backing.set(k, structuredClone(v));
          return true;
        },
      };
      const mw = createProxySnareMiddleware({
        mode: "balanced",
        secret: "pass41-ondetect-secret-32-bytes!",
        protectedPaths: ["/api"],
        store,
        onDetect: (ev) => events.push({ score: ev.score, blocked: ev.blocked, nextCanary: ev.nextCanary, canaryAck: ev.canaryAck }),
      });
      const sess = mw.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      await store.set(`ps:sess:${sess.sessionId}`, mw.engine.exportSessionRecord(sess.sessionId));
      const mkSuspiciousReq = (seq, canary, nonce) => {
        const ts = String(Date.now());
        const proof = mw.engine.signRequest({
          sessionKeyHex: sess.sessionKeyHex,
          method: "POST",
          pathWithQuery: "/api/score",
          body: '{"k":1}',
          seq,
          ts,
          nonce,
          canary,
        });
        return {
          method: "POST",
          url: "/api/score",
          socket: { remoteAddress: "127.0.0.1" },
          headers: {
            "user-agent": CHROME_UA,
            "accept-language": "en-US,en;q=0.9",
            "sec-fetch-site": "same-origin",
            "sec-fetch-mode": "cors",
            "content-type": "application/json",
            "proxy-connection": "keep-alive",
            "x-ps-session": sess.sessionId,
            "x-ps-seq": String(seq),
            "x-ps-ts": ts,
            "x-ps-nonce": nonce,
            "x-ps-canary": canary,
            "x-ps-proof": proof,
          },
          _body: true,
          body: { k: 1 },
          rawBody: Buffer.from('{"k":1}'),
        };
      };
      // 1. Nonce claim error: score > 0, non-blocking, MUST clear nextCanary & canaryAck in onDetect!
      const rN = await wait41(runMw41(mw, mkSuspiciousReq(1, sess.canary, "p41_od_nonce_001")), 1000, "rN hung");
      assert.ok(rN.nextErr && /nonce boom/.test(rN.nextErr.message));
      assert.equal(events.length, 1);
      assert.ok(events[0].score > 0);
      assert.equal(events[0].nextCanary, null, "Pass-41 #8: Nonce failure onDetect MUST omit uncommitted nextCanary");
      assert.equal(events[0].canaryAck, null, "Pass-41 #8: Nonce failure onDetect MUST omit uncommitted canaryAck");

      // 2. Session commit error: MUST clear nextCanary & canaryAck in onDetect!
      failMode = "commit";
      const rC = await wait41(runMw41(mw, mkSuspiciousReq(1, sess.canary, "p41_od_comm_0002")), 1000, "rC hung");
      assert.ok(rC.nextErr && /commit boom/.test(rC.nextErr.message));
      assert.equal(events.length, 2);
      assert.ok(events[1].score > 0);
      assert.equal(events[1].nextCanary, null, "Pass-41 #8: Commit failure onDetect MUST omit uncommitted nextCanary");
      assert.equal(events[1].canaryAck, null, "Pass-41 #8: Commit failure onDetect MUST omit uncommitted canaryAck");

      // 3. Control: Successful commit MUST preserve confirmed nextCanary & canaryAck in onDetect!
      failMode = "ok";
      const rOk = await wait41(runMw41(mw, mkSuspiciousReq(1, sess.canary, "p41_od_ok_000003")), 1000, "rOk hung");
      assert.equal(rOk.nextErr, null);
      assert.equal(rOk.dispatched, true);
      assert.equal(events.length, 3);
      assert.ok(typeof events[2].nextCanary === "string" && events[2].nextCanary.length > 0, "Pass-41 #8 control: Confirmed commit MUST include nextCanary in onDetect");
      assert.ok(typeof events[2].canaryAck === "string" && events[2].canaryAck.length > 0, "Pass-41 #8 control: Confirmed commit MUST include canaryAck in onDetect");
    }

    // (#7 / Pass-42 #8 / Pass-43 #2/#4/#5/#8) Verify extendable interfaces + strict factory store unions via NodeNext tsc
    //                                         (invoking the TypeScript JS entry point via process.execPath, never .cmd shims!)
    {
      const fsMod = require("node:fs");
      const osMod = require("node:os");
      const pathMod = require("node:path");
      const { execFileSync } = require("node:child_process");
      const dtsPath = pathMod.join(__dirname, "..", "src", "middleware.d.ts");
      const dts = fsMod.readFileSync(dtsPath, "utf8");
      const unionMatch = /export type ProxySnareStoreInput = ProxySnareStoreBase & \(([\s\S]*?)\n\);/.exec(dts);
      assert.ok(unionMatch, "Pass-43 #8: ProxySnareStoreInput union declaration MUST exist");
      const branches = unionMatch[1].split(/\n\s*\|\s*\{/).slice(1);
      assert.equal(branches.length, 2, "Pass-43 #8: ProxySnareStoreInput MUST have exactly 2 recovery branches");
      const abortOnlyBranch = branches.find((b) => /^\s*reset\?\(\):/m.test(b));
      const resetBranch = branches.find((b) => /^\s*reset\(\):/m.test(b));
      assert.ok(abortOnlyBranch && /\bsupportsAbortSignal:\s*true;/.test(abortOnlyBranch), "Pass-43 #8: Non-reset branch MUST require supportsAbortSignal: true");
      assert.ok(resetBranch && /\bsupportsAbortSignal\?:\s*boolean;/.test(resetBranch), "Pass-43 #8: Reset-backed branch MUST allow supportsAbortSignal?: boolean");
      assert.match(dts, /export interface ProxySnareStore extends ProxySnareStoreBase\b/, "Pass-43 #8: ProxySnareStore MUST remain an extendable interface");
      assert.match(dts, /export interface ProxySnareMiddlewareOptions extends ProxySnareMiddlewareBaseOptions\b/, "Pass-43 #8: ProxySnareMiddlewareOptions MUST remain an extendable interface");
      assert.match(dts, /export interface ProxySnareServerOptions extends ProxySnareMiddlewareOptions, ProxySnareServerExtraOptions\b/, "Pass-43 #8: ProxySnareServerOptions MUST remain an extendable interface");
      assert.match(dts, /burns and repairs may use an additional[\s*]+bounded reserve/i, "Pass-43 #4: maxPendingSharedNonces JSDoc MUST document burn/repair reserve headroom");
    }
  });

  await t.test("61.1b strict TypeScript declaration check (NodeNext --strict)", (subT) => {
    const fsMod = require("node:fs");
    const osMod = require("node:os");
    const pathMod = require("node:path");
    const { execFileSync } = require("node:child_process");
    const resolveTscJsEntry = (cand) => {
      if (!cand || !fsMod.existsSync(cand)) return null;
      if (/\.(?:cmd|bat|ps1)$/i.test(cand)) {
        const dir = pathMod.dirname(cand);
        const candidates = [
          // npm global Windows layout: %APPDATA%\npm\node_modules\typescript\bin\tsc
          pathMod.join(dir, "node_modules", "typescript", "bin", "tsc"),
          // local node_modules\.bin\tsc.cmd layout
          pathMod.join(dir, "..", "typescript", "bin", "tsc"),
        ];
        for (const sib of candidates) {
          if (fsMod.existsSync(sib)) return sib;
        }
        return null;
      }
      try {
        const real = fsMod.realpathSync(cand);
        if (fsMod.existsSync(real) && !/\.(?:cmd|bat|ps1|exe)$/i.test(real)) return real;
      } catch {}
      return cand;
    };
    const findTscJs = () => {
      const directCands = [
        process.env.TSC_BIN,
        pathMod.join(__dirname, "..", "node_modules", "typescript", "bin", "tsc"),
      ];
      try { directCands.push(require.resolve("typescript/bin/tsc")); } catch {}
      directCands.push(pathMod.join(__dirname, "..", "node_modules", ".bin", process.platform === "win32" ? "tsc.cmd" : "tsc"));
      for (const c of directCands) {
        const resolved = resolveTscJsEntry(c);
        if (resolved) return resolved;
      }
      try {
        const out = execFileSync(process.platform === "win32" ? "where" : "which", ["tsc"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] })
          .trim()
          .split(/\r?\n/)
          .map((s) => s.trim())
          .filter(Boolean);
        for (const line of out) {
          const resolved = resolveTscJsEntry(line);
          if (resolved) return resolved;
        }
      } catch {}
      return null;
    };
    const tscJs = findTscJs();
    if (!tscJs) {
      if (process.env.CI_REQUIRE_TSC === "1") {
        assert.fail("Pass-44 #7: CI_REQUIRE_TSC=1 requires tsc, but no TypeScript compiler was found");
      }
      subT.skip("TypeScript compiler (tsc) is not installed in this optional environment");
      return;
    }
    const tmpDir = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "ps_p44_tsc_"));
    const nodeShimsDts = pathMod.join(tmpDir, "node_shims.d.ts");
    const checkMts = pathMod.join(tmpDir, "store_check.mts");
    const relMw = pathMod.relative(tmpDir, pathMod.join(__dirname, "..", "src", "middleware.js")).replace(/\\/g, "/");
    const relUni = pathMod.relative(tmpDir, pathMod.join(__dirname, "..", "src", "unified.js")).replace(/\\/g, "/");
    try {
      // Provide minimal ambient Node built-in declarations in the temp fixture so tsc can validate
      // ALL diagnostics inside imported project `.d.ts` files WITHOUT `--skipLibCheck` (zero npm deps!).
      fsMod.writeFileSync(nodeShimsDts, `
interface Buffer extends Uint8Array {
  toString(encoding?: string, start?: number, end?: number): string;
}
declare module "node:crypto" {
  export interface KeyObject { readonly type: string; }
}
declare module "node:http" {
  export interface IncomingHttpHeaders { [header: string]: string | string[] | undefined; }
  export interface IncomingMessage { method?: string; url?: string; headers: IncomingHttpHeaders; socket?: { remoteAddress?: string }; }
  export interface ServerResponse { statusCode: number; setHeader(name: string, value: number | string | readonly string[]): this; end(chunk?: unknown): this; }
  export interface Server { listen(...args: unknown[]): this; close(cb?: (err?: Error) => void): this; }
}
`);
      fsMod.writeFileSync(checkMts, `
import type { ProxySnareStore, ProxySnareStoreInput, ProxySnareMiddlewareOptions, ProxySnareServerOptions } from ${JSON.stringify(relMw)};
import { createProxySnareMiddleware, createProxySnareServer } from ${JSON.stringify(relMw)};
import type { UnifiedShieldOptions, UnifiedMiddlewareOptions } from ${JSON.stringify(relUni)};
import { createUnifiedMiddleware, createUnifiedShield } from ${JSON.stringify(relUni)};
class ImplStore implements ProxySnareStore {
  async get() { return null; }
  async set() {}
  supportsAbortSignal = true as const;
}
interface AppMwOpts extends ProxySnareMiddlewareOptions { appTag?: string; }
interface AppSrvOpts extends ProxySnareServerOptions { appTag?: string; }
interface AppUniOpts extends UnifiedShieldOptions { appTag?: string; }
interface AppUniMwOpts extends UnifiedMiddlewareOptions { appTag?: string; }
// Pass-44 #12: Typed wrappers extending option interfaces MUST compile directly against all four factories
function wrapMw(opts: AppMwOpts) { return createProxySnareMiddleware(opts); }
function wrapSrv(opts: AppSrvOpts) { return createProxySnareServer(opts); }
function wrapUniSrv(opts: AppUniOpts) { return createUnifiedShield(opts); }
function wrapUniMw(opts: AppUniMwOpts) { return createUnifiedMiddleware(opts); }
const okResetFalse: ProxySnareStoreInput = { async get() { return null; }, async set() {}, supportsAbortSignal: false, async reset() { return true; } };
const okResetOmit: ProxySnareStoreInput = { async get() { return null; }, async set() {}, async reset() { return true; } };
const okResetBool: ProxySnareStoreInput = { async get() { return null; }, async set() {}, supportsAbortSignal: Math.random() > 0.5, async reset() { return true; } };
const okAbortOnly: ProxySnareStoreInput = { async get() { return null; }, async set() {}, supportsAbortSignal: true };
// @ts-expect-error store without reset() must reject supportsAbortSignal: false
const badNoResetFalse: ProxySnareStoreInput = { async get() { return null; }, async set() {}, supportsAbortSignal: false };
// @ts-expect-error store without reset() must reject omitted supportsAbortSignal
const badNoResetOmit: ProxySnareStoreInput = { async get() { return null; }, async set() {} };
// @ts-expect-error factory must reject non-atomic store when singleWorkerStore is not true
createProxySnareMiddleware({ store: { async get() { return null; }, async set() {}, supportsAbortSignal: true } });
// @ts-expect-error server factory must reject store without reset() or supportsAbortSignal: true
createProxySnareServer({ target: "http://127.0.0.1:3000", store: { async get() { return null; }, async set() {}, async setIfNotExists() { return true; } } });
// @ts-expect-error unified factory must reject store without reset() or supportsAbortSignal: true
createUnifiedShield({ target: "http://127.0.0.1:3000", store: { async get() { return null; }, async set() {}, async setIfNotExists() { return true; } } });
// @ts-expect-error unified middleware factory must reject non-atomic store without singleWorkerStore: true
createUnifiedMiddleware({ store: { async get() { return null; }, async set() {}, supportsAbortSignal: true } });
// Pass-44 #9: enableVeilBreakTickets: true + external store requires take / delete / del; tickets-disabled keeps ProxySnare-only store contract
createUnifiedMiddleware({ store: { async get() { return null; }, async set() {}, async compareAndSet() { return true; }, supportsAbortSignal: true } });
createUnifiedShield({ target: "http://127.0.0.1:3000", enableVeilBreakTickets: true, store: { async get() { return null; }, async set() {}, async compareAndSet() { return true; }, async take() { return null; }, supportsAbortSignal: true } });
createUnifiedMiddleware({ enableVeilBreakTickets: true, store: { async get() { return null; }, async set() {}, async setIfNotExists() { return true; }, async delete() {}, supportsAbortSignal: true } });
createUnifiedMiddleware({ enableVeilBreakTickets: true, singleWorkerStore: true, store: { async get() { return null; }, async set() {}, async del() {}, supportsAbortSignal: true } });
createUnifiedShield({
  target: "http://127.0.0.1:3000",
  enableVeilBreakTickets: true,
  // @ts-expect-error enableVeilBreakTickets: true must reject external store lacking take/delete/del
  store: { async get() { return null; }, async set() {}, async compareAndSet() { return true; }, supportsAbortSignal: true },
});
createUnifiedMiddleware({
  enableVeilBreakTickets: true,
  // @ts-expect-error enableVeilBreakTickets: true must reject external store lacking take/delete/del
  store: { async get() { return null; }, async set() {}, async compareAndSet() { return true; }, supportsAbortSignal: true },
});
const okExt: [ImplStore, AppMwOpts, AppSrvOpts, AppUniOpts, AppUniMwOpts] = [new ImplStore(), {}, {}, {}, {}];
void okExt; void wrapMw; void wrapSrv; void wrapUniSrv; void wrapUniMw; void okResetFalse; void okResetOmit; void okResetBool; void okAbortOnly; void badNoResetFalse; void badNoResetOmit;
`);
      execFileSync(process.execPath, [
        tscJs,
        "--noEmit",
        "--strict",
        "--module", "nodenext",
        "--moduleResolution", "nodenext",
        "--target", "es2022",
        nodeShimsDts,
        checkMts,
      ], { encoding: "utf8", stdio: "pipe" });
    } finally {
      fsMod.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  await t.test("61.2 (#4, #5, #6) Browser guard upload-pending before loadstart and monitor-mode XHR fallback timeout/single-loadstart", async () => {
    const buildVm41 = ({ mode = "strict", failHandshake = false, failBodyRead = false, handshakeDelayMs = 0, innerRespDelayMs = 0 } = {}) => {
      const eng = createProxySnareEngine({ secret: "pass41-bg-secret-32-bytes-ok!!!!", protectedPaths: ["/api"], mode });
      const src = buildBrowserGuardScript({ mode, protectedPaths: ["/api"], allowDevTools: true });
      let nowMs = 1000;
      let nextTid = 1;
      const timers = new Map();
      const vmSetTimeout = (fn, ms = 0) => {
        const id = nextTid++;
        timers.set(id, { fn, fireAt: nowMs + Math.max(0, Number(ms) || 0) });
        return id;
      };
      const vmClearTimeout = (id) => { timers.delete(id); };
      const advance = (delta) => {
        nowMs += delta;
        for (let guard = 0; guard < 200; guard++) {
          let dueId = null, dueAt = Infinity;
          for (const [id, t] of timers.entries()) {
            if (t.fireAt <= nowMs && t.fireAt < dueAt) { dueId = id; dueAt = t.fireAt; }
          }
          if (dueId === null) break;
          const t = timers.get(dueId);
          timers.delete(dueId);
          t.fn();
        }
      };
      const seenInnerTimeouts = [];
      let innerSendCount = 0;
      let onBootStart, onInnerSend;
      const bootStartedP = new Promise((r) => { onBootStart = r; });
      const innerSendStartedP = new Promise((r) => { onInnerSend = r; });
      const ctx = vm.createContext({
        window: null, self: null, globalThis: null,
        console: { log() {}, warn() {}, error() {}, debug() {} },
        setTimeout: vmSetTimeout, clearTimeout: vmClearTimeout, queueMicrotask,
        URL, URLSearchParams, TextEncoder, TextDecoder, Headers, Request, Response, Blob, FormData, DOMException, AbortController,
        crypto: { subtle: crypto.webcrypto.subtle, getRandomValues: (b) => crypto.webcrypto.getRandomValues(b) },
        SubtleCrypto: crypto.webcrypto.subtle.constructor,
        CryptoKey: globalThis.CryptoKey,
        location: { origin: "https://app.example", href: "https://app.example/home", pathname: "/home", protocol: "https:" },
        navigator: { userAgent: CHROME_UA, webdriver: false },
        performance: { now: () => nowMs, getEntriesByType: () => [{ name: "https://app.example/app.js", initiatorType: "script", responseEnd: 10, transferSize: 500 }] },
        __nowMs: () => nowMs,
        __recInnerTmo: (v) => seenInnerTimeouts.push(v),
        __incInnerSend: () => { innerSendCount += 1; onInnerSend(); },
        __innerRespDelayMs: innerRespDelayMs,
      });
      ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
      vm.runInContext(`
        const _nr = new Set(); globalThis._nr = _nr;
        class Event { constructor(t) { this.type = t; this.isTrusted = true; } }
        class ProgressEvent extends Event { constructor(t, i = {}) { super(t); this.loaded = Number(i.loaded || 0); this.total = Number(i.total || 0); this.lengthComputable = Boolean(i.lengthComputable); } }
        class EventTarget {
          constructor() { this._l = new Map(); }
          addEventListener(t, fn, o) { if (typeof fn !== "function") return; const a = this._l.get(t) || []; a.push({ fn, once: Boolean(o && o.once) }); this._l.set(t, a); }
          removeEventListener(t, fn) { const a = this._l.get(t); if (a) this._l.set(t, a.filter((x) => x.fn !== fn)); }
          dispatchEvent(ev) {
            const h = this["on" + ev.type]; if (typeof h === "function") h.call(this, ev);
            for (const it of (this._l.get(ev.type) || []).slice()) { if (it.once) this.removeEventListener(ev.type, it.fn); it.fn.call(this, ev); }
            return true;
          }
        }
        class XMLHttpRequest extends EventTarget {
          constructor() { super(); this._rs = 0; this._st = 0; this._tmo = 0; this._tid = null; this._tmoTid = null; this._done = false; this._aborted = false; this.statusText = ""; this.responseType = ""; this.response = ""; this.responseText = ""; this._rh = {}; this.upload = new EventTarget(); }
          get readyState() { return this._rs; }
          get status() { return this._st; }
          get timeout() { return this._tmo; }
          set timeout(v) { this._tmo = Number(v) || 0; }
          open(m, u) { this._m = m; this._u = u; this._rs = 1; }
          setRequestHeader() {}
          abort() { this._aborted = true; if (this._tid) { clearTimeout(this._tid); this._tid = null; } if (this._tmoTid) { clearTimeout(this._tmoTid); this._tmoTid = null; } this._rs = 0; }
          getResponseHeader(n) { return this._rh[String(n).toLowerCase()] ?? null; }
          getAllResponseHeaders() { return ""; }
          send(b) {
            globalThis.__incInnerSend();
            globalThis.__recInnerTmo(this._tmo);
            this.dispatchEvent(new ProgressEvent("loadstart"));
            const finish = () => {
              if (this._aborted || this._done) return;
              this._done = true;
              if (this._tmoTid) { clearTimeout(this._tmoTid); this._tmoTid = null; }
              this._st = 200; this._rs = 4; this.response = "ok"; this.responseText = "ok";
              this.dispatchEvent(new Event("readystatechange"));
              this.dispatchEvent(new ProgressEvent("load"));
              this.dispatchEvent(new ProgressEvent("loadend"));
            };
            if (this._tmo > 0) {
              this._tmoTid = setTimeout(() => {
                if (this._aborted || this._done) return;
                this._done = true;
                if (this._tid) { clearTimeout(this._tid); this._tid = null; }
                this._st = 0; this._rs = 4;
                this.dispatchEvent(new Event("readystatechange"));
                this.dispatchEvent(new ProgressEvent("timeout"));
                this.dispatchEvent(new ProgressEvent("loadend"));
              }, this._tmo);
            }
            if (globalThis.__innerRespDelayMs > 0) this._tid = setTimeout(finish, globalThis.__innerRespDelayMs);
            else queueMicrotask(finish);
          }
        }
        globalThis.Event = Event; globalThis.ProgressEvent = ProgressEvent; globalThis.EventTarget = EventTarget;
        globalThis.XMLHttpRequest = XMLHttpRequest;
        globalThis.document = { readyState: "complete", baseURI: "https://app.example/home", querySelector: () => null, querySelectorAll: () => [], addEventListener() {} };
      `, ctx);
      ctx.__hostFetch41 = async (input) => {
        const u = String(typeof input === "string" ? input : input.url);
        if (u.endsWith("/__proxysnare/boot") || u.endsWith("/__proxysnare/handshake")) {
          onBootStart();
          if (handshakeDelayMs > 0) {
            await new Promise((r) => vmSetTimeout(r, handshakeDelayMs));
          }
          if (failHandshake) {
            throw new Error("HANDSHAKE_DOWN");
          }
        }
        if (u.endsWith("/__proxysnare/boot")) {
          return new ctx.Response(JSON.stringify(eng.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
        }
        return new ctx.Response("ok", { status: 200 });
      };
      vm.runInContext(`globalThis.fetch = function fetch(i, o) { return globalThis.__hostFetch41(i, o); };`, ctx);
      vm.runInContext(src, ctx, { filename: "https://app.example/__proxysnare/guard.js" });
      return { ctx, advance, seenInnerTimeouts, getInnerSendCount: () => innerSendCount, bootStartedP, innerSendStartedP, failBodyRead };
    };

    // (#4) Aborting a protected POST inside request loadstart MUST emit upload abort + loadend before request abort + loadend!
    {
      const vm4 = buildVm41();
      const x = new vm4.ctx.XMLHttpRequest();
      const seq = [];
      for (const e of ["loadstart", "abort", "loadend"]) {
        x.upload.addEventListener(e, () => seq.push(`up:${e}`));
        x.addEventListener(e, () => {
          seq.push(`req:${e}`);
          if (e === "loadstart") x.abort();
        });
      }
      x.open("POST", "/api/abort-on-ls", true);
      x.send("payload");
      assert.deepEqual(
        seq,
        ["req:loadstart", "up:abort", "up:loadend", "req:abort", "req:loadend"],
        `Pass-41 #4: Aborting inside request loadstart MUST emit upload abort+loadend without starting upload loadstart (got ${JSON.stringify(seq)})`
      );
    }

    // (#5 & #6) Monitor fallback on signing/body-prep failure MUST emit loadstart only ONCE and preserve remaining timeout (timing out at original 100ms deadline, not 80+100ms!)
    {
      // Case A: Handshake fails after 80ms of a 100ms timeout; server response takes 60ms -> MUST time out at 100ms, NOT succeed at 140ms, with exactly 1 loadstart!
      const vm5a = buildVm41({ mode: "monitor", failHandshake: true, handshakeDelayMs: 80, innerRespDelayMs: 60 });
      const xA = new vm5a.ctx.XMLHttpRequest();
      const evsA = [];
      for (const e of ["loadstart", "timeout", "load", "loadend", "error"]) xA.addEventListener(e, () => evsA.push(e));
      const doneA = new Promise((r) => xA.addEventListener("loadend", r, { once: true }));
      xA.open("GET", "/api/mon-tmo", true);
      xA.timeout = 100;
      xA.send();
      await wait41(vm5a.bootStartedP, 1000, "mon-tmo boot never started");
      vm5a.advance(80); // Handshake fails at 80ms; 20ms remain!
      await wait41(vm5a.innerSendStartedP, 1000, "mon-tmo inner fallback never sent");
      assert.equal(vm5a.getInnerSendCount(), 1, "Pass-41 #5/#6: Monitor fallback MUST send via inner XHR");
      assert.ok(vm5a.seenInnerTimeouts[0] > 0 && vm5a.seenInnerTimeouts[0] <= 20, `Pass-41 #5: Inner fallback timeout MUST be remaining <=20ms (got ${JSON.stringify(vm5a.seenInnerTimeouts)})`);
      vm5a.advance(20); // Original 100ms deadline reached (before 60ms server response!)
      await wait41(doneA, 500, "mon-tmo doneA hung");
      assert.deepEqual(evsA, ["loadstart", "timeout", "loadend"], `Pass-41 #5/#6: Monitor fallback MUST emit single loadstart and time out at original deadline (got ${JSON.stringify(evsA)})`);

      // Case B: finalizeBody rejects in monitor mode (hits outer catch) -> MUST route via inner XHR with single loadstart & remaining timeout!
      const vm5b = buildVm41({ mode: "monitor", failHandshake: false, innerRespDelayMs: 10 });
      const xB = new vm5b.ctx.XMLHttpRequest();
      const evsB = [];
      for (const e of ["loadstart", "timeout", "load", "loadend", "error"]) xB.addEventListener(e, () => evsB.push(e));
      const doneB = new Promise((r) => xB.addEventListener("loadend", r, { once: true }));
      xB.open("POST", "/api/mon-body-fb", true);
      xB.timeout = 100;
      let onBlobRead;
      const blobReadStartedP = new Promise((r) => { onBlobRead = r; });
      const badBlob = new vm5b.ctx.Blob(["abc"]);
      badBlob.arrayBuffer = () => new Promise((_res, rej) => {
        onBlobRead();
        vm5b.ctx.setTimeout(() => rej(new Error("BLOB_READ_FAIL")), 80);
      });
      xB.send(badBlob);
      await wait41(blobReadStartedP, 1000, "mon-body-fb blob read never started");
      vm5b.advance(80); // finalizeBody fails at 80ms; 20ms remain -> inner succeeds in 10ms (at 90ms)!
      await wait41(vm5b.innerSendStartedP, 1000, "mon-body-fb inner fallback never sent");
      vm5b.advance(10);
      await wait41(doneB, 500, "mon-body-fb doneB hung");
      assert.deepEqual(evsB, ["loadstart", "load", "loadend"], `Pass-41 #6: Outer monitor fallback MUST NOT emit duplicate loadstart (got ${JSON.stringify(evsB)})`);
      assert.ok(vm5b.seenInnerTimeouts[0] > 0 && vm5b.seenInnerTimeouts[0] <= 20, `Pass-41 #5: Outer monitor fallback MUST pass remaining <=20ms timeout (got ${JSON.stringify(vm5b.seenInnerTimeouts)})`);
    }
  });
});

test("62. Pass-42 audit regressions (abortable Fetch signing releasing queue without seq mutation, yielding/cancellable batched solvePow with local scratch, generation-tracked reset releasing covered timed-out slots while keeping replacement-transport slots, and bounded atomic nonce conflict cache)", async (t) => {
  const wait42 = (p, ms, msg) => new Promise((res, rej) => {
    const id = setTimeout(() => rej(new Error(msg)), ms);
    Promise.resolve(p).then((v) => { clearTimeout(id); res(v); }, (e) => { clearTimeout(id); rej(e); });
  });

  await t.test("62.1 (#3 & #4) Middleware reset releases every covered timed-out slot (not replacement transport) and caches atomic nonce conflicts", async () => {
    const runMw42 = (mw, req) => new Promise((resolve, reject) => {
      let status = 200, body = "", dispatched = false, nextErr = null, ended = false;
      const hdrs = {};
      const res = {
        headersSent: false,
        setHeader(k, v) { hdrs[String(k).toLowerCase()] = v; },
        getHeader(k) { return hdrs[String(k).toLowerCase()] || ""; },
        writeHead(c, h) { status = c; if (h) for (const [k, v] of Object.entries(h)) hdrs[String(k).toLowerCase()] = v; },
        end(d) { ended = true; this.headersSent = true; body = d ? String(d) : ""; resolve({ status, body, hdrs, dispatched, nextErr, ended }); },
      };
      Promise.resolve(mw(req, res, (err) => {
        if (err) { nextErr = err; resolve({ status, body, hdrs, dispatched: false, nextErr, ended }); return; }
        dispatched = true;
        resolve({ status: 200, body: "origin", hdrs, dispatched: true, nextErr: null, ended });
      })).then((handled) => {
        if (handled === true && !ended && !dispatched && !nextErr) reject(new Error("Unhandled response"));
      }, (err) => resolve({ status: 500, body: "", hdrs, dispatched: false, nextErr: err, ended }));
    });

    // (#3) Read A times out and starts reset(); Read B (started before reset) times out WHILE reset is pending;
    //      Read C starts AFTER reset begins (on replacement transport) and also times out before reset resolves.
    //      When reset() confirms true, BOTH A and B MUST be released while C stays reserved!
    {
      let getCount = 0;
      let resetCalls = 0;
      let resolveReset = null;
      let resetStartedResolve = null;
      const resetStartedP = new Promise((r) => { resetStartedResolve = r; });
      const backing = new Map();
      const stalledReadGates = [];
      const store = {
        supportsAbortSignal: false,
        get(k) {
          getCount += 1;
          // Calls 1 (Read A), 2 (Read B), and 3 (Read C on replacement transport) each get their own release gate!
          if (getCount <= 3) return new Promise((resolve) => { stalledReadGates.push(resolve); });
          return Promise.resolve(backing.has(k) ? structuredClone(backing.get(k)) : null);
        },
        async set(k, v) { backing.set(k, structuredClone(v)); },
        async setIfNotExists(k, v) { if (backing.has(k)) return false; backing.set(k, structuredClone(v)); return true; },
        reset() {
          resetCalls += 1;
          if (resetCalls === 1) {
            resetStartedResolve();
            return new Promise((r) => { resolveReset = r; });
          }
          // Subsequent reset attempts (after Read D times out on gen=1) decline retirement so
          // Read D's slot stays reserved until Read D explicitly settles below.
          return Promise.resolve(false);
        },
      };
      const mw = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass42-reset-cov-secret-32-bytes!",
        protectedPaths: ["/api"],
        store,
        storeTimeoutMs: 40,
        maxPendingSharedReads: 3,
      });
      const mkUnknownSessReq = (sid) => ({
        method: "GET",
        url: "/api/data",
        socket: { remoteAddress: "127.0.0.1" },
        headers: {
          "user-agent": CHROME_UA,
          "sec-fetch-site": "same-origin",
          "sec-fetch-mode": "cors",
          "x-ps-session": sid,
          "x-ps-seq": "1",
          "x-ps-ts": String(Date.now()),
          "x-ps-nonce": "p42_cov_" + sid,
          "x-ps-canary": "a".repeat(32),
          "x-ps-proof": "b".repeat(64),
        },
      });
      // Start Read A first, then Read B 18ms later (both on gen=0 BEFORE reset begins!)
      const sidA = "1".repeat(32), sidB = "2".repeat(32), sidC = "3".repeat(32);
      const sidL1 = "4".repeat(32), sidL2 = "5".repeat(32), sidL3 = "6".repeat(32);
      const pA = runMw42(mw, mkUnknownSessReq(sidA));
      await new Promise((r) => setTimeout(r, 18));
      const pB = runMw42(mw, mkUnknownSessReq(sidB));
      // Wait for Read A to time out (~40ms) and kick off reset() while Read B is still in-flight!
      await wait42(resetStartedP, 1000, "reset did not start after Read A timeout");
      const rA = await wait42(pA, 500, "Read A did not time out");
      assert.equal(rA.status, 503);
      assert.equal(resetCalls, 1);

      // Start Read C WHILE reset() is still pending -> Pass-44 #10: gated until reset hands off, so Read C
      // NEVER hits store.get() on the old transport during reset and times out without reserving a slot!
      const pC = runMw42(mw, mkUnknownSessReq(sidC));
      // Now Read B (gen=0) times out while reset() is still pending -> joins pending reset!
      const rB = await wait42(pB, 500, "Read B did not time out");
      assert.equal(rB.status, 503);
      const rC = await wait42(pC, 500, "Read C did not time out while gated behind reset");
      assert.equal(rC.status, 503);
      assert.equal(getCount, 2, `Pass-44 #10: Read C arriving while reset() is pending MUST NOT start on old transport (getCount=${getCount})`);

      // Now confirm reset() -> MUST release BOTH A and B (gen=0 -> all 3 slots free!) and advance gen=1!
      resolveReset(true);
      await new Promise((r) => setTimeout(r, 10));

      // Start Read D on the replacement transport (gen=1) and let it stall/time out -> holds 1 of 3 slots!
      const sidD = "9".repeat(32);
      const rD = await wait42(runMw42(mw, mkUnknownSessReq(sidD)), 500, "Read D on replacement transport did not time out");
      assert.equal(rD.status, 503);
      assert.equal(getCount, 3, "Read D MUST start on replacement transport after reset() confirmed");

      // Verify 2 new concurrent reads CAN succeed (meaning BOTH A and B were released, leaving ONLY Read D occupying 1 of 3 slots!)
      let liveReads = 0;
      const liveRelease = [];
      store.get = () => {
        liveReads += 1;
        return new Promise((r) => liveRelease.push(() => r(null)));
      };
      const pLive1 = runMw42(mw, mkUnknownSessReq(sidL1));
      const pLive2 = runMw42(mw, mkUnknownSessReq(sidL2));
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(liveReads, 2, `Pass-42 #3: Confirming reset() MUST release both Read A and Read B (liveReads=${liveReads})`);
      // A 3rd concurrent read MUST saturate because Read D (gen=1, replacement transport) kept its 1 slot reserved!
      const rSat = await wait42(runMw42(mw, mkUnknownSessReq(sidL3)), 500, "3rd read did not saturate");
      assert.equal(rSat.status, 503);
      assert.equal(JSON.parse(rSat.body).error, "SHARED_STORE_READ_SATURATED", "Pass-42 #3: Replacement-transport Read D MUST remain reserved after gen=0 reset");
      // Pass-43 #1: Specifically settle Read D (index 2) while pLive1 and pLive2 remain pending, proving Read D (not A or B!) held the 3rd slot!
      assert.equal(stalledReadGates.length, 3);
      stalledReadGates[2](null);
      await new Promise((r) => setTimeout(r, 10));
      const sidL4 = "7".repeat(32), sidL5 = "8".repeat(32);
      const pLive3 = runMw42(mw, mkUnknownSessReq(sidL4));
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(liveReads, 3, `Pass-43 #1: Settling Read D while pLive1/pLive2 are pending MUST free exactly 1 slot (liveReads=${liveReads})`);
      const rSat4 = await wait42(runMw42(mw, mkUnknownSessReq(sidL5)), 500, "4th read did not saturate");
      assert.equal(rSat4.status, 503);
      assert.equal(JSON.parse(rSat4.body).error, "SHARED_STORE_READ_SATURATED", "Pass-43 #1: Exactly 1 additional read may enter after Read D settles");
      for (const fn of liveRelease) fn();
      await Promise.all([pLive1, pLive2, pLive3]);
    }

    // (#4) Atomic conflict (setIfNotExists returns false) caches bounded positive-existence result
    //      so repeated local replays skip redundant store calls while NEVER authorizing dispatch!
    {
      let nonceStoreCalls = 0;
      const store = {
        supportsAbortSignal: true,
        async get() { return null; },
        async set() {},
        async setIfNotExists(k) {
          if (String(k).startsWith("ps:nonce:")) {
            nonceStoreCalls += 1;
            return false; // Already claimed by another worker!
          }
          return true;
        },
      };
      const mw = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass42-conflict-cache-secret-32b!",
        protectedPaths: ["/api"],
        store,
      });
      const sess = mw.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const ts = String(Date.now());
      const nonce = "p42_conflict_001";
      const proof = mw.engine.signRequest({
        sessionKeyHex: sess.sessionKeyHex,
        method: "POST",
        pathWithQuery: "/api/order",
        body: '{"n":1}',
        seq: 1,
        ts,
        nonce,
        canary: sess.canary,
      });
      const mkReq = () => ({
        method: "POST",
        url: "/api/order",
        socket: { remoteAddress: "127.0.0.1" },
        headers: {
          "user-agent": CHROME_UA,
          "sec-fetch-site": "same-origin",
          "sec-fetch-mode": "cors",
          "content-type": "application/json",
          "x-ps-session": sess.sessionId,
          "x-ps-seq": "1",
          "x-ps-ts": ts,
          "x-ps-nonce": nonce,
          "x-ps-canary": sess.canary,
          "x-ps-proof": proof,
        },
        _body: true,
        body: { n: 1 },
        rawBody: Buffer.from('{"n":1}'),
      });
      // First replay hits store once -> returns false -> blocked (never dispatches!)
      const r1 = await wait42(runMw42(mw, mkReq()), 500, "conflict r1 hung");
      assert.equal(r1.dispatched, false);
      assert.equal(r1.status, 403);
      assert.equal(nonceStoreCalls, 1);

      // Next 4 replays MUST hit positive-existence cache -> ZERO additional store calls AND still blocked!
      for (let i = 0; i < 4; i++) {
        const ri = await wait42(runMw42(mw, mkReq()), 500, `conflict r${i + 2} hung`);
        assert.equal(ri.dispatched, false, "Pass-42 #4: Cached conflict MUST NEVER authorize dispatch");
        assert.equal(ri.status, 403);
      }
      assert.equal(nonceStoreCalls, 1, `Pass-42 #4: Cached atomic conflict MUST avoid redundant store calls (got ${nonceStoreCalls})`);
    }
  });

  await t.test("62.2 (#1 & #2) Aborting Fetch during WebCrypto digest/sign advances queue without mutating seq, and batched solvePow yields for abort/XHR deadlines", async () => {
    const buildVm42 = ({ stallDigest = false, stallSign = false, bootDifficulty = 0, onPowEntry = null } = {}) => {
      const eng = createProxySnareEngine({ secret: "pass42-bg-secret-32-bytes-ok!!!!", protectedPaths: ["/api"], mode: "strict" });
      const src = buildBrowserGuardScript({ mode: "strict", protectedPaths: ["/api"], allowDevTools: true, failClosedOnTamper: false });
      const origSubtle = crypto.webcrypto.subtle;
      let digestCalls = 0, signCalls = 0, hsCalls = 0, powEntryCalls = 0;
      let releaseDigest = null, onDigestStart = null;
      const digestStartedP = new Promise((r) => { onDigestStart = r; });
      let releaseSign = null, onSignStart = null;
      const signStartedP = new Promise((r) => { onSignStart = r; });
      const apiSeqs = [];
      const rawTe = new TextEncoder();
      class ProbedTextEncoder {
        encode(s) {
          if (typeof s === "string" && s.startsWith("PS_POW_V2|")) {
            powEntryCalls += 1;
            if (typeof onPowEntry === "function") onPowEntry();
          }
          return rawTe.encode(s);
        }
      }
      const customSubtle = {
        generateKey: (...a) => origSubtle.generateKey(...a),
        exportKey: (...a) => origSubtle.exportKey(...a),
        importKey: (...a) => origSubtle.importKey(...a),
        deriveBits: (...a) => origSubtle.deriveBits(...a),
        deriveKey: (...a) => origSubtle.deriveKey(...a),
        verify: (...a) => origSubtle.verify(...a),
        digest: (...a) => {
          digestCalls += 1;
          if (stallDigest && digestCalls === 1) {
            onDigestStart();
            return new Promise((res) => { releaseDigest = () => res(origSubtle.digest(...a)); });
          }
          return origSubtle.digest(...a);
        },
        sign: (...a) => {
          signCalls += 1;
          if (stallSign && signCalls === 1) {
            onSignStart();
            return new Promise((res) => { releaseSign = () => res(origSubtle.sign(...a)); });
          }
          return origSubtle.sign(...a);
        },
      };
      const ctx = vm.createContext({
        console: { log() {}, warn() {}, error() {}, debug() {} },
        setTimeout, clearTimeout, queueMicrotask,
        URL, URLSearchParams, Headers, Request, Response, Blob, FormData, ReadableStream, AbortController, DOMException, TextEncoder: ProbedTextEncoder, TextDecoder,
        crypto: { subtle: customSubtle, getRandomValues: (b) => crypto.randomFillSync(b) },
        location: { origin: "https://app.example", href: "https://app.example/home", pathname: "/home", protocol: "https:" },
        navigator: { userAgent: CHROME_UA, webdriver: false, languages: ["en-US"], platform: "Linux x86_64" },
        performance: { now: () => Date.now(), getEntriesByType: () => [] },
        Event, EventTarget,
        ProgressEvent: class ProgressEvent extends Event { constructor(ty, o = {}) { super(ty); Object.assign(this, o); } },
        XMLHttpRequest: class XMLHttpRequest extends EventTarget {
          constructor() { super(); this.readyState = 0; this.status = 0; this.timeout = 0; this.upload = new EventTarget(); }
          open() { this.readyState = 1; } setRequestHeader() {} abort() { this.readyState = 0; }
          getResponseHeader() { return null; } getAllResponseHeaders() { return ""; } send() {}
        },
        document: { readyState: "complete", baseURI: "https://app.example/home", documentElement: { children: [] }, head: { children: [] }, body: { children: [] }, addEventListener() {}, createElement: () => ({ style: {} }), querySelectorAll: () => [], scripts: [] },
        addEventListener() {}, removeEventListener() {},
        fetch: async (input, init) => {
          const u = typeof input === "string" ? input : input.url;
          if (u.endsWith("/__proxysnare/boot")) {
            const b = eng.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
            b.difficulty = bootDifficulty;
            return new Response(JSON.stringify(b), { status: 200, headers: { "content-type": "application/json" } });
          }
          if (u.endsWith("/__proxysnare/handshake")) {
            hsCalls += 1;
            const p = JSON.parse(String((init && init.body) || "{}"));
            const hsBind = crypto.createHash("sha256").update(`${p.guardHash || ""}|${p.cdpActive ? "1" : "0"}|${p.browserProof?.d || ""}`).digest("hex");
            return new Response(JSON.stringify(eng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: p.clientPubB64, bootToken: p.bootToken, hsBind })), { status: 200, headers: { "content-type": "application/json" } });
          }
          const h = new Headers(init && init.headers);
          apiSeqs.push(Number(h.get("X-PS-Seq")));
          return new Response("ok", { status: 200, headers: { "x-ps-next-canary": "c".repeat(32) } });
        },
      });
      ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
      vm.runInContext(src, ctx, { filename: "https://app.example/__proxysnare/guard.js" });
      return {
        ctx,
        apiSeqs,
        digestStartedP,
        signStartedP,
        getSignCalls: () => signCalls,
        getHsCalls: () => hsCalls,
        getPowEntryCalls: () => powEntryCalls,
        releaseDigest: () => releaseDigest && releaseDigest(),
        releaseSign: () => releaseSign && releaseSign(),
      };
    };

    // (#1a) Abort during WebCrypto digest rejects caller immediately, advances queued POST #2, never invokes sign for #1, and keeps seq=1!
    {
      const vmD = buildVm42({ stallDigest: true });
      const ac1 = new vmD.ctx.AbortController();
      const p1 = vmD.ctx.fetch("/api/post1", { method: "POST", body: "body-one", signal: ac1.signal });
      const p2 = vmD.ctx.fetch("/api/post2", { method: "POST", body: "body-two" });
      await wait42(vmD.digestStartedP, 1000, "digest did not start");
      ac1.abort(new Error("ABORT_IN_DIGEST"));
      await assert.rejects(() => wait42(p1, 500, "p1 hung waiting for digest"), /ABORT_IN_DIGEST/);
      const r2 = await wait42(p2, 1000, "queued p2 blocked behind aborted digest");
      assert.equal(r2.status, 200);
      assert.deepEqual(vmD.apiSeqs, [1], `Pass-42 #1: Queued request after digest-aborted POST MUST start at seq=1 (got ${JSON.stringify(vmD.apiSeqs)})`);
      assert.equal(vmD.getSignCalls(), 1, "Pass-42 #1: Abandoned digest MUST NOT proceed to HMAC sign");
      vmD.releaseDigest();
      await new Promise((r) => setTimeout(r, 15));
      assert.equal(vmD.getSignCalls(), 1, "Pass-42 #1: Settling abandoned digest later MUST NOT start HMAC sign");
    }

    // (#1b) Abort during WebCrypto HMAC sign rejects caller immediately, advances queued POST #2 at seq=1, and settling abandoned sign NEVER mutates seq!
    {
      const vmS = buildVm42({ stallSign: true });
      const ac1 = new vmS.ctx.AbortController();
      const p1 = vmS.ctx.fetch("/api/sign1", { method: "POST", body: "s1", signal: ac1.signal });
      const p2 = vmS.ctx.fetch("/api/sign2", { method: "POST", body: "s2" });
      await wait42(vmS.signStartedP, 1000, "sign did not start");
      ac1.abort(new Error("ABORT_IN_SIGN"));
      await assert.rejects(() => wait42(p1, 500, "p1 hung waiting for sign"), /ABORT_IN_SIGN/);
      const r2 = await wait42(p2, 1000, "queued p2 blocked behind aborted sign");
      assert.equal(r2.status, 200);
      assert.deepEqual(vmS.apiSeqs, [1], `Pass-42 #1: Queued request after sign-aborted POST MUST get seq=1 (got ${JSON.stringify(vmS.apiSeqs)})`);
      vmS.releaseSign();
      await new Promise((r) => setTimeout(r, 15));
      const r3 = await wait42(vmS.ctx.fetch("/api/sign3", { method: "POST", body: "s3" }), 1000, "p3 hung");
      assert.equal(r3.status, 200);
      assert.deepEqual(vmS.apiSeqs, [1, 2], `Pass-42 #1: Abandoned sign settling later MUST NOT mutate seq (got ${JSON.stringify(vmS.apiSeqs)})`);
    }

    // (#2 / Pass-43 #3) High-difficulty PoW yields between batches so an XHR timeout armed AFTER PoW entry fires promptly instead of freezing!
    {
      let powEnteredAt = 0;
      let sendAt = 0;
      let xtRef = null;
      const vmPow = buildVm42({
        bootDifficulty: 26,
        onPowEntry() {
          if (!powEnteredAt) {
            powEnteredAt = Date.now();
            // Arm the 25ms deadline ONLY once solvePow has actually started (after boot + keygen)
            if (xtRef) xtRef.timeout = Math.max(25, (powEnteredAt - sendAt) + 25);
          }
        },
      });
      const xt = new vmPow.ctx.XMLHttpRequest();
      xtRef = xt;
      const evs = [];
      for (const e of ["loadstart", "timeout", "error", "loadend"]) xt.addEventListener(e, () => evs.push(e));
      const done = new Promise((r) => xt.addEventListener("loadend", r, { once: true }));
      xt.open("GET", "/api/pow-tmo", true);
      sendAt = Date.now();
      xt.send();
      await wait42(done, 1500, "Pass-42 #2: XHR timeout starved by synchronous solvePow");
      assert.ok(vmPow.getPowEntryCalls() >= 1 && powEnteredAt > 0, "Pass-43 #3: PoW solver MUST have started before XHR deadline fired");
      const elapsedAfterPow = Date.now() - powEnteredAt;
      assert.deepEqual(evs, ["loadstart", "timeout", "loadend"], `Pass-42 #2: XHR deadline MUST fire cleanly during difficult PoW (got ${JSON.stringify(evs)})`);
      assert.ok(elapsedAfterPow < 800, `Pass-42 #2: Batched yielding solvePow MUST let XHR timeout fire promptly after PoW entry (elapsed=${elapsedAfterPow}ms)`);
      assert.equal(vmPow.getHsCalls(), 0, "Pass-42 #2: Cancelled PoW MUST NOT post /handshake");
    }
  });
});

test("63. Pass-43 audit regressions (strict singleWorkerStore === true, single-worker skipped-write burn timeout, XHR withCredentials send-state enforcement, redirected POST ordinary JSON 403 no-replay, cross-realm ReadableStream body bytes)", async (t) => {
  const wait43 = (p, ms, label) => new Promise((resolve, reject) => {
    const tid = setTimeout(() => reject(new Error(`Timeout after ${ms}ms: ${label}`)), ms);
    Promise.resolve(p).then((v) => { clearTimeout(tid); resolve(v); }, (e) => { clearTimeout(tid); reject(e); });
  });
  const runMw43 = (mw, req) => new Promise((resolve) => {
    let status = 200, body = "", dispatched = false, nextErr = null;
    const hdrs = new Map();
    const res = {
      statusCode: 200,
      headersSent: false,
      writableEnded: false,
      setHeader(k, v) { hdrs.set(String(k).toLowerCase(), v); },
      getHeader(k) { return hdrs.get(String(k).toLowerCase()); },
      writeHead(st, h) {
        status = st; this.statusCode = st; this.headersSent = true;
        if (h && typeof h === "object") for (const [k, v] of Object.entries(h)) hdrs.set(k.toLowerCase(), v);
      },
      end(chunk) {
        if (chunk !== undefined) body += Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk);
        this.writableEnded = true;
        resolve({ status, body, hdrs, dispatched, nextErr });
      },
    };
    mw(req, res, (err) => {
      if (err) nextErr = err;
      else dispatched = true;
      resolve({ status, body, hdrs, dispatched, nextErr });
    }).catch((err) => resolve({ status: 500, body: String(err), hdrs, dispatched, nextErr: err }));
  });

  await t.test("63.1 (#6, #7) Middleware requires exact singleWorkerStore === true and rejects skipped single-worker nonce burns with SHARED_NONCE_CLAIM_TIMEOUT", async () => {
    const getSetOnlyStore = {
      supportsAbortSignal: true,
      async get() { return null; },
      async set() {},
    };
    // (#7) String "false", number 1, or object MUST NOT enable singleWorkerStore!
    for (const bogus of ["false", "true", 1, {}]) {
      assert.throws(
        () => createProxySnareMiddleware({
          mode: "strict",
          secret: "pass43-single-worker-strict-32b!",
          protectedPaths: ["/api"],
          store: getSetOnlyStore,
          singleWorkerStore: bogus,
        }),
        /atomic|compareAndSet|setIfNotExists|singleWorkerStore/i,
        `Pass-43 #7 (CWE-362): singleWorkerStore=${JSON.stringify(bogus)} MUST NOT allow get/set-only store`
      );
    }
    // Control: explicit singleWorkerStore: true succeeds, and atomic store with omitted singleWorkerStore succeeds
    assert.doesNotThrow(() => createProxySnareMiddleware({
      mode: "strict",
      secret: "pass43-single-worker-strict-32b!",
      protectedPaths: ["/api"],
      store: getSetOnlyStore,
      singleWorkerStore: true,
    }));
    assert.doesNotThrow(() => createProxySnareMiddleware({
      mode: "strict",
      secret: "pass43-single-worker-strict-32b!",
      protectedPaths: ["/api"],
      store: { ...getSetOnlyStore, async setIfNotExists() { return true; } },
    }));

    // (#6) Single-worker nonce burn where get() resolves absent AFTER claimDeadlineMs (before timeout callback runs)
    //      MUST reject with 503 SHARED_NONCE_CLAIM_TIMEOUT instead of returning a policy 403 without a durable burn!
    let nonceSetCalls = 0;
    const origDateNow = Date.now;
    let fakeNowOffset = 0;
    Date.now = () => origDateNow.call(Date) + fakeNowOffset;
    try {
      const store = {
        supportsAbortSignal: true,
        async get(k) {
          if (String(k).startsWith("ps:nonce:")) {
            // Advance Date.now past claimDeadlineMs synchronously in microtask before the timer fires!
            await Promise.resolve();
            fakeNowOffset += 500;
            return null;
          }
          return null;
        },
        async set(k) {
          if (String(k).startsWith("ps:nonce:")) nonceSetCalls += 1;
        },
      };
      const mw = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass43-skip-burn-timeout-32bytes!",
        protectedPaths: ["/api"],
        store,
        singleWorkerStore: true,
        storeTimeoutMs: 50,
      });
      const sess = mw.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const ts = String(Date.now());
      const nonce = "p43_skip_burn_001";
      // Valid HMAC proof with wrong canary -> triggers blocked verdict WITH _nonceBurned = true!
      const badCanary = "f".repeat(32);
      const proof = mw.engine.signRequest({
        sessionKeyHex: sess.sessionKeyHex,
        method: "POST",
        pathWithQuery: "/api/order",
        body: '{"n":1}',
        seq: 1,
        ts,
        nonce,
        canary: badCanary,
      });
      const req = {
        method: "POST",
        url: "/api/order",
        socket: { remoteAddress: "127.0.0.1" },
        headers: {
          "user-agent": CHROME_UA,
          "sec-fetch-site": "same-origin",
          "sec-fetch-mode": "cors",
          "content-type": "application/json",
          "x-ps-session": sess.sessionId,
          "x-ps-seq": "1",
          "x-ps-ts": ts,
          "x-ps-nonce": nonce,
          "x-ps-canary": badCanary,
          "x-ps-proof": proof,
        },
        _body: true,
        body: { n: 1 },
        rawBody: Buffer.from('{"n":1}'),
      };
      const r = await wait43(runMw43(mw, req), 1000, "skipped burn hung");
      assert.equal(r.status, 503, `Pass-43 #6: Skipped single-worker nonce burn MUST return 503 retryable error, NOT policy 403 (got ${r.status} ${r.body})`);
      assert.equal(nonceSetCalls, 0, "Pass-43 #6: Skipped write MUST NOT invoke extStore.set");
      assert.equal(JSON.parse(r.body).error, "SHARED_NONCE_CLAIM_TIMEOUT");
    } finally {
      Date.now = origDateNow;
    }
  });

  await t.test("63.2 (#9, #10, #11) XHR withCredentials send-state enforcement, redirected POST ordinary JSON 403 no-replay, and cross-realm ReadableStream bytes", async () => {
    const eng = createProxySnareEngine({ secret: "pass43-bg-secret-32-bytes-ok!!!!", protectedPaths: ["/api"], mode: "strict" });
    const src = buildBrowserGuardScript({ mode: "strict", protectedPaths: ["/api"], allowDevTools: true, failClosedOnTamper: false });
    const innerXhrLog = [];
    const fetchLog = [];
    let step2Posts = 0;

    class ProtoXhr extends EventTarget {
      constructor() {
        super();
        this._rs = 0;
        this._wc = false;
        this._rt = "";
        this._tmo = 0;
        this.status = 0;
        this.statusText = "";
        this.responseURL = "";
        this.response = null;
        this.responseText = "";
        this.responseXML = null;
        this.upload = new EventTarget();
        this._hdrs = new Map();
        this._respHdrs = new Map();
      }
      get readyState() { return this._rs; }
      get withCredentials() { return this._wc; }
      set withCredentials(v) { this._wc = Boolean(v); }
      get responseType() { return this._rt; }
      set responseType(v) { this._rt = String(v || ""); }
      get timeout() { return this._tmo; }
      set timeout(v) { this._tmo = Number(v) || 0; }
      dispatchEvent(ev) {
        const h = this["on" + ev.type];
        if (typeof h === "function") h.call(this, ev);
        return super.dispatchEvent(ev);
      }
      open(m, u) { this._m = m; this._u = String(u); this._rs = 1; }
      setRequestHeader(k, v) { this._hdrs.set(String(k).toLowerCase(), String(v)); }
      overrideMimeType() {}
      getResponseHeader(k) { return this._respHdrs.get(String(k).toLowerCase()) ?? null; }
      getAllResponseHeaders() { return [...this._respHdrs.entries()].map(([k, v]) => `${k}: ${v}\r\n`).join(""); }
      abort() { this._aborted = true; this._rs = 0; }
      send(body) {
        const rec = { method: this._m, url: this._u, withCredentials: this._wc, body, headers: new Map(this._hdrs) };
        innerXhrLog.push(rec);
        if (this._u.includes("/public/pass")) {
          queueMicrotask(() => {
            if (this._aborted) return;
            this.status = 200; this.responseURL = this._u; this.responseText = "pub-ok"; this.response = "pub-ok";
            this._rs = 4; this.dispatchEvent(new Event("readystatechange"));
            this.dispatchEvent(new ctx.ProgressEvent("load")); this.dispatchEvent(new ctx.ProgressEvent("loadend"));
          });
          return;
        }
        if (this._u.includes("/api/redir-app-403")) {
          step2Posts += 1;
          queueMicrotask(() => {
            if (this._aborted) return;
            // Simulates 307 redirect to protected /api/step2 where the APPLICATION (not ProxySnare!) returns JSON 403!
            this.status = 403;
            this.statusText = "Forbidden";
            this.responseURL = "https://app.example/api/step2";
            this._respHdrs.set("content-type", "application/json");
            this._rs = 2;
            this.dispatchEvent(new Event("readystatechange"));
            if (this._aborted) return;
            this.responseText = JSON.stringify({ ok: false, error: "APP_FORBIDDEN" });
            this.response = this.responseText;
            this._rs = 4;
            this.dispatchEvent(new Event("readystatechange"));
            this.dispatchEvent(new ctx.ProgressEvent("load"));
            this.dispatchEvent(new ctx.ProgressEvent("loadend"));
          });
          return;
        }
        if (this._u.includes("/api/redir-ps-403")) {
          queueMicrotask(() => {
            if (this._aborted) return;
            this.status = 403;
            this.statusText = "Forbidden";
            this.responseURL = "https://app.example/api/step2-ps";
            this._respHdrs.set("content-type", "application/json");
            this._respHdrs.set("x-ps-denied", "1");
            this._rs = 2;
            this.dispatchEvent(new Event("readystatechange"));
            if (this._aborted) return;
            this.responseText = JSON.stringify({ ok: false, error: "REPEATER_OR_PROXY_BLOCKED" });
            this.response = this.responseText;
            this._rs = 4;
            this.dispatchEvent(new Event("readystatechange"));
            this.dispatchEvent(new ctx.ProgressEvent("load"));
            this.dispatchEvent(new ctx.ProgressEvent("loadend"));
          });
          return;
        }
        queueMicrotask(() => {
          if (this._aborted) return;
          this.status = 200; this.statusText = "OK"; this.responseURL = this._u;
          this._respHdrs.set("x-ps-next-canary", "c".repeat(32));
          this._rs = 2; this.dispatchEvent(new Event("readystatechange"));
          if (this._aborted) return;
          this.responseText = "ok"; this.response = "ok";
          this._rs = 4; this.dispatchEvent(new Event("readystatechange"));
          this.dispatchEvent(new ctx.ProgressEvent("load")); this.dispatchEvent(new ctx.ProgressEvent("loadend"));
        });
      }
    }

    class ParentReadableStream extends ReadableStream {}
    const ctx = vm.createContext({
      console: { log() {}, warn() {}, error() {}, debug() {} },
      setTimeout, clearTimeout, queueMicrotask,
      URL, URLSearchParams, Headers, Request, Response, Blob, FormData, ReadableStream: ParentReadableStream, AbortController, DOMException, TextEncoder, TextDecoder,
      crypto: { subtle: crypto.webcrypto.subtle, getRandomValues: (b) => crypto.randomFillSync(b) },
      location: { origin: "https://app.example", href: "https://app.example/home", pathname: "/home", protocol: "https:" },
      navigator: { userAgent: CHROME_UA, webdriver: false, languages: ["en-US"], platform: "Linux x86_64" },
      performance: { now: () => Date.now(), getEntriesByType: () => [] },
      Event, EventTarget,
      ProgressEvent: class ProgressEvent extends Event { constructor(ty, o = {}) { super(ty); Object.assign(this, o); } },
      XMLHttpRequest: ProtoXhr,
      document: { readyState: "complete", baseURI: "https://app.example/home", documentElement: { children: [] }, head: { children: [] }, body: { children: [] }, addEventListener() {}, createElement: () => ({ style: {} }), querySelectorAll: () => [], scripts: [] },
      addEventListener() {}, removeEventListener() {},
      fetch: async (input, init) => {
        const u = typeof input === "string" ? input : input.url;
        if (u.endsWith("/__proxysnare/boot")) {
          const b = eng.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
          b.difficulty = 0;
          return new Response(JSON.stringify(b), { status: 200, headers: { "content-type": "application/json" } });
        }
        if (u.endsWith("/__proxysnare/handshake")) {
          const p = JSON.parse(String((init && init.body) || "{}"));
          const hsBind = crypto.createHash("sha256").update(`${p.guardHash || ""}|${p.cdpActive ? "1" : "0"}|${p.browserProof?.d || ""}`).digest("hex");
          return new Response(JSON.stringify(eng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: p.clientPubB64, bootToken: p.bootToken, hsBind })), { status: 200, headers: { "content-type": "application/json" } });
        }
        const rawBody = init && init.body ? Buffer.from(init.body).toString("utf8") : "";
        fetchLog.push({ url: u, method: init && init.method, body: rawBody });
        return new Response("ok", { status: 200, headers: { "x-ps-next-canary": "d".repeat(32) } });
      },
    });
    ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
    vm.runInContext(src, ctx, { filename: "https://app.example/__proxysnare/guard.js" });

    // (#9) Protected XHR rejects withCredentials mutation immediately after send() with InvalidStateError and preserves pre-send value;
    //      unprotected pass-through XHR retains native behavior!
    {
      const x = new ctx.XMLHttpRequest();
      const done = new Promise((r) => x.addEventListener("loadend", r, { once: true }));
      x.open("GET", "/api/wc-test", true);
      x.withCredentials = false;
      x.send();
      assert.throws(
        () => { x.withCredentials = true; },
        (err) => err && err.name === "InvalidStateError",
        "Pass-43 #9: Setting withCredentials immediately after protected send() MUST throw InvalidStateError"
      );
      assert.equal(x.withCredentials, false);
      await wait43(done, 1000, "wc-test XHR hung");
      const sentRec = innerXhrLog.find((r) => r.url.includes("/api/wc-test"));
      assert.ok(sentRec);
      assert.equal(sentRec.withCredentials, false, "Pass-43 #9: Inner XHR MUST receive pre-send withCredentials value");

      // After abort() -> UNSENT, setting withCredentials works again!
      x.abort();
      assert.doesNotThrow(() => { x.withCredentials = true; }, "Pass-43 #9: Setting withCredentials after abort() (UNSENT) MUST succeed");
      assert.equal(x.withCredentials, true);

      // Unprotected pass-through XHR keeps native behavior
      const xPub = new ctx.XMLHttpRequest();
      const donePub = new Promise((r) => xPub.addEventListener("loadend", r, { once: true }));
      xPub.open("GET", "/public/pass", true);
      xPub.withCredentials = true;
      xPub.send();
      await wait43(donePub, 1000, "public XHR hung");
      assert.equal(xPub.status, 200);
    }

    // (#10) Redirected protected POST receiving an ordinary application JSON 403 MUST NOT replay the POST!
    {
      const xApp = new ctx.XMLHttpRequest();
      const doneApp = new Promise((r) => xApp.addEventListener("loadend", r, { once: true }));
      xApp.open("POST", "/api/redir-app-403", true);
      xApp.send('{"amount":100}');
      await wait43(doneApp, 1000, "redir-app-403 XHR hung");
      assert.equal(xApp.status, 403, "Pass-43 #10: Ordinary app JSON 403 MUST be delivered to caller");
      assert.equal(JSON.parse(xApp.responseText).error, "APP_FORBIDDEN");
      assert.equal(step2Posts, 1, `Pass-43 #10: Redirected POST receiving ordinary app JSON 403 MUST NOT replay (step2Posts=${step2Posts})`);
      assert.equal(innerXhrLog.filter((r) => r.url.includes("/api/step2")).length, 0, "Pass-43 #10: MUST NOT issue a second POST to /api/step2");

      // Control: Explicit ProxySnare 403 (X-PS-Denied: 1) DOES retry once to /api/step2-ps!
      const xPs = new ctx.XMLHttpRequest();
      const donePs = new Promise((r) => xPs.addEventListener("loadend", r, { once: true }));
      xPs.open("POST", "/api/redir-ps-403", true);
      xPs.send('{"amount":50}');
      await wait43(donePs, 1000, "redir-ps-403 XHR hung");
      assert.equal(xPs.status, 200, "Pass-43 #10 control: Explicit ProxySnare 403 MUST retry once and succeed");
      const psRetryEntries = innerXhrLog.filter((r) => r.url.includes("/api/step2-ps"));
      assert.equal(psRetryEntries.length, 1);
      assert.equal(psRetryEntries[0].method, "POST", `Pass-44 #8: Redirected POST retry MUST preserve method POST (got ${psRetryEntries[0].method})`);
      assert.equal(
        Buffer.from(psRetryEntries[0].body || "").toString("utf8"),
        '{"amount":50}',
        `Pass-44 #8: Redirected POST retry MUST preserve original body bytes (got ${psRetryEntries[0].body})`
      );
    }

    // (#11) Cross-realm ReadableStream (fails parent `instanceof ReadableStream`!) preserves actual bytes AND chunk validation + cancellation!
    {
      const foreignStream = new ReadableStream({
        start(ctrl) {
          ctrl.enqueue(new Uint8Array([104, 101, 108, 108, 111, 45, 105, 102, 114, 97, 109, 101]));
          ctrl.close();
        },
      });
      assert.equal(foreignStream instanceof ctx.ReadableStream, false, "Pass-43 #11 setup: Foreign stream MUST fail parent instanceof check");
      const rStream = await wait43(
        ctx.fetch("/api/foreign-stream", { method: "POST", body: foreignStream, duplex: "half" }),
        1000,
        "foreign-stream fetch hung"
      );
      assert.equal(rStream.status, 200);
      const sent = fetchLog.find((f) => f.url.includes("/api/foreign-stream"));
      assert.ok(sent);
      assert.equal(sent.body, "hello-iframe", `Pass-43 #11: Cross-realm ReadableStream MUST preserve actual bytes instead of '[object ReadableStream]' (got ${JSON.stringify(sent.body)})`);

      // Non-Uint8Array chunk in cross-realm ReadableStream MUST still fail validation and cancel stream!
      let badCancelled = false;
      const foreignBadStream = new ReadableStream({
        start(ctrl) { ctrl.enqueue("not-bytes"); },
        cancel() { badCancelled = true; },
      });
      assert.equal(foreignBadStream instanceof ctx.ReadableStream, false);
      await assert.rejects(
        () => ctx.fetch("/api/foreign-bad-stream", { method: "POST", body: foreignBadStream, duplex: "half" }),
        (err) => err && err.name === "TypeError",
        "Pass-43 #11: Cross-realm ReadableStream with non-Uint8Array chunk MUST reject with TypeError"
      );
      assert.equal(badCancelled, true, "Pass-43 #11: Rejected cross-realm ReadableStream MUST be cancelled");
    }
  });
});

test("64. Pass-44 audit regressions (XHR omitted vs explicit undefined async flag, deferred ordinary JSON 403 HEADERS_RECEIVED before DONE + abort, single-read fetch RequestInit.signal getter, persistent XHR overrideMimeType across open() calls, reset gating before transport handoff, and trackHeadWrite maxPendingHeadRepairs enforcement on follow-up writes)", async (t) => {
  const wait44 = (p, ms, msg) => new Promise((res, rej) => {
    const tm = setTimeout(() => rej(new Error(msg)), ms);
    Promise.resolve(p).then((v) => { clearTimeout(tm); res(v); }, (e) => { clearTimeout(tm); rej(e); });
  });

  await t.test("64.1 (#1, #2, #3, #4) Browser guard XHR async/undefined, deferred 403 HEADERS_RECEIVED + abort, single-read fetch signal getter, and persistent overrideMimeType", async () => {
    const eng = createProxySnareEngine({ secret: "pass44-bg-secret-32-bytes-ok!!!!", protectedPaths: ["/api"], mode: "strict" });
    const src = buildBrowserGuardScript({ mode: "strict", protectedPaths: ["/api"], allowDevTools: true, failClosedOnTamper: false });
    const innerLog = [];
    const fetchLog = [];
    let holdBoot = null;
    class MockXhr44 extends EventTarget {
      constructor() {
        super();
        this._rs = 0; this.status = 0; this.statusText = ""; this.responseURL = "";
        this.responseText = ""; this.response = ""; this.responseType = "";
        this._tmo = 0; this._wc = false; this._hdrs = new Map(); this._respHdrs = new Map();
        this._ovMime = ""; this._async = true; this._aborted = false; this.upload = new EventTarget();
      }
      get readyState() { return this._rs; }
      get withCredentials() { return this._wc; }
      set withCredentials(v) { this._wc = Boolean(v); }
      get timeout() { return this._tmo; }
      set timeout(v) { this._tmo = Number(v) || 0; }
      dispatchEvent(ev) {
        const h = this["on" + ev.type];
        if (typeof h === "function") h.call(this, ev);
        return super.dispatchEvent(ev);
      }
      open(m, u, asyncArg) {
        this._m = m; this._u = String(u);
        this._async = arguments.length < 3 ? true : Boolean(asyncArg);
        this._rs = 1;
      }
      setRequestHeader(k, v) { this._hdrs.set(String(k).toLowerCase(), String(v)); }
      overrideMimeType(m) { this._ovMime = String(m); }
      getResponseHeader(k) { return this._respHdrs.get(String(k).toLowerCase()) ?? null; }
      getAllResponseHeaders() { return [...this._respHdrs.entries()].map(([k, v]) => `${k}: ${v}\r\n`).join(""); }
      abort() { this._aborted = true; this._rs = 0; }
      send(body) {
        const rec = { method: this._m, url: this._u, async: this._async, overrideMime: this._ovMime, body, headers: new Map(this._hdrs) };
        innerLog.push(rec);
        if (!this._async) {
          // Synchronous XHR completes immediately before send() returns!
          this.status = 200; this.statusText = "OK"; this.responseURL = this._u;
          this.responseText = "sync-native-ok"; this.response = "sync-native-ok";
          this._rs = 4;
          return;
        }
        if (this._u.includes("/api/defer-app-403")) {
          queueMicrotask(() => {
            if (this._aborted) return;
            this.status = 403; this.statusText = "Forbidden";
            this.responseURL = "https://app.example/api/app-step2";
            this._respHdrs.set("content-type", "application/json");
            this._respHdrs.set("x-app-reason", "quota-exceeded");
            this._rs = 2; this.dispatchEvent(new Event("readystatechange"));
            if (this._aborted) return;
            this.responseText = JSON.stringify({ ok: false, error: "QUOTA_EXCEEDED" });
            this.response = this.responseText;
            this._rs = 4; this.dispatchEvent(new Event("readystatechange"));
            this.dispatchEvent(new ctx.ProgressEvent("load")); this.dispatchEvent(new ctx.ProgressEvent("loadend"));
          });
          return;
        }
        queueMicrotask(() => {
          if (this._aborted) return;
          this.status = 200; this.statusText = "OK"; this.responseURL = this._u;
          this._respHdrs.set("x-ps-next-canary", "e".repeat(32));
          this._rs = 2; this.dispatchEvent(new Event("readystatechange"));
          if (this._aborted) return;
          this.responseText = "<ok/>"; this.response = "<ok/>";
          this._rs = 4; this.dispatchEvent(new Event("readystatechange"));
          this.dispatchEvent(new ctx.ProgressEvent("load")); this.dispatchEvent(new ctx.ProgressEvent("loadend"));
        });
      }
    }
    const ctx = vm.createContext({
      console: { log() {}, warn() {}, error() {}, debug() {} },
      setTimeout, clearTimeout, queueMicrotask,
      URL, URLSearchParams, Headers, Request, Response, Blob, FormData, ReadableStream, AbortController, DOMException, TextEncoder, TextDecoder,
      crypto: { subtle: crypto.webcrypto.subtle, getRandomValues: (b) => crypto.randomFillSync(b) },
      location: { origin: "https://app.example", href: "https://app.example/home", pathname: "/home", protocol: "https:" },
      navigator: { userAgent: CHROME_UA, webdriver: false, languages: ["en-US"], platform: "Linux x86_64" },
      performance: { now: () => Date.now(), getEntriesByType: () => [] },
      Event, EventTarget,
      ProgressEvent: class ProgressEvent extends Event { constructor(ty, o = {}) { super(ty); Object.assign(this, o); } },
      XMLHttpRequest: MockXhr44,
      document: { readyState: "complete", baseURI: "https://app.example/home", documentElement: { children: [] }, head: { children: [] }, body: { children: [] }, addEventListener() {}, createElement: () => ({ style: {} }), querySelectorAll: () => [], scripts: [] },
      addEventListener() {}, removeEventListener() {},
      fetch: async (input, init) => {
        const u = typeof input === "string" ? input : input.url;
        if (u.endsWith("/__proxysnare/boot")) {
          if (holdBoot) await holdBoot;
          const b = eng.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
          b.difficulty = 0;
          return new Response(JSON.stringify(b), { status: 200, headers: { "content-type": "application/json" } });
        }
        if (u.endsWith("/__proxysnare/handshake")) {
          const p = JSON.parse(String((init && init.body) || "{}"));
          const hsBind = crypto.createHash("sha256").update(`${p.guardHash || ""}|${p.cdpActive ? "1" : "0"}|${p.browserProof?.d || ""}`).digest("hex");
          return new Response(JSON.stringify(eng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: p.clientPubB64, bootToken: p.bootToken, hsBind })), { status: 200, headers: { "content-type": "application/json" } });
        }
        fetchLog.push({ url: u, signal: init && "signal" in init ? init.signal : undefined, hasSignalProp: Boolean(init && "signal" in init) });
        return new Response("ok", { status: 200, headers: { "x-ps-next-canary": "f".repeat(32) } });
      },
    });
    ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
    vm.runInContext(src, ctx, { filename: "https://app.example/__proxysnare/guard.js" });

    // (#3) Read fetch RequestInit.signal ONCE: getter returning acA then acB cancels queued request when acA aborts!
    {
      let releaseBoot;
      holdBoot = new Promise((r) => { releaseBoot = r; });
      const acA = new AbortController();
      const acB = new AbortController();
      let sigReads = 0;
      const pAbort = ctx.fetch("/api/sig-getter-abort", {
        get signal() {
          sigReads += 1;
          return sigReads === 1 ? acA.signal : acB.signal;
        },
      });
      assert.equal(sigReads, 1, `Pass-44 #3: RequestInit.signal getter MUST be read once at fetch entry (got ${sigReads})`);
      acA.abort(new DOMException("cancel-A", "AbortError"));
      await assert.rejects(() => wait44(pAbort, 1000, "fetch did not abort on signal A"), (e) => e && e.name === "AbortError");
      holdBoot = null;
      releaseBoot();

      // Non-aborted getter passes signal A (not B) to native fetch and still reads getter only once
      const acA2 = new AbortController();
      const acB2 = new AbortController();
      let sigReads2 = 0;
      const rOkSig = await wait44(ctx.fetch("/api/sig-getter-ok", {
        get signal() {
          sigReads2 += 1;
          return sigReads2 === 1 ? acA2.signal : acB2.signal;
        },
      }), 1000, "sig-getter-ok hung");
      assert.equal(rOkSig.status, 200);
      assert.equal(sigReads2, 1, `Pass-44 #3: RequestInit.signal getter MUST be evaluated once across full fetch (got ${sigReads2})`);
      const sigOkRec = fetchLog.find((f) => f.url.includes("/api/sig-getter-ok"));
      assert.equal(sigOkRec.signal, acA2.signal, "Pass-44 #3: Native fetch MUST receive first-read signal A");

      // Explicit signal: null overrides input.signal; explicit signal: undefined inherits input.signal
      const acReq = new AbortController();
      await wait44(ctx.fetch(new Request("https://app.example/api/sig-null", { signal: acReq.signal }), { signal: null }), 1000, "sig-null hung");
      const sigNullRec = fetchLog.find((f) => f.url.includes("/api/sig-null"));
      assert.equal(sigNullRec.signal, null, "Pass-44 #3: Explicit signal:null MUST override input.signal");

      const reqUndef = new Request("https://app.example/api/sig-undef", { signal: acReq.signal });
      await wait44(ctx.fetch(reqUndef, { signal: undefined }), 1000, "sig-undef hung");
      const sigUndefRec = fetchLog.find((f) => f.url.includes("/api/sig-undef"));
      assert.equal(sigUndefRec.signal, reqUndef.signal, "Pass-44 #3: Explicit signal:undefined MUST inherit input.signal");
    }

    // (#1) XHR open("GET", "/api/sync-undef", undefined) MUST take sync native path (matching native XHR), while omitted 3rd arg takes async protected path!
    {
      const xSync = new ctx.XMLHttpRequest();
      xSync.open("GET", "/api/sync-undef", undefined);
      xSync.send();
      assert.equal(xSync.readyState, 4, "Pass-44 #1: Explicit undefined async flag MUST complete synchronously before send() returns");
      assert.equal(xSync.responseText, "sync-native-ok");

      const xAsync = new ctx.XMLHttpRequest();
      const doneAsync = new Promise((r) => xAsync.addEventListener("loadend", r, { once: true }));
      xAsync.open("GET", "/api/async-omitted");
      xAsync.send();
      await wait44(doneAsync, 1000, "omitted async XHR hung");
      assert.equal(xAsync.status, 200);
      const asyncRec = innerLog.find((r) => r.url.includes("/api/async-omitted"));
      assert.ok(asyncRec && asyncRec.async === true && asyncRec.headers.get("x-ps-proof"), "Pass-44 #1: Omitted async arg MUST run protected async inner XHR");
    }

    // (#2) Deferred ordinary JSON 403 publishes HEADERS_RECEIVED (readyState 2 + headers!) before DONE, AND aborting at HEADERS_RECEIVED suppresses DONE!
    {
      const states = [];
      let headerAtRs2 = null;
      const xDef = new ctx.XMLHttpRequest();
      const doneDef = new Promise((r) => xDef.addEventListener("loadend", r, { once: true }));
      xDef.onreadystatechange = () => {
        states.push(xDef.readyState);
        if (xDef.readyState === 2) headerAtRs2 = xDef.getResponseHeader("x-app-reason");
      };
      xDef.open("POST", "/api/defer-app-403", true);
      xDef.send("{}");
      await wait44(doneDef, 1000, "defer-app-403 hung");
      assert.ok(states.includes(2), `Pass-44 #2: Deferred ordinary 403 MUST publish HEADERS_RECEIVED (got states=${JSON.stringify(states)})`);
      assert.ok(states.indexOf(2) < states.indexOf(4), `Pass-44 #2: HEADERS_RECEIVED MUST precede DONE (got states=${JSON.stringify(states)})`);
      assert.equal(headerAtRs2, "quota-exceeded", "Pass-44 #2: Response headers MUST be readable at deferred HEADERS_RECEIVED");

      // Aborting inside deferred HEADERS_RECEIVED MUST stop DONE/load from firing!
      const abEvents = [];
      const xDefAb = new ctx.XMLHttpRequest();
      const doneDefAb = new Promise((r) => xDefAb.addEventListener("loadend", () => { abEvents.push("loadend"); r(); }, { once: true }));
      xDefAb.addEventListener("load", () => abEvents.push("load"));
      xDefAb.addEventListener("abort", () => abEvents.push("abort"));
      xDefAb.onreadystatechange = () => {
        if (xDefAb.readyState === 2) xDefAb.abort();
      };
      xDefAb.open("POST", "/api/defer-app-403", true);
      xDefAb.send("{}");
      await wait44(doneDefAb, 1000, "defer-app-403 abort hung");
      assert.equal(abEvents.includes("load"), false, `Pass-44 #2: Aborting at deferred HEADERS_RECEIVED MUST NOT fire load (got ${JSON.stringify(abEvents)})`);
      assert.equal(abEvents.includes("abort"), true, `Pass-44 #2: Aborting at deferred HEADERS_RECEIVED MUST fire abort (got ${JSON.stringify(abEvents)})`);
    }

    // (#4) overrideMimeType() set BEFORE open() MUST persist across multiple open() calls and apply to every inner XHR attempt!
    {
      const xMime = new ctx.XMLHttpRequest();
      xMime.overrideMimeType("application/xml");
      const doneM1 = new Promise((r) => xMime.addEventListener("loadend", r, { once: true }));
      xMime.open("GET", "/api/mime-first", true);
      xMime.send();
      await wait44(doneM1, 1000, "mime-first hung");
      const recM1 = innerLog.find((r) => r.url.includes("/api/mime-first"));
      assert.equal(recM1 && recM1.overrideMime, "application/xml", "Pass-44 #4: Pre-open overrideMimeType MUST apply to first inner XHR");

      const doneM2 = new Promise((r) => xMime.addEventListener("loadend", r, { once: true }));
      xMime.open("GET", "/api/mime-second", true);
      xMime.send();
      await wait44(doneM2, 1000, "mime-second hung");
      const recM2 = innerLog.find((r) => r.url.includes("/api/mime-second"));
      assert.equal(recM2 && recM2.overrideMime, "application/xml", "Pass-44 #4: overrideMimeType MUST survive subsequent open() calls");
    }
  });

  await t.test("64.2 (#10, #11) Middleware gates new store ops until reset() hands off transport and enforces maxPendingHeadRepairs in trackHeadWrite on follow-up writes", async () => {
    const runMw44 = (mw, reqObj) => new Promise((resolve, reject) => {
      let status = 200, body = "", ended = false, nextCalled = false, settled = false;
      const hdrs = {};
      const finish = (val) => { if (!settled) { settled = true; resolve(val); } };
      const fail = (err) => { if (!settled) { settled = true; reject(err); } };
      const res = {
        setHeader(k, v) { hdrs[k.toLowerCase()] = v; },
        getHeader(k) { return hdrs[k.toLowerCase()]; },
        writeHead(s, h = {}) { status = s; for (const [k, v] of Object.entries(h)) hdrs[k.toLowerCase()] = v; },
        end(b = "") { ended = true; body = String(b || ""); finish({ status, body, hdrs, dispatched: false, nextErr: null, ended }); },
      };
      Promise.resolve(mw(reqObj, res, (err) => {
        nextCalled = true;
        if (!ended) finish({ status, body, hdrs, dispatched: !err, nextErr: err || null, ended });
      })).then(() => {
        if (!nextCalled && !ended) {
          fail(new Error("Pass-46 #5: Middleware returned without calling next() or ending the response"));
        }
      }, (err) => finish({ status: 500, body: "", hdrs, dispatched: false, nextErr: err, ended }));
    });

    // (#10) A read arriving while reset() is pending waits for reset() handoff and runs on the replacement transport (not old transport!)
    {
      let transportEpoch = 0;
      const seenEpochs = [];
      let resolveReset = null;
      let resetStartedResolve = null;
      const resetStartedP = new Promise((r) => { resetStartedResolve = r; });
      let firstGet = true;
      const store = {
        supportsAbortSignal: false,
        get() {
          const ep = transportEpoch;
          seenEpochs.push(ep);
          if (firstGet) {
            firstGet = false;
            return new Promise(() => {}); // Stalls on epoch 0
          }
          return Promise.resolve(null);
        },
        async set() {},
        async setIfNotExists() { return true; },
        reset() {
          resetStartedResolve();
          return new Promise((r) => {
            resolveReset = () => {
              transportEpoch += 1; // Transport hands off asynchronously right before reset resolves!
              r(true);
            };
          });
        },
      };
      const mw = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass44-reset-gate-secret-32byte!",
        protectedPaths: ["/api"],
        store,
        storeTimeoutMs: 60,
        maxPendingSharedReads: 2,
      });
      const mkReq = (sid) => ({
        method: "GET", url: "/api/data", socket: { remoteAddress: "127.0.0.1" },
        headers: {
          "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
          "x-ps-session": sid, "x-ps-seq": "1", "x-ps-ts": String(Date.now()),
          "x-ps-nonce": "p44_rg_" + sid, "x-ps-canary": "a".repeat(32), "x-ps-proof": "b".repeat(64),
        },
      });
      const p1 = runMw44(mw, mkReq("1".repeat(32)));
      await wait44(resetStartedP, 1000, "reset did not start");
      const r1 = await wait44(p1, 1000, "stalled read 1 did not time out");
      assert.equal(r1.status, 503);
      // Start read 2 WHILE reset() is still pending (transportEpoch is still 0!)
      const p2 = runMw44(mw, mkReq("2".repeat(32)));
      await new Promise((r) => setTimeout(r, 15));
      assert.deepEqual(seenEpochs, [0], `Pass-44 #10: Read 2 MUST stay gated while reset() is pending (seenEpochs=${JSON.stringify(seenEpochs)})`);
      // Complete reset() before Read 2's 60ms timeout -> Read 2 runs on replacement transport (epoch 1)!
      resolveReset();
      const r2 = await wait44(p2, 1000, "gated read 2 did not finish after reset handoff");
      assert.equal(r2.status, 403); // Unknown session lookup succeeded on epoch 1!
      assert.deepEqual(seenEpochs, [0, 1], `Pass-44 #10: Gated read 2 MUST execute only after transport handoff (seenEpochs=${JSON.stringify(seenEpochs)})`);
    }

    // (#11 + Pass-45 #5) With maxPendingHeadRepairs=2, a follow-up checkpoint write after a journal read MUST NOT exceed 2 concurrent head writes!
    // Use a controlled Date.now clock so S2's journal read stays strictly alive until the follow-up write decision,
    // and include a control releasing slot 1 before the read returns to prove S2 checkpoints sequence 2 when a slot is free.
    {
      const realDateNow = Date.now;
      let fakeNow = realDateNow();
      Date.now = () => fakeNow;
      try {
        const runFollowUpScenario = async ({ freeSlotBeforeReadRelease }) => {
          const map = new Map();
          let activeHeadSets = 0;
          let peakHeadSets = 0;
          let setCallIdx = 0;
          let holdSecondEdgePrefix = null;
          let capturedSecondEdgeKey = null;
          let releaseSecondEdgeRead = null;
          let enteredSecondEdgeReadResolve = null;
          const enteredSecondEdgeReadP = new Promise((r) => { enteredSecondEdgeReadResolve = r; });
          const stalledSetReleases = [];
          let thirdSetStartedResolve = null;
          const thirdSetStartedP = new Promise((r) => { thirdSetStartedResolve = r; });
          const store = {
            supportsAbortSignal: false,
            async get(k) {
              if (holdSecondEdgePrefix && k.startsWith(holdSecondEdgePrefix)) {
                holdSecondEdgePrefix = null;
                capturedSecondEdgeKey = k;
                enteredSecondEdgeReadResolve();
                await new Promise((r) => { releaseSecondEdgeRead = r; });
                const newerEdge = { sessionId: s2.sess.sessionId, lastSeq: 2, canary: "9".repeat(32), exp: fakeNow + 60_000, journalSteps: 2 };
                map.set(k, structuredClone(newerEdge));
                return newerEdge;
              }
              return map.has(k) ? structuredClone(map.get(k)) : null;
            },
            set(k, v) {
              if (k.startsWith("ps:sess:") && !k.includes(":next:")) {
                setCallIdx += 1;
                activeHeadSets += 1;
                if (activeHeadSets > peakHeadSets) peakHeadSets = activeHeadSets;
                if (setCallIdx === 4 || setCallIdx === 6) {
                  if (setCallIdx === 6 && thirdSetStartedResolve) thirdSetStartedResolve();
                  return new Promise((resolve) => {
                    stalledSetReleases.push(() => {
                      activeHeadSets -= 1;
                      map.set(k, structuredClone(v));
                      resolve();
                    });
                  });
                }
                activeHeadSets -= 1;
              }
              map.set(k, structuredClone(v));
              return Promise.resolve();
            },
            async setIfNotExists(k, v) {
              if (map.has(k)) return false;
              map.set(k, structuredClone(v));
              return true;
            },
            async reset() { return false; },
          };
          const mw = createProxySnareMiddleware({
            mode: "strict",
            secret: "pass44-head-cap-secret-32-bytes!",
            protectedPaths: ["/api"],
            store,
            storeTimeoutMs: 60,
            maxPendingHeadRepairs: 2,
          });
          const mkSigned = (sess, seq, canary, nonce) => {
            const ts = String(fakeNow);
            const proof = mw.engine.signRequest({
              sessionKeyHex: sess.sessionKeyHex,
              method: "GET",
              pathWithQuery: "/api/ok",
              body: "",
              seq,
              ts,
              nonce,
              canary,
            });
            return {
              method: "GET", url: "/api/ok", socket: { remoteAddress: "127.0.0.1" },
              headers: {
                "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
                "x-ps-session": sess.sessionId, "x-ps-seq": String(seq), "x-ps-ts": ts,
                "x-ps-nonce": nonce, "x-ps-canary": canary, "x-ps-proof": proof,
              },
            };
          };
          const mkSess = () => {
            const sess = mw.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
            const snap = mw.engine.exportSessionRecord(sess.sessionId);
            return { sess, snap };
          };
          const s1 = mkSess(), s2 = mkSess(), s3 = mkSess();
          await store.set(`ps:sess:${s1.sess.sessionId}`, s1.snap); // setCallIdx 1
          await store.set(`ps:sess:${s2.sess.sessionId}`, s2.snap); // setCallIdx 2
          await store.set(`ps:sess:${s3.sess.sessionId}`, s3.snap); // setCallIdx 3

          // Commit S1 -> starts stalled head write #1 (setCallIdx 4); wait past 60ms storeTimeoutMs so S1 exits
          // pendingHeadRepairs while its unresolved timed-out write STILL holds slot 1 of 2 in inFlightHeadWriteOps.
          const rS1 = await wait44(runMw44(mw, mkSigned(s1.sess, 1, s1.sess.canary, "p44_hr_s1_1")), 1000, "S1 commit hung");
          assert.equal(rS1.dispatched, true);
          await new Promise((r) => setTimeout(r, 90));
          fakeNow += 90;

          // Keep fakeNow FROZEN from here until after S2's read returns so S2's deadline CANNOT expire early!
          holdSecondEdgePrefix = `ps:sess:${s2.sess.sessionId}:next:1:`;
          const rS2 = await wait44(runMw44(mw, mkSigned(s2.sess, 1, s2.sess.canary, "p44_hr_s2_1")), 1000, "S2 commit hung");
          assert.equal(rS2.dispatched, true);
          await wait44(enteredSecondEdgeReadP, 1000, "S2 did not reach journal read");

          // While S2 is paused in its live journal read (fakeNow frozen), commit S3 -> S3 takes slot 2 of 2!
          const rS3 = await wait44(runMw44(mw, mkSigned(s3.sess, 1, s3.sess.canary, "p44_hr_s3_1")), 1000, "S3 commit hung");
          assert.equal(rS3.dispatched, true);
          await wait44(thirdSetStartedP, 1000, "S3 head write did not start");
          assert.equal(activeHeadSets, 2, "Setup: Both head-repair write slots MUST now be occupied");

          if (freeSlotBeforeReadRelease) {
            // Control: free slot 1 BEFORE releasing S2's journal read so S2 has capacity to checkpoint seq 2!
            stalledSetReleases.shift()();
            await new Promise((r) => setTimeout(r, 5));
            assert.equal(activeHeadSets, 1, "Control: Releasing slot 1 MUST leave 1 slot free");
          }

          releaseSecondEdgeRead();
          await new Promise((r) => setTimeout(r, 25));
          const s2Head = map.get(`ps:sess:${s2.sess.sessionId}`);
          const res = { peakHeadSets, s2HeadSeq: s2Head && s2Head.lastSeq, hasEdge: Boolean(capturedSecondEdgeKey && map.has(capturedSecondEdgeKey)) };
          for (const rel of stalledSetReleases) rel();
          return res;
        };

        const capped = await runFollowUpScenario({ freeSlotBeforeReadRelease: false });
        assert.equal(capped.peakHeadSets, 2, `Pass-44 #11: Concurrent head writes MUST NEVER exceed maxPendingHeadRepairs=2 (peak=${capped.peakHeadSets})`);
        assert.equal(capped.s2HeadSeq, 1, `Pass-45 #5: Saturated follow-up write MUST defer seq 2 checkpoint (got seq=${capped.s2HeadSeq})`);
        assert.equal(capped.hasEdge, true, "Pass-44 #11: Durable journal edge MUST remain intact for later repair");

        const control = await runFollowUpScenario({ freeSlotBeforeReadRelease: true });
        assert.equal(control.peakHeadSets, 2, `Pass-45 #5 control: Peak writes MUST stay <= 2 (peak=${control.peakHeadSets})`);
        assert.equal(control.s2HeadSeq, 2, `Pass-45 #5 control: With slot freed before live read returns, S2 MUST checkpoint seq 2 (got seq=${control.s2HeadSeq})`);
      } finally {
        Date.now = realDateNow;
      }
    }
  });
});

test("65. Pass-45 audit regressions (empty XHR overrideMimeType, required X-PS-Canary-Ack for rotation, null-proto RequestInit copy, consume original Request body once, bounded store reset waiters without reaction retention, O(1) per-session plain write fence check)", async (t) => {
  const { EventEmitter } = require("node:events");
  const wait45 = (p, ms, msg) => {
    let tid;
    return Promise.race([
      p,
      new Promise((_, rej) => { tid = setTimeout(() => rej(new Error(msg || "timeout")), ms); }),
    ]).finally(() => clearTimeout(tid));
  };

  await t.test("65.1 (#6, #7, #8, #9) Browser guard empty overrideMimeType, required canary ack, own-data RequestInit copy, and single-consume original Request body", async () => {
    const eng = createProxySnareEngine({
      mode: "strict",
      secret: "pass45-bg-secret-key-32-bytes-ok!",
      protectedPaths: ["/api"],
      handshakePowBits: 0,
    });
    const guardSrc = buildBrowserGuardScript({
      basePath: "/__proxysnare",
      mode: "strict",
      protectedRules: ["/api"],
      serverVerifyPubB64: eng.serverVerifyPubB64,
      allowDevTools: true,
      blockConsoleEval: false,
      blockCdpActive: false,
      requireGuardIntegrity: false,
      failClosedOnTamper: false,
    });
    const seenFetchCalls = [];
    const seenInnerOverrides = [];
    let currentSessionId = null;
    let triggerRehsOnce = false;
    let nextRespMode = "ack";

    class FakeXHR {
      constructor() {
        this.readyState = 0; this.status = 0; this.statusText = "";
        this.responseText = ""; this.response = ""; this.responseType = "";
        this.responseURL = ""; this.timeout = 0; this.withCredentials = false;
        this._hdrs = {}; this._rHdrs = {}; this._l = {};
        this.upload = { addEventListener() {}, removeEventListener() {} };
      }
      addEventListener(e, fn) { (this._l[e] ||= []).push(fn); }
      removeEventListener(e, fn) { this._l[e] = (this._l[e] || []).filter((f) => f !== fn); }
      dispatchEvent(ev) { this._emit(ev.type); return true; }
      _emit(e) { for (const fn of (this._l[e] || []).slice()) fn({ type: e, target: this }); if (typeof this["on" + e] === "function") this["on" + e]({ type: e, target: this }); }
      open(m, u) { this._m = m; this._u = u; this.readyState = 1; }
      setRequestHeader(k, v) { this._hdrs[String(k).toLowerCase()] = String(v); }
      overrideMimeType(m) { seenInnerOverrides.push({ target: this, mime: m }); }
      getResponseHeader(k) { return this._rHdrs[String(k).toLowerCase()] ?? null; }
      getAllResponseHeaders() { return Object.entries(this._rHdrs).map(([k, v]) => `${k}: ${v}`).join("\r\n"); }
      abort() {}
      send() {
        setTimeout(() => {
          this.status = 200; this.statusText = "OK"; this.responseURL = this._u;
          this.responseText = "<ok/>"; this.response = "<ok/>";
          this._rHdrs = { "content-type": "text/xml" };
          this.readyState = 2; this._emit("readystatechange");
          this.readyState = 4; this._emit("readystatechange"); this._emit("load"); this._emit("loadend");
        }, 2);
      }
    }

    const origFetch = async (url, init = {}) => {
      const u = String(url);
      if (u.endsWith("/__proxysnare/boot")) {
        const b = eng.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
        return new Response(JSON.stringify(b), { status: 200, headers: { "content-type": "application/json" } });
      }
      if (u.endsWith("/__proxysnare/handshake")) {
        const body = JSON.parse(String(init.body || "{}"));
        const hsBind = crypto.createHash("sha256").update(`${body.guardHash || ""}|${body.cdpActive ? "1" : "0"}|${body.browserProof?.d || ""}`).digest("hex");
        const s = eng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: body.clientPubB64, bootToken: body.bootToken, hsBind });
        currentSessionId = s.sessionId;
        return new Response(JSON.stringify(s), { status: 200, headers: { "content-type": "application/json" } });
      }
      const h = new Headers(init.headers);
      const bodyStr = ArrayBuffer.isView(init.body)
        ? Buffer.from(init.body.buffer, init.body.byteOffset, init.body.byteLength).toString("utf8")
        : (typeof init.body === "string" ? init.body : "");
      seenFetchCalls.push({
        url: u,
        method: init.method,
        body: bodyStr,
        canary: h.get("X-PS-Canary"),
        seq: h.get("X-PS-Seq"),
        proto: Object.getPrototypeOf(init),
        credentials: init.credentials,
        cache: init.cache,
      });
      if (triggerRehsOnce) {
        triggerRehsOnce = false;
        return new Response(JSON.stringify({ reasons: ["REPEATER_UNKNOWN_OR_EXPIRED_SESSION"] }), {
          status: 403,
          headers: { "content-type": "application/json", "X-PS-Rehandshake": "1" },
        });
      }
      const respHdrs = { "content-type": "application/json" };
      if (nextRespMode === "no-ack") {
        respHdrs["X-PS-Next-Canary"] = "f".repeat(32);
      } else if (nextRespMode === "ack") {
        respHdrs["X-PS-Next-Canary"] = "e".repeat(32);
        respHdrs["X-PS-Canary-Ack"] = `${currentSessionId.slice(0, 8)}:${h.get("X-PS-Seq")}`;
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: respHdrs });
    };

    const ctx = vm.createContext({
      crypto: crypto.webcrypto,
      TextEncoder, TextDecoder, Headers, Request, Response, URL, AbortController, AbortSignal, DOMException, ReadableStream, Blob, Event,
      ProgressEvent: class ProgressEvent extends Event { constructor(t, init = {}) { super(t); this.loaded = init.loaded || 0; this.total = init.total || 0; this.lengthComputable = Boolean(init.lengthComputable); } },
      XMLHttpRequest: FakeXHR,
      setTimeout, clearTimeout, queueMicrotask,
      performance: { now: () => 1000, getEntriesByType: () => [] },
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" },
      navigator: { webdriver: false, userAgent: CHROME_UA },
      document: { readyState: "complete", currentScript: null, location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" }, addEventListener() {}, querySelector() { return null; }, querySelectorAll() { return []; } },
      console: { debug() {}, log() {}, warn() {}, error() {} },
      fetch: origFetch,
    });
    ctx.window = ctx;
    vm.runInContext(guardSrc, ctx);

    // #6: Empty overrideMimeType("") MUST still be forwarded to inner XHR
    {
      const x = new ctx.XMLHttpRequest();
      x.open("GET", "/api/empty-mime", true);
      x.overrideMimeType("");
      const done = new Promise((r) => x.addEventListener("loadend", r, { once: true }));
      x.send();
      await wait45(done, 1000, "empty overrideMimeType XHR hung");
      const innerMimes = seenInnerOverrides.filter((r) => r.target !== x).map((r) => r.mime);
      assert.deepEqual(innerMimes, [""], `Pass-45 #6: Empty overrideMimeType("") MUST be forwarded to inner XHR (got ${JSON.stringify(innerMimes)})`);
    }

    // #7: X-PS-Next-Canary WITHOUT X-PS-Canary-Ack MUST NOT replace state.canary; WITH valid ack MUST rotate!
    {
      nextRespMode = "no-ack";
      await wait45(ctx.fetch("/api/no-ack-1", { method: "GET" }), 1000, "no-ack-1 hung");
      const firstCanary = seenFetchCalls[seenFetchCalls.length - 1].canary;
      nextRespMode = "ack";
      await wait45(ctx.fetch("/api/no-ack-2", { method: "GET" }), 1000, "no-ack-2 hung");
      const secondCanary = seenFetchCalls[seenFetchCalls.length - 1].canary;
      assert.equal(secondCanary, firstCanary, "Pass-45 #7: Missing X-PS-Canary-Ack MUST NOT replace active canary");
      await wait45(ctx.fetch("/api/after-ack", { method: "GET" }), 1000, "after-ack hung");
      const thirdCanary = seenFetchCalls[seenFetchCalls.length - 1].canary;
      assert.equal(thirdCanary, "e".repeat(32), "Pass-45 #7: Valid X-PS-Canary-Ack MUST rotate active canary");
    }

    // #8: Own "__proto__" property on RequestInit MUST NOT mutate prototype or inject credentials/cache!
    {
      const poisonedInit = JSON.parse('{"method":"POST","body":"{}","__proto__":{"credentials":"include","cache":"force-cache"}}');
      await wait45(ctx.fetch("/api/proto-safe", poisonedInit), 1000, "proto-safe fetch hung");
      const rec = seenFetchCalls[seenFetchCalls.length - 1];
      assert.equal(rec.proto, null, "Pass-45 #8: nextInit MUST be a null-prototype dictionary");
      assert.equal(rec.credentials, undefined, "Pass-45 #8: Own __proto__.credentials MUST NOT leak into Fetch options");
      assert.equal(rec.cache, "no-store", "Pass-45 #8: Own __proto__.cache MUST NOT override default no-store");
    }

    // #9: Body-backed Request without replacement body MUST consume original body once, reuse signed bytes on 403 rehandshake, reject reuse, and stay untouched when replacement body is supplied!
    {
      const reqOnce = new Request("https://app.example/api/consume-once", { method: "POST", body: '{"step":1}' });
      triggerRehsOnce = true;
      const beforeLen = seenFetchCalls.length;
      const res1 = await wait45(ctx.fetch(reqOnce), 1000, "consume-once fetch hung");
      assert.equal(res1.status, 200);
      assert.equal(reqOnce.bodyUsed, true, "Pass-45 #9: Guard MUST consume original Request body when no replacement body is supplied");
      assert.equal(seenFetchCalls.length - beforeLen, 2, "Pass-45 #9: Rehandshake retry MUST succeed using retained signed bytes");
      assert.equal(seenFetchCalls[beforeLen].body, '{"step":1}');
      assert.equal(seenFetchCalls[beforeLen + 1].body, '{"step":1}');
      await assert.rejects(() => wait45(ctx.fetch(reqOnce), 1000, "reused Request should reject"), /body|used|locked|disturbed/i);

      const reqOverride = new Request("https://app.example/api/replace-body", { method: "POST", body: '{"orig":1}' });
      const res2 = await wait45(ctx.fetch(reqOverride, { body: '{"override":2}' }), 1000, "replace-body fetch hung");
      assert.equal(res2.status, 200);
      assert.equal(reqOverride.bodyUsed, false, "Pass-45 #9: Non-null replacement body MUST leave original Request body untouched");
      assert.equal(seenFetchCalls[seenFetchCalls.length - 1].body, '{"override":2}');
    }
  });

  await t.test("65.2 (#10, #11) Middleware bounds store reset waiters and checks only current session's plain-write fence", async () => {
    const runMw45 = (mw, reqObj) => new Promise((resolve, reject) => {
      const req = Object.assign(new EventEmitter(), { socket: { remoteAddress: "127.0.0.1" }, ...reqObj });
      const outHdrs = {};
      let status = 200, body = "", settled = false, ended = false, nextCalled = false;
      const finish = (val) => { if (!settled) { settled = true; resolve(val); } };
      const fail = (err) => { if (!settled) { settled = true; reject(err); } };
      const res = {
        statusCode: 200,
        setHeader(k, v) { outHdrs[String(k).toLowerCase()] = v; },
        getHeader(k) { return outHdrs[String(k).toLowerCase()]; },
        writeHead(code, hdrs) { status = code; this.statusCode = code; if (hdrs) for (const [k, v] of Object.entries(hdrs)) outHdrs[String(k).toLowerCase()] = v; },
        end(chunk) { ended = true; if (chunk) body += String(chunk); status = this.statusCode; finish({ dispatched: false, status, body, headers: outHdrs }); },
      };
      Promise.resolve(mw(req, res, (err) => {
        nextCalled = true;
        if (!ended) finish({ dispatched: !err, err, status: res.statusCode, headers: outHdrs });
      })).then(() => {
        if (!nextCalled && !ended) {
          fail(new Error("Pass-46 #6: Middleware returned without calling next() or ending the response"));
        }
      }, fail);
    });

    // #10: Bounded reset waiters cap excess callers immediately with retryable 503 while reset() is pending
    {
      let resetPendingResolve = null;
      let stallFirstGet = true;
      let readsAfterResetStarted = 0;
      let inReset = false;
      const map = new Map();
      const store = {
        supportsAbortSignal: false,
        get(k) {
          if (inReset) readsAfterResetStarted += 1;
          if (stallFirstGet && k.startsWith("ps:sess:")) {
            stallFirstGet = false;
            return new Promise(() => {}); // Stalls past storeTimeoutMs -> triggers reset()!
          }
          return Promise.resolve(map.has(k) ? structuredClone(map.get(k)) : null);
        },
        set(k, v) { map.set(k, structuredClone(v)); return Promise.resolve(); },
        async setIfNotExists(k, v) { if (map.has(k)) return false; map.set(k, structuredClone(v)); return true; },
        reset() {
          inReset = true;
          return new Promise((r) => { resetPendingResolve = () => { inReset = false; r(true); }; });
        },
      };
      const mw = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass45-reset-cap-secret-32-bytes!",
        protectedPaths: ["/api"],
        store,
        storeTimeoutMs: 40,
        maxPendingSharedReads: 2,
      });
      const peerEng = createProxySnareEngine({
        mode: "strict",
        secret: "pass45-reset-cap-secret-32-bytes!",
        protectedPaths: ["/api"],
      });
      const mkSigned = (sess, seq, canary, nonce) => {
        const ts = String(Date.now());
        const proof = peerEng.signRequest({ sessionKeyHex: sess.sessionKeyHex, method: "GET", pathWithQuery: "/api/ok", body: "", seq, ts, nonce, canary });
        return {
          method: "GET", url: "/api/ok", socket: { remoteAddress: "127.0.0.1" },
          headers: {
            "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
            "x-ps-session": sess.sessionId, "x-ps-seq": String(seq), "x-ps-ts": ts,
            "x-ps-nonce": nonce, "x-ps-canary": canary, "x-ps-proof": proof,
          },
        };
      };
      // Issue sessions on peerEng (cold to mw) so Request 0 must call store.get() and trigger reset()!
      const sessList = Array.from({ length: 5 }, () => {
        const sess = peerEng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
        map.set(`ps:sess:${sess.sessionId}`, structuredClone(peerEng.exportSessionRecord(sess.sessionId)));
        return sess;
      });
      // Request 0 times out in get(), triggering reset() (which stays pending until we resolve it).
      const r0 = await wait45(runMw45(mw, mkSigned(sessList[0], 1, sessList[0].canary, "p45_nonce_r0")), 1000, "r0 hung");
      assert.equal(r0.status, 503);
      assert.ok(typeof resetPendingResolve === "function", "Setup: store.reset() MUST be pending");

      // Fire 3 concurrent requests while reset() is pending (cap = 2):
      // Waiters 1 & 2 wait on the gate; Request 3 MUST fail fast IMMEDIATELY (< 35ms, before 40ms timeout) with 503!
      const t0 = Date.now();
      const p1 = runMw45(mw, mkSigned(sessList[1], 1, sessList[1].canary, "p45_nonce_r1"));
      const p2 = runMw45(mw, mkSigned(sessList[2], 1, sessList[2].canary, "p45_nonce_r2"));
      const r3 = await wait45(runMw45(mw, mkSigned(sessList[3], 1, sessList[3].canary, "p45_nonce_r3")), 1000, "r3 should fail fast");
      const elapsedR3 = Date.now() - t0;
      assert.equal(r3.status, 503, "Pass-45 #10: Excess reset waiter MUST receive retryable 503");
      assert.ok(elapsedR3 < 35, `Pass-45 #10: Excess reset waiter MUST fail fast before storeTimeoutMs (took ${elapsedR3}ms)`);
      assert.equal(readsAfterResetStarted, 0, "Pass-45 #10: Gate MUST remain closed to adapter reads while reset() is pending");

      // Resolve reset() -> queued waiters 1 & 2 MUST wake and succeed cleanly!
      resetPendingResolve();
      const [r1, r2] = await wait45(Promise.all([p1, p2]), 1000, "waiters 1 & 2 hung after reset()");
      assert.equal(r1.dispatched, true, "Pass-45 #10: Waiter 1 MUST proceed after reset() completes");
      assert.equal(r2.dispatched, true, "Pass-45 #10: Waiter 2 MUST proceed after reset() completes");
    }

    // #11 (Pass-46 #4): Behavioral measurement proving plain-store commit path visits O(1) fence entries (0 unrelated scans)
    //                   regardless of whether 2 or 25 unrelated sessions are fenced, while current session's fence still blocks writes!
    {
      const isFenceMap = (m) => {
        if (!m || m.size === 0) return false;
        const firstVal = origMapValues.call(m).next().value;
        return Boolean(firstVal && typeof firstVal === "object" && typeof firstVal.exp === "number" && firstVal.promise && typeof firstVal.promise.then === "function");
      };
      const origMapEntries = Map.prototype.entries;
      const origMapKeys = Map.prototype.keys;
      const origMapValues = Map.prototype.values;
      const origMapForEach = Map.prototype.forEach;
      const origMapIter = Map.prototype[Symbol.iterator];
      let counting = false;
      let fenceEntriesVisited = 0;
      const wrapIter = (origFn) => function (...args) {
        if (counting && isFenceMap(this)) fenceEntriesVisited += this.size;
        return origFn.apply(this, args);
      };
      Map.prototype.entries = wrapIter(origMapEntries);
      Map.prototype.keys = wrapIter(origMapKeys);
      Map.prototype.values = wrapIter(origMapValues);
      Map.prototype.forEach = wrapIter(origMapForEach);
      Map.prototype[Symbol.iterator] = wrapIter(origMapIter);
      try {
        const measureCase = async (unrelatedCount) => {
          const map = new Map();
          const stallSetKeys = new Set();
          const setCounts = new Map();
          const store = {
            supportsAbortSignal: false,
            get(k) { return Promise.resolve(map.has(k) ? structuredClone(map.get(k)) : null); },
            set(k, v) {
              setCounts.set(k, (setCounts.get(k) || 0) + 1);
              if (stallSetKeys.has(k)) return new Promise(() => {});
              map.set(k, structuredClone(v));
              return Promise.resolve();
            },
            async reset() { return false; },
          };
          const secret = `pass46-fence-o1-secret-32bytes-${unrelatedCount}!`;
          const mw = createProxySnareMiddleware({
            mode: "strict",
            secret,
            protectedPaths: ["/api"],
            store,
            singleWorkerStore: true,
            storeTimeoutMs: 25,
            maxPendingSharedWrites: unrelatedCount + 10,
            maxPendingSharedNonces: unrelatedCount + 10,
          });
          const peerEng = createProxySnareEngine({ mode: "strict", secret, protectedPaths: ["/api"] });
          const mkSigned = (sess, seq, canary, nonce) => {
            const ts = String(Date.now());
            const proof = peerEng.signRequest({ sessionKeyHex: sess.sessionKeyHex, method: "GET", pathWithQuery: "/api/ok", body: "", seq, ts, nonce, canary });
            return {
              method: "GET", url: "/api/ok", socket: { remoteAddress: "127.0.0.1" },
              headers: {
                "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
                "x-ps-session": sess.sessionId, "x-ps-seq": String(seq), "x-ps-ts": ts,
                "x-ps-nonce": nonce, "x-ps-canary": canary, "x-ps-proof": proof,
              },
            };
          };
          const unrelated = Array.from({ length: unrelatedCount }, () => {
            const s = peerEng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
            const key = `ps:sess:${s.sessionId}`;
            map.set(key, structuredClone(peerEng.exportSessionRecord(s.sessionId)));
            stallSetKeys.add(key);
            return s;
          });
          // Populate unrelatedCount active entries in fencedPlainWrites in parallel!
          const fenceRes = await Promise.all(
            unrelated.map((s, idx) => wait45(runMw45(mw, mkSigned(s, 1, s.canary, `p46_f_${unrelatedCount}_${idx}`)), 1000, "fence setup hung"))
          );
          for (const fr of fenceRes) assert.equal(fr.status, 503, "Setup: Stalled plain write MUST fence session and return 503");

          // Now commit a clean session and count fence-map scans during commit!
          const cleanSess = peerEng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
          const cleanKey = `ps:sess:${cleanSess.sessionId}`;
          map.set(cleanKey, structuredClone(peerEng.exportSessionRecord(cleanSess.sessionId)));
          fenceEntriesVisited = 0;
          counting = true;
          const rClean = await wait45(runMw45(mw, mkSigned(cleanSess, 1, cleanSess.canary, `p46_clean_${unrelatedCount}`)), 1000, "clean commit hung");
          counting = false;
          assert.equal(rClean.dispatched, true, `Pass-46 #4: Clean session commit MUST succeed with ${unrelatedCount} unrelated fences`);
          assert.equal(setCounts.get(cleanKey), 1, "Pass-46 #4: Clean session MUST perform plain store.set once");
          const visited = fenceEntriesVisited;

          // Control: A second request on fenced session unrelated[0] MUST remain blocked by its active fence (no extra store.set)!
          const fencedKey = `ps:sess:${unrelated[0].sessionId}`;
          const setsBeforeControl = setCounts.get(fencedKey) || 0;
          const rFenced = await wait45(runMw45(mw, mkSigned(unrelated[0], 2, unrelated[0].canary, `p46_fctl_${unrelatedCount}`)), 1000, "fenced control hung");
          assert.equal(rFenced.status, 503, "Pass-46 #4 control: Active fence on current session MUST still block its plain write");
          assert.equal(setCounts.get(fencedKey), setsBeforeControl, "Pass-46 #4 control: Fenced session MUST NOT issue another store.set while fenced");
          return visited;
        };

        const visitedFew = await measureCase(2);
        const visitedMany = await measureCase(25);
        assert.equal(visitedFew, 0, `Pass-46 #4: Plain commit with 2 unrelated fences MUST NOT scan fencedPlainWrites (visited=${visitedFew})`);
        assert.equal(visitedMany, 0, `Pass-46 #4: Plain commit with 25 unrelated fences MUST NOT scan fencedPlainWrites (visited=${visitedMany})`);
      } finally {
        Map.prototype.entries = origMapEntries;
        Map.prototype.keys = origMapKeys;
        Map.prototype.values = origMapValues;
        Map.prototype.forEach = origMapForEach;
        Map.prototype[Symbol.iterator] = origMapIter;
      }
    }
  });
});

// =========================================================================
// Test 66: Pass-46 Audit Regressions (XHR queue slot reserved before
//          synchronous loadstart, nonce claim deadline recheck before
//          launchClaimOp, and head-maintenance repair deadline recheck
//          before invoking store write)
// =========================================================================
test("66. Pass-46 audit regressions: XHR queue slot before loadstart, nonce claim deadline recheck & repair write deadline guard", async (t) => {
  const { EventEmitter } = require("node:events");
  const wait46 = (p, ms, msg) => new Promise((res, rej) => {
    const tm = setTimeout(() => rej(new Error(msg)), ms);
    p.then((v) => { clearTimeout(tm); res(v); }, (e) => { clearTimeout(tm); rej(e); });
  });

  await t.test("66.1 (#1) Protected POST XHR reserves reqChain slot BEFORE firing synchronous loadstart so listener-started GET cannot overtake it (and abort in loadstart does not deadlock)", async () => {
    const eng = createProxySnareEngine({
      mode: "strict",
      secret: "pass46-xhr-slot-secret-32bytes!!",
      protectedPaths: ["/api"],
    });
    const src = buildBrowserGuardScript({
      basePath: "/__proxysnare",
      protectedPaths: ["/api"],
      failClosedOnTamper: false,
    });
    let serverVal = "OLD";
    const dispatchOrder = [];
    class Ev { constructor(ty) { this.type = ty; } }
    class PEv extends Ev { constructor(ty, o = {}) { super(ty); Object.assign(this, o); } }
    class ET {
      constructor() { this._l = new Map(); }
      addEventListener(ty, fn, o) { const a = this._l.get(ty) || []; a.push({ fn, once: Boolean(o && o.once) }); this._l.set(ty, a); }
      removeEventListener(ty, fn) { const a = this._l.get(ty); if (a) this._l.set(ty, a.filter((x) => x.fn !== fn)); }
      dispatchEvent(ev) {
        const h = this["on" + ev.type]; if (typeof h === "function") h.call(this, ev);
        for (const it of (this._l.get(ev.type) || []).slice()) { if (it.once) this.removeEventListener(ev.type, it.fn); it.fn.call(this, ev); }
        return true;
      }
    }
    class MockXhr extends ET {
      constructor() { super(); this.readyState = 0; this.status = 0; this.statusText = ""; this.responseText = ""; this.response = ""; this.responseType = ""; this.timeout = 0; this.withCredentials = false; this.upload = new ET(); this._h = new Map(); }
      open(m, u) { this._m = m; this._u = u; this.readyState = 1; }
      setRequestHeader(k, v) { this._h.set(String(k).toLowerCase(), String(v)); }
      overrideMimeType() {}
      getResponseHeader(k) { return this._rh ? this._rh.get(String(k).toLowerCase()) || null : null; }
      getAllResponseHeaders() { return ""; }
      abort() { this.readyState = 0; }
      send(body) {
        const pathOnly = new URL(this._u, "https://app.example").pathname;
        dispatchOrder.push(`${this._m} ${pathOnly}`);
        const delayMs = this._m === "POST" ? 25 : 0;
        setTimeout(() => {
          if (this._m === "POST" && pathOnly === "/api/item") {
            serverVal = ArrayBuffer.isView(body) ? new TextDecoder().decode(body) : String(body || "UPDATED");
          }
          const respText = this._m === "GET" ? serverVal : "OK";
          this._rh = new Map([["content-type", "text/plain"]]);
          this.status = 200;
          this.statusText = "OK";
          this.responseText = respText;
          this.response = respText;
          this.readyState = 2; this.dispatchEvent(new Ev("readystatechange"));
          this.readyState = 4; this.dispatchEvent(new Ev("readystatechange"));
          this.dispatchEvent(new PEv("load"));
          this.dispatchEvent(new PEv("loadend"));
        }, delayMs);
      }
    }
    const ctx = vm.createContext({
      window: null, self: null, globalThis: null,
      console: { log() {}, warn() {}, error() {}, debug() {} },
      setTimeout, clearTimeout, queueMicrotask,
      URL, URLSearchParams, Headers, Request, Response, Blob, FormData, ReadableStream, AbortController, DOMException, TextEncoder, TextDecoder,
      Event: Ev, ProgressEvent: PEv, EventTarget: ET, XMLHttpRequest: MockXhr,
      crypto: { subtle: crypto.webcrypto.subtle, getRandomValues: (b) => crypto.randomFillSync(b) },
      location: { origin: "https://app.example", href: "https://app.example/home", pathname: "/home", protocol: "https:" },
      navigator: { userAgent: CHROME_UA, webdriver: false, languages: ["en-US"], platform: "Linux x86_64", hardwareConcurrency: 8, deviceMemory: 8 },
      performance: { now: () => Date.now(), getEntriesByType: () => [] },
      document: { baseURI: "https://app.example/home", readyState: "complete", createElement: () => ({ style: {} }), addEventListener() {}, removeEventListener() {} },
      addEventListener() {}, removeEventListener() {},
      fetch: async (input, init) => {
        const u = typeof input === "string" ? input : input.url;
        if (u.endsWith("/__proxysnare/boot")) {
          return new Response(JSON.stringify(eng.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
        }
        if (u.endsWith("/__proxysnare/handshake")) {
          const p = JSON.parse(String((init && init.body) || "{}"));
          const hsBind = crypto.createHash("sha256").update(`${p.guardHash || ""}|${p.cdpActive ? "1" : "0"}|${p.browserProof?.d || ""}`).digest("hex");
          return new Response(JSON.stringify(eng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: p.clientPubB64, bootToken: p.bootToken, hsBind })), { status: 200, headers: { "content-type": "application/json" } });
        }
        return new Response("ok", { status: 200 });
      },
    });
    ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
    vm.runInContext(src, ctx);
    // Warm session so ordering depends solely on reqChain slot reservation
    assert.equal((await ctx.fetch("/api/warm-66")).status, 200);

    // Case A: POST loadstart synchronously starts a protected GET -> POST MUST execute first and GET MUST read "NEW_VAL"!
    let getResult = "";
    let resolveGet = null;
    const getDoneP = new Promise((r) => { resolveGet = r; });
    let resolvePost = null;
    const postDoneP = new Promise((r) => { resolvePost = r; });
    const xPost = new ctx.XMLHttpRequest();
    xPost.addEventListener("loadstart", () => {
      const xGet = new ctx.XMLHttpRequest();
      xGet.addEventListener("loadend", () => { getResult = xGet.responseText; resolveGet(); }, { once: true });
      xGet.open("GET", "/api/item", true);
      xGet.send();
    }, { once: true });
    xPost.addEventListener("loadend", () => resolvePost(), { once: true });
    xPost.open("POST", "/api/item", true);
    xPost.send("NEW_VAL");
    await wait46(Promise.all([postDoneP, getDoneP]), 2000, "Pass-46 #1: POST/GET XHR pair hung");
    assert.deepEqual(dispatchOrder.slice(0, 2), ["POST /api/item", "GET /api/item"], `Pass-46 #1: Protected POST MUST hold reqChain slot ahead of GET started inside loadstart (got ${JSON.stringify(dispatchOrder)})`);
    assert.equal(getResult, "NEW_VAL", `Pass-46 #1: GET started in POST loadstart MUST observe POST's updated value (got ${JSON.stringify(getResult)})`);

    // Case B: Aborting POST inside loadstart MUST release its reserved slot so a listener-started GET completes without deadlocking!
    dispatchOrder.length = 0;
    let getAfterAbort = "";
    let resolveAfterAbort = null;
    const afterAbortP = new Promise((r) => { resolveAfterAbort = r; });
    let resolveAbortedPost = null;
    const abortedPostP = new Promise((r) => { resolveAbortedPost = r; });
    const xAb = new ctx.XMLHttpRequest();
    xAb.addEventListener("loadend", () => resolveAbortedPost(), { once: true });
    xAb.addEventListener("loadstart", () => {
      xAb.abort();
      const xGet2 = new ctx.XMLHttpRequest();
      xGet2.addEventListener("loadend", () => { getAfterAbort = xGet2.responseText; resolveAfterAbort(); }, { once: true });
      xGet2.open("GET", "/api/item", true);
      xGet2.send();
    }, { once: true });
    xAb.open("POST", "/api/item", true);
    xAb.send("SHOULD_NOT_SEND");
    await wait46(Promise.all([abortedPostP, afterAbortP]), 2000, "Pass-46 #1 control: Aborting POST in loadstart MUST NOT deadlock subsequent queued GET");
    await new Promise((r) => setTimeout(r, 15));
    assert.deepEqual(dispatchOrder, ["GET /api/item"], `Pass-46 #1 control: Cancelled POST MUST NOT dispatch after abort (got ${JSON.stringify(dispatchOrder)})`);
    assert.equal(getAfterAbort, "NEW_VAL", "Pass-46 #1 control: Aborted POST MUST NOT overwrite server state, and subsequent GET MUST succeed");
  });

  await t.test("66.2 (#2, #3) Middleware skips nonce claim & repair checkpoint write when deadline is already exhausted before adapter invocation", async () => {
    const runMw46 = (mw, reqObj) => new Promise((resolve, reject) => {
      const req = Object.assign(new EventEmitter(), { socket: { remoteAddress: "127.0.0.1" }, ...reqObj });
      const outHdrs = {};
      let status = 200, body = "", settled = false, ended = false, nextCalled = false;
      const finish = (v) => { if (!settled) { settled = true; resolve(v); } };
      const fail = (e) => { if (!settled) { settled = true; reject(e); } };
      const res = {
        statusCode: 200,
        setHeader(k, v) { outHdrs[String(k).toLowerCase()] = v; },
        getHeader(k) { return outHdrs[String(k).toLowerCase()]; },
        writeHead(code, hdrs) { status = code; this.statusCode = code; if (hdrs) for (const [k, v] of Object.entries(hdrs)) outHdrs[String(k).toLowerCase()] = v; },
        end(chunk) { ended = true; if (chunk) body += String(chunk); status = this.statusCode; finish({ dispatched: false, status, body, headers: outHdrs }); },
      };
      Promise.resolve(mw(req, res, (err) => {
        nextCalled = true;
        if (!ended) finish({ dispatched: !err, err, status: res.statusCode, headers: outHdrs });
      })).then(() => {
        if (!nextCalled && !ended) fail(new Error("Middleware returned without calling next() or ending response"));
      }, fail);
    });

    // (#2) Reset completes right at claimDeadlineMs -> middleware MUST skip setIfNotExists (nonce NOT spent!) and return 503
    {
      const realDateNow = Date.now;
      let fakeNow = realDateNow();
      Date.now = () => fakeNow;
      try {
        let resetResolve = null;
        let stallFirstGet = true;
        const claimCalls = [];
        const map = new Map();
        const store = {
          supportsAbortSignal: false,
          get(k) {
            if (stallFirstGet && k.startsWith("ps:sess:")) {
              stallFirstGet = false;
              return new Promise(() => {}); // Triggers reset()
            }
            return Promise.resolve(map.has(k) ? structuredClone(map.get(k)) : null);
          },
          set(k, v) { map.set(k, structuredClone(v)); return Promise.resolve(); },
          setIfNotExists(k, v) {
            claimCalls.push(k);
            if (map.has(k)) return Promise.resolve(false);
            map.set(k, structuredClone(v));
            return Promise.resolve(true);
          },
          reset() {
            return new Promise((r) => { resetResolve = r; });
          },
        };
        const secret = "pass46-nonce-dl-secret-32bytes!!";
        const mw = createProxySnareMiddleware({
          mode: "strict",
          secret,
          protectedPaths: ["/api"],
          store,
          storeTimeoutMs: 40,
        });
        const peerEng = createProxySnareEngine({ mode: "strict", secret, protectedPaths: ["/api"] });
        const mkSigned = (sess, seq, canary, nonce) => {
          const ts = String(fakeNow);
          const proof = peerEng.signRequest({ sessionKeyHex: sess.sessionKeyHex, method: "GET", pathWithQuery: "/api/ok", body: "", seq, ts, nonce, canary });
          return {
            method: "GET", url: "/api/ok", socket: { remoteAddress: "127.0.0.1" },
            headers: {
              "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
              "x-ps-session": sess.sessionId, "x-ps-seq": String(seq), "x-ps-ts": ts,
              "x-ps-nonce": nonce, "x-ps-canary": canary, "x-ps-proof": proof,
            },
          };
        };
        const s0 = peerEng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
        map.set(`ps:sess:${s0.sessionId}`, structuredClone(peerEng.exportSessionRecord(s0.sessionId)));
        const r0 = await wait46(runMw46(mw, mkSigned(s0, 1, s0.canary, "p46_trig_reset")), 1000, "r0 hung");
        assert.equal(r0.status, 503);
        assert.equal(typeof resetResolve, "function", "Setup: reset() MUST be pending");

        // Resolve reset #1, prime s1 into mw's local cache via a valid request, then trigger reset #2 via s0
        // so s1 seq=2 skips store.get() and enters startSharedNonceClaim directly while storeResetInFlight is true!
        const s1 = peerEng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
        map.set(`ps:sess:${s1.sessionId}`, structuredClone(peerEng.exportSessionRecord(s1.sessionId)));
        resetResolve(true);
        resetResolve = null;
        await new Promise((r) => setImmediate(r));
        const rPrime = await wait46(runMw46(mw, mkSigned(s1, 1, s1.canary, "p46_prime_s1")), 1000, "prime s1 hung");
        assert.equal(rPrime.dispatched, true, "Setup: Priming s1 into mw local cache MUST succeed");
        const s1NextCanary = rPrime.headers["x-ps-next-canary"];
        assert.ok(s1NextCanary);

        // Trigger reset #2 via s0's stalled get() (advance fakeNow past reset cooldown)
        fakeNow += 35_000;
        stallFirstGet = true;
        const rTrig2 = await wait46(runMw46(mw, mkSigned(s0, 1, s0.canary, "p46_trig_reset2")), 1000, "rTrig2 hung");
        assert.equal(rTrig2.status, 503);
        assert.equal(typeof resetResolve, "function", "Setup: Second reset() MUST be pending");

        // Now send s1 seq=2 (local session hit -> skips store.get(), enters startSharedNonceClaim while storeResetInFlight is true!)
        claimCalls.length = 0;
        const pClaimAtDeadline = runMw46(mw, mkSigned(s1, 2, s1NextCanary, "p46_at_deadline"));
        // Let waiter register on storeResetWaiters, then advance fakeNow past claimDeadlineMs (40ms) right as reset resolves!
        await new Promise((r) => setImmediate(r));
        fakeNow += 50; // Exhaust claimDeadlineMs BEFORE wake callback invokes launchClaimOp()!
        resetResolve(true);
        const rAtDl = await wait46(pClaimAtDeadline, 1000, "claim-at-deadline hung");
        assert.equal(rAtDl.status, 503, "Pass-46 #2: Exhausted claimDeadlineMs after reset wake MUST return 503");
        assert.equal(claimCalls.length, 0, `Pass-46 #2: Adapter setIfNotExists MUST NOT be invoked after claimDeadlineMs passed (calls=${JSON.stringify(claimCalls)})`);
        assert.equal(map.has(`ps:nonce:${s1.sessionId}:p46_at_deadline`), false, "Pass-46 #2: Skipped nonce MUST NOT be spent in store");

        // Retry with the exact same nonce now that reset completed and fresh deadline has time -> MUST succeed!
        const rRetryOk = await wait46(runMw46(mw, mkSigned(s1, 2, s1NextCanary, "p46_at_deadline")), 1000, "retry after skipped claim hung");
        assert.equal(rRetryOk.dispatched, true, "Pass-46 #2 control: Unspent nonce MUST succeed on retry when deadline has time");
        assert.equal(claimCalls.filter((k) => k.startsWith("ps:nonce:")).length, 1, `Pass-46 #2 control: Expected 1 nonce claim on retry (calls=${JSON.stringify(claimCalls)})`);
      } finally {
        Date.now = realDateNow;
      }
    }

    // (#3) Journal walk in scheduleHeadMaintenance discovers newer snapshot right at stepDeadlineMs ->
    //      second checkpoint write MUST be skipped without invoking store.set or triggering store.reset!
    {
      const realDateNow = Date.now;
      let fakeNow = realDateNow();
      Date.now = () => fakeNow;
      try {
        const map = new Map();
        let headSetCalls = 0;
        let resetCalls = 0;
        let journalWalkCount = 0;
        let lastSavedSess = null;
        const store = {
          supportsAbortSignal: false,
          get(k) {
            if (k.includes(":next:")) {
              journalWalkCount += 1;
              if (k.includes(":next:1:")) {
                const base = lastSavedSess || map.get(`ps:sess:${k.split(":")[2]}`);
                return Promise.resolve({ ...structuredClone(base), lastSeq: 2, canary: "c_p46_edge2" });
              }
              if (k.includes(":next:2:")) {
                // Exhaust stepDeadlineMs right as the terminating journal lookup finishes!
                fakeNow += 60;
                return Promise.resolve(null);
              }
            }
            return Promise.resolve(map.has(k) ? structuredClone(map.get(k)) : null);
          },
          set(k, v) {
            if (k.startsWith("ps:sess:") && !k.includes(":next:")) {
              headSetCalls += 1;
              lastSavedSess = structuredClone(v);
            }
            map.set(k, structuredClone(v));
            return Promise.resolve();
          },
          setIfNotExists(k, v) {
            if (map.has(k)) return Promise.resolve(false);
            map.set(k, structuredClone(v));
            return Promise.resolve(true);
          },
          reset() {
            resetCalls += 1;
            return Promise.resolve(true);
          },
        };
        const secret = "pass46-repair-dl-secret-32bytes!";
        const mw = createProxySnareMiddleware({
          mode: "strict",
          secret,
          protectedPaths: ["/api"],
          store,
          storeTimeoutMs: 40,
        });
        const peerEng = createProxySnareEngine({ mode: "strict", secret, protectedPaths: ["/api"] });
        const s = peerEng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
        const initRec = structuredClone(peerEng.exportSessionRecord(s.sessionId));
        map.set(`ps:sess:${s.sessionId}`, initRec);
        const ts = String(fakeNow);
        const proof = peerEng.signRequest({ sessionKeyHex: s.sessionKeyHex, method: "GET", pathWithQuery: "/api/ok", body: "", seq: 1, ts, nonce: "p46_repair_n1", canary: s.canary });
        const req = {
          method: "GET", url: "/api/ok", socket: { remoteAddress: "127.0.0.1" },
          headers: {
            "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
            "x-ps-session": s.sessionId, "x-ps-seq": "1", "x-ps-ts": ts,
            "x-ps-nonce": "p46_repair_n1", "x-ps-canary": s.canary, "x-ps-proof": proof,
          },
        };
        const r = await wait46(runMw46(mw, req), 1000, "repair trigger request hung");
        assert.equal(r.dispatched, true, "Pass-46 #3 setup: Request with durable edge MUST succeed");
        // Let background head maintenance microtasks settle
        await new Promise((r2) => setTimeout(r2, 40));
        assert.ok(journalWalkCount >= 2, `Pass-46 #3 setup: Background maintenance MUST walk journal edges after first head write (walks=${journalWalkCount})`);
        assert.equal(headSetCalls, 1, `Pass-46 #3: Second checkpoint write MUST be skipped when stepDeadlineMs is already exhausted (headSetCalls=${headSetCalls})`);
        assert.equal(resetCalls, 0, `Pass-46 #3: Skipped repair write MUST NOT trigger store.reset() (resetCalls=${resetCalls})`);
        assert.equal(map.get(`ps:sess:${s.sessionId}`).lastSeq, 1, "Pass-46 #3: First checkpoint remains intact while skipped repair waits for later repair");
      } finally {
        Date.now = realDateNow;
      }
    }
  });
});
