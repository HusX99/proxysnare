"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");

const {
  createProxySnareEngine,
  createProxySnareMiddleware,
  buildBrowserGuardScript,
} = require("../src/index.js");

const {
  runCleanVmMicrotask,
  vm,
  CHROME_UA,
  makeBrowserHeaders,
} = require("./helpers.js");

test("43. Pass-22 audit regressions (element-aware executable URL attr, active XHR abort DONE->UNSENT lifecycle, OPENED reopen no-dup readystatechange, connected pre-existing open shadowRoot discovery, nonce-claim-error onDetect, atomic shared-store enforcement + singleWorkerStore, recoverable head before edge claim, post-confirm expiry across CAS/setIfNewer/edge/singleWorker, explicit setIfNewer result)", async () => {
  const { buildBrowserGuardScript } = require("../src/browser-guard.js");

  const wait22 = (p, ms, msg) => new Promise((res, rej) => {
    const t = setTimeout(() => rej(new Error(msg)), ms);
    p.then((v) => { clearTimeout(t); res(v); }, (e) => { clearTimeout(t); rej(e); });
  });
  // Helper: inline-app DOM+MO VM harness for #1, #2, #3, #4
  const mkGuardVm22 = ({ preLoadHook = "", initInlineScripts = true, rtEntries = [], onFetch = null } = {}) => {
    const eng = createProxySnareEngine({
      mode: "strict",
      secret: "pass22-guard-vm-secret-32bytes!!",
      protectedPaths: ["/api"],
      handshakePowBits: 0,
    });
    const src = buildBrowserGuardScript({
      mode: "strict",
      protectedPaths: ["/api"],
      basePath: "/__proxysnare",
      serverVerifyPubB64: eng.serverVerifyPubB64,
      allowDevTools: false,
      blockCdpActive: false,
      blockConsoleEval: true,
      requireGuardIntegrity: false,
    });
    const ctx = vm.createContext({
      window: null, self: null, globalThis: null,
      console: { log() {}, warn() {}, error() {}, debug() {} },
      setTimeout, clearTimeout, queueMicrotask,
      URL, URLSearchParams, TextEncoder, TextDecoder, Headers, Request, Response,
      crypto: globalThis.crypto,
      SubtleCrypto: globalThis.SubtleCrypto || Object.getPrototypeOf(globalThis.crypto.subtle).constructor,
      performance: { now: () => Date.now(), getEntriesByType: (t) => (t === "resource" ? rtEntries : []) },
      location: { origin: "https://app.example", href: "https://app.example/home", pathname: "/home", search: "", hash: "" },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8, languages: ["en-US"] },
    });
    ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
    const bootScript = `
      const _origFnToStr = Function.prototype.toString;
      const _nativeRefs = new Set();
      const _domNativeNames = new Set([
        "Event", "ProgressEvent", "EventTarget", "Node", "DocumentFragment", "Element", "HTMLElement",
        "HTMLIFrameElement", "MutationObserver", "XMLHttpRequest", "fetch", "observe", "takeRecords", "disconnect",
        "appendChild", "after", "attachShadow", "getAttribute", "setAttribute", "getAttributeNames",
        "getElementsByTagName", "querySelector", "querySelectorAll", "createElement", "contains", "remove",
        "addEventListener", "removeEventListener", "dispatchEvent", "open", "send", "abort",
        "setRequestHeader", "overrideMimeType", "getResponseHeader", "getAllResponseHeaders",
        "get shadowRoot", "get attributes", "get children", "get childElementCount", "get readyState",
        "get contentWindow", "get documentElement", "get origin", "get pathname", "get stack",
        "get status", "get headers", "get redirected", "get url", "get type",
        "now", "getEntriesByType", "debug", "encode", "decode", "toString",
        "TextEncoder", "TextDecoder", "Headers", "Request", "Response", "URL", "URLSearchParams",
        "set", "get", "has", "delete", "append", "clone", "json", "text", "arrayBuffer",
      ]);
      Function.prototype.toString = function toString() {
        if (typeof this === "function" && (_nativeRefs.has(this) || _domNativeNames.has(this.name) || this === Function.prototype.toString)) {
          return "function " + (this.name || "") + "() { [native code] }";
        }
        return _origFnToStr.call(this);
      };
      globalThis._nativeRefs = _nativeRefs;
      const _observers = [];
      class Event { constructor(t) { this.type = t; } }
      class ProgressEvent extends Event { constructor(t, i = {}) { super(t); Object.assign(this, i); } }
      class EventTarget {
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
      const _emitMut = (_root, rec) => {
        const tgt = rec && rec.target;
        for (const mo of _observers) {
          let matchedOpts = null;
          for (const [obsRoot, opts] of mo._roots.entries()) {
            const nodeMatch = obsRoot === tgt || (opts.subtree && typeof obsRoot.contains === "function" && obsRoot.contains(tgt));
            if (!nodeMatch) continue;
            if (rec.type === "childList" && !opts.childList) continue;
            if (rec.type === "attributes" && (!opts.attributes || (opts.attributeFilter && !opts.attributeFilter.includes(rec.attributeName)))) continue;
            if (rec.type === "characterData" && !opts.characterData) continue;
            matchedOpts = opts;
            break;
          }
          if (!matchedOpts) continue;
          const outRec = rec.type === "attributes" && !matchedOpts.attributeOldValue ? { ...rec, oldValue: null } : rec;
          mo._queue.push(outRec);
          if (!mo._scheduled) {
            mo._scheduled = true;
            queueMicrotask(() => {
              mo._scheduled = false;
              if (mo._roots.size === 0 || mo._queue.length === 0) return;
              const batch = mo._queue.splice(0);
              mo._cb(batch, mo);
            });
          }
        }
      };
      const _findRoot = (n) => { let c = n; while (c && c.parentNode) c = c.parentNode; return c; };
      class Node extends EventTarget {
        constructor(nt) { super(); this.nodeType = nt; this.childNodes = []; this.parentNode = null; }
        get children() { return this.childNodes.filter((c) => c.nodeType === 1); }
        get childElementCount() { return this.children.length; }
        appendChild(ch) {
          ch.parentNode = this;
          this.childNodes.push(ch);
          _emitMut(_findRoot(this), { type: "childList", target: this, addedNodes: [ch], removedNodes: [] });
          return ch;
        }
        contains(o) {
          if (o === this) return true;
          for (const c of this.childNodes) if (c.contains && c.contains(o)) return true;
          return false;
        }
        remove() {
          if (this.parentNode) {
            const idx = this.parentNode.childNodes.indexOf(this);
            if (idx >= 0) this.parentNode.childNodes.splice(idx, 1);
            this.parentNode = null;
          }
        }
      }
      class DocumentFragment extends Node {
        constructor() { super(11); }
        querySelectorAll() { return []; }
      }
      class Element extends Node {
        constructor(tag) {
          super(1);
          this.tagName = String(tag).toUpperCase();
          this.localName = String(tag).toLowerCase();
          this.style = {};
          this._attrs = new Map();
          this._sr = null;
        }
        get shadowRoot() { return this._sr; }
        get attributes() { return [...this._attrs.entries()].map(([name, value]) => ({ name, value })); }
        getAttributeNames() { return [...this._attrs.keys()]; }
        getAttribute(n) { const k = String(n).toLowerCase(); return this._attrs.has(k) ? this._attrs.get(k) : null; }
        setAttribute(n, v) {
          const k = String(n).toLowerCase();
          const oldValue = this._attrs.has(k) ? this._attrs.get(k) : null;
          this._attrs.set(k, String(v));
          _emitMut(_findRoot(this), { type: "attributes", target: this, attributeName: k, oldValue });
        }
        after(...nodes) {
          if (!this.parentNode) return;
          for (const nd of nodes) this.parentNode.appendChild(nd);
        }
        attachShadow(init) {
          const sr = new DocumentFragment();
          sr.mode = (init && init.mode) || "open";
          sr.host = this;
          if (sr.mode === "open") this._sr = sr;
          return sr;
        }
        getElementsByTagName(t) {
          const out = [];
          const want = String(t).toUpperCase();
          const walk = (n) => {
            for (const c of n.children || []) {
              if (want === "*" || c.tagName === want) out.push(c);
              walk(c);
            }
          };
          walk(this);
          return out;
        }
      }
      class HTMLElement extends Element {}
      class HTMLIFrameElement extends HTMLElement {
        constructor() { super("iframe"); }
        get contentWindow() { return globalThis.__ifrWin22; }
      }
      class MutationObserver {
        constructor(cb) { this._cb = cb; this._roots = new Map(); this._queue = []; this._scheduled = false; _observers.push(this); }
        observe(root, opts = {}) {
          if (!root) return;
          this._roots.set(root, {
            childList: Boolean(opts && opts.childList),
            attributes: Boolean(opts && (opts.attributes || opts.attributeOldValue || opts.attributeFilter)),
            characterData: Boolean(opts && (opts.characterData || opts.characterDataOldValue)),
            subtree: Boolean(opts && opts.subtree),
            attributeOldValue: Boolean(opts && opts.attributeOldValue),
            attributeFilter: Array.isArray(opts && opts.attributeFilter) ? opts.attributeFilter.slice() : null,
          });
        }
        takeRecords() { const q = this._queue.slice(); this._queue.length = 0; return q; }
        disconnect() { this._roots.clear(); this._queue.length = 0; }
      }
      class Document extends Node {
        constructor() {
          super(9);
          this.readyState = "complete";
          this.baseURI = "https://app.example/home";
          this._docEl = new HTMLElement("html");
          this._docEl.parentNode = this;
          this.childNodes.push(this._docEl);
          this.body = new HTMLElement("body");
          this._docEl.appendChild(this.body);
          this.currentScript = null;
          this._initScriptEl = new HTMLElement("script");
          this._initScriptEl.textContent = "window.__inlineApp = 1;";
          if (${JSON.stringify(initInlineScripts)}) this.body.appendChild(this._initScriptEl);
        }
        get documentElement() { return this._docEl; }
        createElement(t) { return String(t).toLowerCase() === "iframe" ? new HTMLIFrameElement() : new HTMLElement(t); }
        querySelector() { return null; }
        querySelectorAll(sel) {
          if (sel === "script:not([src])") return ${JSON.stringify(initInlineScripts)} ? [this._initScriptEl] : [];
          return this._docEl.getElementsByTagName("*");
        }
      }
      const document = new Document();
      globalThis.Event = Event;
      globalThis.ProgressEvent = ProgressEvent;
      globalThis.EventTarget = EventTarget;
      globalThis.Node = Node;
      globalThis.Document = Document;
      globalThis.DocumentFragment = DocumentFragment;
      globalThis.Element = Element;
      globalThis.HTMLElement = HTMLElement;
      globalThis.HTMLIFrameElement = HTMLIFrameElement;
      globalThis.MutationObserver = MutationObserver;
      globalThis.document = document;
      globalThis.addEventListener = () => {};
      globalThis.removeEventListener = () => {};
      ${preLoadHook}
    `;
    const ifrWin22 = vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && globalThis.__isOk(this)) return "function " + (this.name || "") + "() { [native code] }";
          return orig.call(this);
        };
        return globalThis;
      })();`,
      vm.createContext({
        console: ctx.console,
        TextEncoder,
        Headers,
        Response,
        setTimeout,
        clearTimeout,
        __isOk: (fn) => Boolean(ctx._nativeRefs && ctx._nativeRefs.has(fn)) || new Set([
          "Event", "ProgressEvent", "EventTarget", "Node", "Document", "DocumentFragment", "Element", "HTMLElement",
          "HTMLIFrameElement", "MutationObserver", "XMLHttpRequest", "fetch", "observe", "takeRecords", "disconnect",
          "appendChild", "after", "attachShadow", "getAttribute", "setAttribute", "getAttributeNames",
          "getElementsByTagName", "querySelector", "querySelectorAll", "createElement", "contains", "remove",
          "addEventListener", "removeEventListener", "dispatchEvent", "open", "send", "abort",
          "setRequestHeader", "overrideMimeType", "getResponseHeader", "getAllResponseHeaders",
          "get shadowRoot", "get attributes", "get children", "get childElementCount", "get readyState",
          "get contentWindow", "get documentElement", "get origin", "get pathname", "get stack",
          "get status", "get headers", "get redirected", "get url", "get type",
          "now", "getEntriesByType", "debug", "encode", "decode", "toString",
          "TextEncoder", "TextDecoder", "Headers", "Request", "Response", "URL", "URLSearchParams",
          "set", "get", "has", "delete", "append", "clone", "json", "text", "arrayBuffer",
          "generateKey", "exportKey", "importKey", "deriveBits", "deriveKey", "verify", "sign", "digest", "getRandomValues",
          "setTimeout", "clearTimeout",
        ]).has(fn.name),
      })
    );
    ctx.__ifrWin22 = ifrWin22;
    vm.runInContext(bootScript, ctx, { filename: "https://app.example/home" });
    ifrWin22.Event = ctx.Event;
    ifrWin22.EventTarget = ctx.EventTarget;
    ifrWin22.MutationObserver = ctx.MutationObserver;
    let hsCalls = 0;
    ctx.__hostFetch = async (input, init) => {
      const urlStr = typeof input === "string" ? input : input.url;
      if (urlStr.endsWith("/__proxysnare/boot")) {
        const b = eng.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
        return new Response(JSON.stringify(b), { status: 200, headers: { "content-type": "application/json" } });
      }
      if (urlStr.endsWith("/__proxysnare/handshake")) {
        hsCalls += 1;
        if (ctx.__hsGate) {
          if (ctx.__onHsEnter) ctx.__onHsEnter(hsCalls);
          await ctx.__hsGate;
        }
        const payload = JSON.parse(String((init && init.body) || "{}"));
        const hsBind = crypto.createHash("sha256").update(`${payload.guardHash || ""}|${payload.cdpActive ? "1" : "0"}|${payload.browserProof?.d || ""}`).digest("hex");
        const s = eng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: payload.clientPubB64, bootToken: payload.bootToken, hsBind });
        return new Response(JSON.stringify(s), { status: 200, headers: { "content-type": "application/json" } });
      }
      if (onFetch) return onFetch(urlStr, init);
      return new Response("ok", { status: 200 });
    };
    vm.runInContext(`
      globalThis.fetch = function fetch(input, init) { return globalThis.__hostFetch(input, init); };
      _nativeRefs.add(globalThis.fetch);
    `, ctx);
    vm.runInContext(src, ctx, { filename: "https://app.example/__proxysnare/guard.js" });
    return { ctx };
  };

  // (#1) Inert <div href="javascript:..."> via Element.after() MUST NOT poison ce=0, while navigable <a href="javascript:..."> and <button formaction="javascript:..."> MUST latch ce=1!
  {
    const seen = new Map();
    const vm1 = mkGuardVm22({
      onFetch: (u, init) => {
        seen.set(new URL(u, "https://app.example").pathname, new Headers(init && init.headers).get("X-PS-Ctx") || "");
        return new Response("ok", { status: 200 });
      },
    });
    await vm.runInContext(`
      Promise.resolve().then(() => {
        const anchor = document.createElement("span");
        document.body.appendChild(anchor);
        const inertDiv = document.createElement("div");
        inertDiv.setAttribute("href", "javascript:alert(1)");
        anchor.after(inertDiv);
      });
    `, vm1.ctx, { filename: "<anonymous>" });
    await vm.runInContext(`
      Promise.resolve().then(async () => {
        await fetch("/api/after-inert-div", { method: "POST", body: "{}" });
      });
    `, vm1.ctx, { filename: "https://app.example/home" });
    assert.ok((seen.get("/api/after-inert-div") || "").includes("ce=0"), `Pass-22 #1: Inert <div href="javascript:..."> MUST keep ce=0 (got ${seen.get("/api/after-inert-div")})`);

    await vm.runInContext(`
      Promise.resolve().then(() => {
        const navLink = document.createElement("a");
        navLink.setAttribute("href", "javascript:fetch('/api/pwn')");
        document.body.appendChild(navLink);
      });
    `, vm1.ctx, { filename: "<anonymous>" });
    await vm.runInContext(`
      Promise.resolve().then(async () => {
        await fetch("/api/after-nav-anchor", { method: "POST", body: "{}" });
      });
    `, vm1.ctx, { filename: "https://app.example/home" });
    assert.ok((seen.get("/api/after-nav-anchor") || "").includes("ce=1"), `Pass-22 #1: Executable <a href="javascript:..."> MUST latch ce=1 (got ${seen.get("/api/after-nav-anchor")})`);

    const seenBtn = new Map();
    const vm1b = mkGuardVm22({
      onFetch: (u, init) => {
        seenBtn.set(new URL(u, "https://app.example").pathname, new Headers(init && init.headers).get("X-PS-Ctx") || "");
        return new Response("ok", { status: 200 });
      },
    });
    await vm.runInContext(`
      Promise.resolve().then(() => {
        const btn = document.createElement("button");
        btn.setAttribute("formaction", "javascript:fetch('/api/pwn')");
        document.body.appendChild(btn);
      });
    `, vm1b.ctx, { filename: "<anonymous>" });
    await vm.runInContext(`
      Promise.resolve().then(async () => {
        await fetch("/api/after-btn-formaction", { method: "POST", body: "{}" });
      });
    `, vm1b.ctx, { filename: "https://app.example/home" });
    assert.ok((seenBtn.get("/api/after-btn-formaction") || "").includes("ce=1"), `Pass-22 #1: Executable <button formaction="javascript:..."> MUST latch ce=1 (got ${seenBtn.get("/api/after-btn-formaction")})`);
  }

  // (#2 & #3) Active protected XHR abort() exposes DONE (4) during readystatechange/abort/loadend then resets to UNSENT (0)
  //           (unless listener reopens!), and reopening while visible readyState is already OPENED (1) does NOT synthesize readystatechange!
  {
    const mkXhrVm = () => mkGuardVm22({
      initInlineScripts: false,
      preLoadHook: `
        class XMLHttpRequest extends EventTarget {
          constructor() {
            super();
            this._rs = 0; this._st = 0; this._stTxt = "";
            this.responseText = ""; this.response = ""; this.responseURL = ""; this.responseType = "";
            this.timeout = 0; this.withCredentials = false; this.upload = new EventTarget();
          }
          get readyState() { return this._rs; }
          get status() { return this._st; }
          get statusText() { return this._stTxt; }
          open(m, u, a = true) {
            const was = this._rs;
            this._m = m; this._u = u; this._a = a; this._rs = 1;
            if (was !== 1) this.dispatchEvent(new Event("readystatechange"));
          }
          setRequestHeader() {}
          abort() { if (this._rs !== 1) this._rs = 0; }
          getResponseHeader() { return null; }
          getAllResponseHeaders() { return ""; }
          send() { if (globalThis.__onInnerSend22) globalThis.__onInnerSend22(this); }
        }
        globalThis.XMLHttpRequest = XMLHttpRequest;
      `,
    });

    // (#2a) Abort while signing is queued -> readystatechange(4) -> abort(4) -> loadend(4) -> final readyState === 0 (UNSENT),
    //       and canceled queued XHR MUST stay canceled after handshake resumes (only a subsequent fresh XHR reaches transport)!
    const vm2 = mkXhrVm();
    const sentUrls2 = [];
    vm2.ctx.__onInnerSend22 = (inner) => {
      sentUrls2.push(inner._u);
      queueMicrotask(() => {
        inner._rs = 2; inner._st = 200; inner.dispatchEvent(new vm2.ctx.Event("readystatechange"));
        inner._rs = 4; inner.dispatchEvent(new vm2.ctx.Event("readystatechange"));
        inner.dispatchEvent(new vm2.ctx.ProgressEvent("load"));
        inner.dispatchEvent(new vm2.ctx.ProgressEvent("loadend"));
      });
    };
    let releaseHs2;
    let enteredHs2;
    const hsEntered2P = new Promise((r) => { enteredHs2 = r; });
    vm2.ctx.__hsGate = new Promise((r) => { releaseHs2 = r; });
    vm2.ctx.__onHsEnter = () => enteredHs2();
    const x2 = new vm2.ctx.XMLHttpRequest();
    const trace2 = [];
    for (const ev of ["readystatechange", "abort", "loadend"]) {
      x2.addEventListener(ev, () => trace2.push(`${ev}:${x2.readyState}:${x2.status}`));
    }
    x2.open("POST", "/api/abort-queued");
    trace2.length = 0;
    x2.send("{}");
    try {
      await wait22(hsEntered2P, 2000, "Pass-22 #2: handshake never started");
      x2.abort();
      assert.deepEqual(trace2, ["readystatechange:4:0", "abort:4:0", "loadend:4:0"], `Pass-22 #2: Active queued abort MUST expose DONE(4) across readystatechange->abort->loadend (got ${JSON.stringify(trace2)})`);
      assert.equal(x2.readyState, 0, "Pass-22 #2: Active queued abort MUST end in UNSENT (0)");
    } finally {
      vm2.ctx.__hsGate = null;
      releaseHs2();
    }
    // Wait through handshake completion and send a fresh XHR -> ONLY the fresh XHR may reach native send()!
    const x2Fresh = new vm2.ctx.XMLHttpRequest();
    const freshDone2P = new Promise((r) => x2Fresh.addEventListener("loadend", r));
    x2Fresh.open("POST", "/api/fresh-after-abort22");
    x2Fresh.send("{}");
    await wait22(freshDone2P, 2000, "Pass-22 #2: fresh XHR after handshake release never finished");
    assert.deepEqual(sentUrls2, ["https://app.example/api/fresh-after-abort22"], `Pass-22 #2: Canceled queued XHR MUST NOT reach transport after handshake resumes (got ${JSON.stringify(sentUrls2)})`);

    // (#2b) Reopening inside abort listener MUST NOT be overwritten back to UNSENT (0) and MUST suppress stale loadend!
    const vm2b = mkXhrVm();
    let releaseHs2b;
    let enteredHs2b;
    const hsEntered2bP = new Promise((r) => { enteredHs2b = r; });
    vm2b.ctx.__hsGate = new Promise((r) => { releaseHs2b = r; });
    vm2b.ctx.__onHsEnter = () => enteredHs2b();
    const x2b = new vm2b.ctx.XMLHttpRequest();
    const trace2b = [];
    x2b.addEventListener("readystatechange", () => trace2b.push(`rs:${x2b.readyState}`));
    x2b.addEventListener("abort", () => {
      trace2b.push(`abort:${x2b.readyState}`);
      x2b.open("POST", "/api/reopened-in-abort");
    });
    x2b.addEventListener("loadend", () => trace2b.push(`loadend:${x2b.readyState}`));
    x2b.open("POST", "/api/abort-reopen");
    trace2b.length = 0;
    x2b.send("{}");
    try {
      await wait22(hsEntered2bP, 2000, "Pass-22 #2b: handshake never started");
      x2b.abort();
      assert.equal(x2b.readyState, 1, "Pass-22 #2: Listener open() inside abort MUST preserve OPENED (1) and NOT reset to 0");
      assert.deepEqual(trace2b, ["rs:4", "abort:4", "rs:1"], `Pass-22 #2: Reopen inside abort MUST emit rs(1) and skip stale loadend (got ${JSON.stringify(trace2b)})`);
    } finally {
      releaseHs2b();
    }

    // (#3) Reopening an active protected XHR while visible readyState is still OPENED (1) MUST NOT emit spurious readystatechange!
    const vm3 = mkXhrVm();
    let releaseHs3;
    let enteredHs3;
    const hsEntered3P = new Promise((r) => { enteredHs3 = r; });
    vm3.ctx.__hsGate = new Promise((r) => { releaseHs3 = r; });
    vm3.ctx.__onHsEnter = () => enteredHs3();
    const x3 = new vm3.ctx.XMLHttpRequest();
    const rs3 = [];
    x3.addEventListener("readystatechange", () => rs3.push(x3.readyState));
    x3.open("POST", "/api/opened-first");
    assert.deepEqual(rs3, [1]);
    rs3.length = 0;
    x3.send("{}");
    try {
      await wait22(hsEntered3P, 2000, "Pass-22 #3: handshake never started");
      assert.equal(x3.readyState, 1, "Pass-22 #3: Visible readyState before headers arrive is still OPENED (1)");
      x3.open("POST", "/api/opened-second");
      assert.equal(x3.readyState, 1);
      assert.deepEqual(rs3, [], `Pass-22 #3: Reopening when visible readyState was already OPENED (1) MUST NOT synthesize readystatechange (got ${JSON.stringify(rs3)})`);
    } finally {
      releaseHs3();
    }
  }

  // (#4) Pre-existing detached open shadowRoot created BEFORE observer setup:
  //      (a) clean shadowRoot attached later gets observed so subsequent inline mutation latches ce=1;
  //      (b) shadowRoot already containing inline executable content attached later immediately latches ce=1!
  {
    const seen4a = new Map();
    const vm4a = mkGuardVm22({
      preLoadHook: `
        const preHostClean = document.createElement("div");
        const preSrClean = preHostClean.attachShadow({ mode: "open" });
        const innerSpan = document.createElement("span");
        preSrClean.appendChild(innerSpan);
        globalThis.__preHostClean = preHostClean;
        globalThis.__preSrClean = preSrClean;
      `,
      onFetch: (u, init) => {
        seen4a.set(new URL(u, "https://app.example").pathname, new Headers(init && init.headers).get("X-PS-Ctx") || "");
        return new Response("ok", { status: 200 });
      },
    });
    await vm.runInContext(`
      Promise.resolve().then(async () => {
        document.body.appendChild(globalThis.__preHostClean);
        await fetch("/api/sr-connect-clean", { method: "POST", body: "{}" });
        const badImg = document.createElement("img");
        badImg.setAttribute("onerror", "fetch('/api/pwn')");
        globalThis.__preSrClean.appendChild(badImg);
        await fetch("/api/sr-mutated-later", { method: "POST", body: "{}" });
      });
    `, vm4a.ctx, { filename: "https://app.example/home" });
    assert.ok((seen4a.get("/api/sr-connect-clean") || "").includes("ce=0"), `Pass-22 #4a: Connecting clean pre-existing shadow host keeps ce=0 (got ${seen4a.get("/api/sr-connect-clean")})`);
    assert.ok((seen4a.get("/api/sr-mutated-later") || "").includes("ce=1"), `Pass-22 #4a: Later inline mutation inside connected pre-existing shadowRoot MUST latch ce=1 (got ${seen4a.get("/api/sr-mutated-later")})`);

    const seen4b = new Map();
    const vm4b = mkGuardVm22({
      preLoadHook: `
        const preHostExec = document.createElement("div");
        const preSrExec = preHostExec.attachShadow({ mode: "open" });
        const badPre = document.createElement("img");
        badPre.setAttribute("onerror", "fetch('/api/pwn')");
        preSrExec.appendChild(badPre);
        globalThis.__preHostExec = preHostExec;
      `,
      onFetch: (u, init) => {
        seen4b.set(new URL(u, "https://app.example").pathname, new Headers(init && init.headers).get("X-PS-Ctx") || "");
        return new Response("ok", { status: 200 });
      },
    });
    await vm.runInContext(`
      Promise.resolve().then(() => {
        document.body.appendChild(globalThis.__preHostExec);
      });
    `, vm4b.ctx, { filename: "<anonymous>" });
    await vm.runInContext(`
      Promise.resolve().then(async () => {
        await fetch("/api/sr-connect-exec", { method: "POST", body: "{}" });
      });
    `, vm4b.ctx, { filename: "https://app.example/home" });
    assert.ok((seen4b.get("/api/sr-connect-exec") || "").includes("ce=1"), `Pass-22 #4b: Connecting pre-existing shadowRoot containing executable inline content MUST latch ce=1 (got ${seen4b.get("/api/sr-connect-exec")})`);

    // Pass-28 #9 fixture control: observing a root WITHOUT subtree:true MUST NOT queue descendant mutations!
    const noSubtreeCheck = await vm.runInContext(`
      (async () => {
        const host = document.createElement("div");
        const child = document.createElement("span");
        host.appendChild(child);
        const cbRecords = [];
        const moNoSub = new MutationObserver((recs) => cbRecords.push(...recs));
        moNoSub.observe(host, { childList: true, attributes: true });
        const cbWithSub = [];
        const moWithSub = new MutationObserver((recs) => cbWithSub.push(...recs));
        moWithSub.observe(host, { childList: true, attributes: true, subtree: true });
        child.setAttribute("onclick", "noop()");
        const grand = document.createElement("b");
        child.appendChild(grand);
        const syncNoSub = moNoSub.takeRecords().length;
        await Promise.resolve();
        moNoSub.disconnect();
        moWithSub.disconnect();
        return { syncNoSub, asyncNoSub: cbRecords.length, withSub: cbWithSub.length };
      })()
    `, vm4a.ctx);
    assert.equal(noSubtreeCheck.syncNoSub, 0, `Pass-28 #9: Observer without subtree MUST queue 0 sync descendant records (got ${noSubtreeCheck.syncNoSub})`);
    assert.equal(noSubtreeCheck.asyncNoSub, 0, `Pass-28 #9: Observer without subtree MUST deliver 0 async descendant records (got ${noSubtreeCheck.asyncNoSub})`);
    assert.equal(noSubtreeCheck.withSub, 2, `Pass-28 #9: Observer with subtree:true MUST deliver both descendant records (got ${noSubtreeCheck.withSub})`);
  }

  // (#5) Blocked request with valid HMAC whose shared-store nonce claim rejects MUST call onDetect ONCE and still propagate store error!
  {
    const detected5 = [];
    const sMap5 = new Map();
    const mw5 = createProxySnareMiddleware({
      mode: "strict",
      secret: "pass22-ondetect-store-err-32byte",
      protectedPaths: ["/api"],
      store: {
        supportsAbortSignal: true,
        async get(k) { return sMap5.get(k) || null; },
        async set(k, v) { sMap5.set(k, v); },
        async setIfNotExists(k) {
          if (String(k).startsWith("ps:nonce:")) throw new Error("REDIS_OUTAGE_NONCE");
          return true;
        },
      },
      onDetect: (ev) => detected5.push(ev),
    });
    const s5 = mw5.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    sMap5.set(`ps:sess:${s5.sessionId}`, mw5.engine.exportSessionRecord(s5.sessionId));
    const ts5 = String(Date.now());
    const ctx5 = "ce=1;cdp=0;ug=0;ga=0;ik=0"; // valid HMAC, blocked by ce=1!
    const prf5 = mw5.engine.signRequest({
      sessionKeyHex: s5.sessionKeyHex, method: "POST", pathWithQuery: "/api/blocked-outage",
      body: "{}", seq: 1, ts: ts5, nonce: "p22_outage_nonce_1", canary: s5.canary, ctx: ctx5,
    });
    const res5 = { status: 200, headersSent: false, hdrs: {}, setHeader(k, v) { this.hdrs[k.toLowerCase()] = v; }, getHeader(k) { return this.hdrs[k.toLowerCase()] || ""; }, writeHead(c) { this.status = c; }, end() {} };
    let nextErr5 = null;
    await mw5(
      {
        method: "POST", url: "/api/blocked-outage", socket: { remoteAddress: "127.0.0.1" },
        headers: {
          "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
          "content-type": "application/json", "x-ps-session": s5.sessionId, "x-ps-seq": "1",
          "x-ps-ts": ts5, "x-ps-nonce": "p22_outage_nonce_1", "x-ps-canary": s5.canary, "x-ps-proof": prf5, "x-ps-ctx": ctx5,
        },
        _body: true, body: {}, rawBody: Buffer.from("{}"),
      },
      res5,
      (e) => { nextErr5 = e; }
    );
    assert.ok(nextErr5 && /REDIS_OUTAGE_NONCE/.test(String(nextErr5.message || nextErr5)), "Pass-22 #5: Store outage on nonce claim MUST still propagate error");
    assert.equal(detected5.length, 1, `Pass-22 #5: Blocked valid-HMAC request MUST emit onDetect exactly once despite store outage (got ${detected5.length})`);
    assert.equal(detected5[0].blocked, true);
  }

  // (#6) get/set-only store MUST be rejected unless singleWorkerStore: true is explicitly configured!
  {
    const map6 = new Map();
    const basicStore = {
      supportsAbortSignal: true,
      async get(k) { return map6.get(k) || null; },
      async set(k, v) { map6.set(k, v); },
    };
    assert.throws(
      () => createProxySnareMiddleware({ mode: "strict", secret: "pass22-atomic-req-secret-32byte!", store: basicStore }),
      /atomic conditional commit primitive|singleWorkerStore/i,
      "Pass-22 #6: get/set-only store MUST be rejected in multi-worker mode"
    );
    const mwSingle = createProxySnareMiddleware({
      mode: "strict",
      secret: "pass22-atomic-req-secret-32byte!",
      protectedPaths: ["/api"],
      store: basicStore,
      singleWorkerStore: true,
    });
    const s6 = mwSingle.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    map6.set(`ps:sess:${s6.sessionId}`, mwSingle.engine.exportSessionRecord(s6.sessionId));
    const ts6 = String(Date.now());
    const prf6 = mwSingle.engine.signRequest({
      sessionKeyHex: s6.sessionKeyHex, method: "POST", pathWithQuery: "/api/single-worker",
      body: "{}", seq: 1, ts: ts6, nonce: "p22_single_w_nonce", canary: s6.canary, ctx: "ce=0;cdp=0;ug=0;ga=0;ik=0",
    });
    const res6 = { status: 200, headersSent: false, hdrs: {}, setHeader(k, v) { this.hdrs[k.toLowerCase()] = v; }, getHeader(k) { return this.hdrs[k.toLowerCase()] || ""; }, writeHead(c) { this.status = c; }, end() {} };
    let dispatched6 = false;
    await mwSingle(
      {
        method: "POST", url: "/api/single-worker", socket: { remoteAddress: "127.0.0.1" },
        headers: {
          "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
          "content-type": "application/json", "x-ps-session": s6.sessionId, "x-ps-seq": "1",
          "x-ps-ts": ts6, "x-ps-nonce": "p22_single_w_nonce", "x-ps-canary": s6.canary, "x-ps-proof": prf6, "x-ps-ctx": "ce=0;cdp=0;ug=0;ga=0;ik=0",
        },
        _body: true, body: {}, rawBody: Buffer.from("{}"),
      },
      res6,
      (e) => { if (!e) dispatched6 = true; }
    );
    assert.equal(dispatched6, true, "Pass-22 #6: Explicit singleWorkerStore: true MUST allow get/set-only store");
    assert.ok(res6.hdrs["x-ps-next-canary"]);
  }

  // (#8) Edge-journal commit with missing shared head restores head FIRST (or re-handshakes cleanly without orphan edge if restoration fails)!
  {
    const mkReq8 = (eng, s, seq, nonce, canary) => {
      const ts = String(Date.now());
      const prf = eng.signRequest({
        sessionKeyHex: s.sessionKeyHex, method: "POST", pathWithQuery: "/api/head-restore",
        body: "{}", seq, ts, nonce, canary, ctx: "ce=0;cdp=0;ug=0;ga=0;ik=0",
      });
      return {
        method: "POST", url: "/api/head-restore", socket: { remoteAddress: "127.0.0.1" },
        headers: {
          "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
          "content-type": "application/json", "x-ps-session": s.sessionId, "x-ps-seq": String(seq),
          "x-ps-ts": ts, "x-ps-nonce": nonce, "x-ps-canary": canary, "x-ps-proof": prf, "x-ps-ctx": "ce=0;cdp=0;ug=0;ga=0;ik=0",
        },
        _body: true, body: {}, rawBody: Buffer.from("{}"),
      };
    };
    const mkRes8 = () => ({ status: 200, headersSent: false, hdrs: {}, setHeader(k, v) { this.hdrs[k.toLowerCase()] = v; }, getHeader(k) { return this.hdrs[k.toLowerCase()] || ""; }, writeHead(c) { this.status = c; }, end() {} });

    // (8a) Head missing & restoration throws -> MUST return 403 + X-PS-Rehandshake: 1 with ZERO orphaned :next: edge!
    const map8a = new Map();
    const mw8a = createProxySnareMiddleware({
      mode: "strict", secret: "pass22-head-restore-fail-32bytes", protectedPaths: ["/api"],
      store: {
        supportsAbortSignal: true,
        async get(k) { const v = map8a.get(k); return v ? structuredClone(v) : null; },
        async set(k, v) { map8a.set(k, structuredClone(v)); },
        async setIfNotExists(k, v) {
          if (String(k).startsWith("ps:sess:") && !String(k).includes(":next:")) throw new Error("HEAD_RESTORE_FAILED");
          if (map8a.has(k)) return false;
          map8a.set(k, structuredClone(v));
          return true;
        },
      },
    });
    const s8a = mw8a.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    // Intentionally omit ps:sess:<sid> from map8a (evicted shared head while worker still holds local session)!
    const r8a = mkRes8();
    let d8a = false;
    await mw8a(mkReq8(mw8a.engine, s8a, 1, "p22_h8a_nonce_1", s8a.canary), r8a, (e) => { if (!e) d8a = true; });
    assert.equal(d8a, false, "Pass-22 #8a: Unrecoverable missing head MUST NOT dispatch");
    assert.equal(r8a.status, 403);
    assert.equal(r8a.hdrs["x-ps-rehandshake"], "1");
    assert.equal(r8a.hdrs["x-ps-next-canary"], undefined);
    assert.deepEqual([...map8a.keys()].filter((k) => k.includes(":next:")), [], "Pass-22 #8a: Failed head restoration MUST NOT leave orphaned :next: edge");

    // (8b) Head missing -> restored via setIfNotExists(sessKey, liveRec) -> later set(sessKey, nextRec) fails ->
    //      cold Worker B STILL recovers full keyB64 + rotated canary from restored head + edge!
    const map8b = new Map();
    let failSetHead8b = true;
    const store8b = {
      supportsAbortSignal: true,
      async get(k) { const v = map8b.get(k); return v ? structuredClone(v) : null; },
      async set(k, v) {
        if (failSetHead8b && String(k).startsWith("ps:sess:") && !String(k).includes(":next:")) throw new Error("HEAD_UPDATE_FAILED");
        map8b.set(k, structuredClone(v));
      },
      async setIfNotExists(k, v) {
        if (map8b.has(k)) return false;
        map8b.set(k, structuredClone(v));
        return true;
      },
    };
    const sec8b = "pass22-head-restore-ok-32bytes!!";
    const mw8b1 = createProxySnareMiddleware({ mode: "strict", secret: sec8b, protectedPaths: ["/api"], store: store8b });
    const mw8b2 = createProxySnareMiddleware({ mode: "strict", secret: sec8b, protectedPaths: ["/api"], store: store8b });
    const s8b = mw8b1.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    // Shared head missing initially; worker 1 restores head before claiming edge, then head-advance fails
    const r8b1 = mkRes8();
    let d8b1 = false;
    await mw8b1(mkReq8(mw8b1.engine, s8b, 1, "p22_h8b_nonce_1", s8b.canary), r8b1, (e) => { if (!e) d8b1 = true; });
    assert.equal(d8b1, true, "Pass-22 #8b: Commit with restored shared head MUST succeed");
    const c1 = r8b1.hdrs["x-ps-next-canary"];
    assert.ok(c1 && map8b.has(`ps:sess:${s8b.sessionId}`), "Pass-22 #8b: Starting snapshot MUST exist durably in store");
    failSetHead8b = false;
    const r8b2 = mkRes8();
    let d8b2 = false;
    await mw8b2(mkReq8(mw8b1.engine, s8b, 2, "p22_h8b_nonce_2", c1), r8b2, (e) => { if (!e) d8b2 = true; });
    assert.equal(d8b2, true, "Pass-22 #8b: Cold Worker B MUST recover session from restored head + durable edge");
  }

  // (#9) compareAndSet confirming AFTER session expiry MUST NOT acknowledge or dispatch (routes to re-handshake)!
  {
    const origNow = Date.now;
    let fakeNow9 = origNow();
    Date.now = () => fakeNow9;
    try {
      const casMap9 = new Map();
      let casEntered;
      let casRelease;
      const casEnteredP = new Promise((r) => { casEntered = r; });
      const casGate = new Promise((r) => { casRelease = r; });
      const mwCas9 = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass22-cas-expiry-recheck-32byte",
        protectedPaths: ["/api"],
        sessionTtlMs: 45,
        store: {
          supportsAbortSignal: true,
          async get(k) { const v = casMap9.get(k); return v ? structuredClone(v) : null; },
          async set(k, v) { casMap9.set(k, structuredClone(v)); },
          async setIfNotExists(k, v) { if (casMap9.has(k)) return false; casMap9.set(k, structuredClone(v)); return true; },
          async compareAndSet(k, expectedPrev, v) {
            casEntered();
            await casGate;
            const cur = casMap9.get(k) || null;
            if ((cur ? cur.lastSeq : -1) !== (expectedPrev ? expectedPrev.lastSeq : -1)) return false;
            casMap9.set(k, structuredClone(v));
            return true;
          },
        },
      });
      const s9 = mwCas9.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      casMap9.set(`ps:sess:${s9.sessionId}`, structuredClone(mwCas9.engine.exportSessionRecord(s9.sessionId)));
      const ts9 = String(Date.now());
      const prf9 = mwCas9.engine.signRequest({
        sessionKeyHex: s9.sessionKeyHex, method: "POST", pathWithQuery: "/api/cas-exp",
        body: "{}", seq: 1, ts: ts9, nonce: "p22_cas_exp_nonce", canary: s9.canary, ctx: "ce=0;cdp=0;ug=0;ga=0;ik=0",
      });
      const res9 = { status: 200, headersSent: false, hdrs: {}, setHeader(k, v) { this.hdrs[k.toLowerCase()] = v; }, getHeader(k) { return this.hdrs[k.toLowerCase()] || ""; }, writeHead(c) { this.status = c; }, end() {} };
      let d9 = false;
      const p9 = mwCas9(
        {
          method: "POST", url: "/api/cas-exp", socket: { remoteAddress: "127.0.0.1" },
          headers: {
            "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
            "content-type": "application/json", "x-ps-session": s9.sessionId, "x-ps-seq": "1",
            "x-ps-ts": ts9, "x-ps-nonce": "p22_cas_exp_nonce", "x-ps-canary": s9.canary, "x-ps-proof": prf9, "x-ps-ctx": "ce=0;cdp=0;ug=0;ga=0;ik=0",
          },
          _body: true, body: {}, rawBody: Buffer.from("{}"),
        },
        res9,
        (e) => { if (!e) d9 = true; }
      );
      try {
        await wait22(casEnteredP, 2000, "Pass-22 #9: CAS never entered");
        fakeNow9 += 100; // Expire session while compareAndSet is pending!
      } finally {
        casRelease();
      }
      await p9;
      assert.equal(d9, false, "Pass-22 #9: CAS confirming after expiry MUST NOT dispatch");
      assert.equal(res9.status, 403);
      assert.equal(res9.hdrs["x-ps-rehandshake"], "1", "Pass-22 #9: Expired CAS confirmation MUST route to re-handshake");
      assert.equal(res9.hdrs["x-ps-next-canary"], undefined);
      assert.equal(res9.hdrs["x-ps-canary-ack"], undefined);
    } finally {
      Date.now = origNow;
    }
  }

  // (#10) setIfNewer returning null or undefined MUST be treated as conflict (never importing unwritten snapshot or acknowledging canary)!
  for (const nonSuccessVal of [null, undefined, false]) {
    const map10 = new Map();
    const sinCalls = [];
    const mw10 = createProxySnareMiddleware({
      mode: "strict",
      secret: "pass22-setifnewer-null-32bytes!!",
      protectedPaths: ["/api"],
      store: {
        supportsAbortSignal: true,
        async get(k) { const v = map10.get(k); return v ? structuredClone(v) : null; },
        async set(k, v) { map10.set(k, structuredClone(v)); },
        async setIfNotExists(k, v) {
          if (map10.has(k)) return false;
          map10.set(k, structuredClone(v));
          return true;
        },
        async setIfNewer(k, v, _ttlMs, expectedPrev) {
          sinCalls.push({ key: k, lastSeq: v && v.lastSeq, expectedPrev });
          return nonSuccessVal;
        },
      },
    });
    const s10 = mw10.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    map10.set(`ps:sess:${s10.sessionId}`, structuredClone(mw10.engine.exportSessionRecord(s10.sessionId)));
    const ts10 = String(Date.now());
    const prf10 = mw10.engine.signRequest({
      sessionKeyHex: s10.sessionKeyHex, method: "POST", pathWithQuery: "/api/setifnewer-conflict",
      body: "{}", seq: 1, ts: ts10, nonce: `p22_sin_${String(nonSuccessVal)}`, canary: s10.canary, ctx: "ce=0;cdp=0;ug=0;ga=0;ik=0",
    });
    const res10 = { status: 200, headersSent: false, hdrs: {}, setHeader(k, v) { this.hdrs[k.toLowerCase()] = v; }, getHeader(k) { return this.hdrs[k.toLowerCase()] || ""; }, writeHead(c) { this.status = c; }, end() {} };
    let d10 = false;
    await mw10(
      {
        method: "POST", url: "/api/setifnewer-conflict", socket: { remoteAddress: "127.0.0.1" },
        headers: {
          "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
          "content-type": "application/json", "x-ps-session": s10.sessionId, "x-ps-seq": "1",
          "x-ps-ts": ts10, "x-ps-nonce": `p22_sin_${String(nonSuccessVal)}`, "x-ps-canary": s10.canary, "x-ps-proof": prf10, "x-ps-ctx": "ce=0;cdp=0;ug=0;ga=0;ik=0",
        },
        _body: true, body: {}, rawBody: Buffer.from("{}"),
      },
      res10,
      (e) => { if (!e) d10 = true; }
    );
    assert.equal(sinCalls.length, 1, `Pass-23 #8 (${String(nonSuccessVal)}): Request MUST reach setIfNewer commit path`);
    assert.equal(sinCalls[0].lastSeq, 1, `Pass-23 #8 (${String(nonSuccessVal)}): setIfNewer MUST receive proposed lastSeq=1`);
    assert.equal(sinCalls[0].expectedPrev && sinCalls[0].expectedPrev.lastSeq, 0, `Pass-23 #8 (${String(nonSuccessVal)}): setIfNewer MUST receive predecessor lastSeq=0`);
    assert.equal(sinCalls[0].expectedPrev && sinCalls[0].expectedPrev.canary, s10.canary, `Pass-23 #8 (${String(nonSuccessVal)}): setIfNewer MUST receive predecessor canary`);
    assert.equal(d10, false, `Pass-22 #10 (${String(nonSuccessVal)}): Non-success setIfNewer MUST reject as conflict`);
    assert.equal(res10.status, 403);
    assert.equal(res10.hdrs["x-ps-next-canary"], undefined, `Pass-22 #10 (${String(nonSuccessVal)}): Must NOT acknowledge unwritten canary`);
    assert.equal(mw10.engine.exportSessionRecord(s10.sessionId).lastSeq, 0, `Pass-22 #10 (${String(nonSuccessVal)}): Must NOT import unwritten snapshot into local engine`);
  }
});

test("44. Pass-23 audit regressions (upload abort/loadend lifecycle on abort + reopen guard, timeout clears statusText/responseURL, verified Element.before/after/replaceWith provenance, native OPENED reopen under stopImmediatePropagation, standard JS classic script MIME types, atomic multi-worker nonce claims for compareAndSet-only stores)", async () => {
  const { buildBrowserGuardScript } = require("../src/browser-guard.js");

  const wait23 = (p, ms, msg) => new Promise((res, rej) => {
    const t = setTimeout(() => rej(new Error(msg)), ms);
    p.then((v) => { clearTimeout(t); res(v); }, (e) => { clearTimeout(t); rej(e); });
  });

  const mkGuardVm23 = ({ preLoadHook = "", initInlineScripts = true, initScriptType = null, rtEntries = [], onFetch = null } = {}) => {
    const eng = createProxySnareEngine({
      mode: "strict",
      secret: "pass23-guard-vm-secret-32bytes!!",
      protectedPaths: ["/api"],
      handshakePowBits: 0,
    });
    const src = buildBrowserGuardScript({
      mode: "strict",
      protectedPaths: ["/api"],
      basePath: "/__proxysnare",
      serverVerifyPubB64: eng.serverVerifyPubB64,
      allowDevTools: false,
      blockCdpActive: false,
      blockConsoleEval: true,
      requireGuardIntegrity: false,
    });
    const ctx = vm.createContext({
      window: null, self: null, globalThis: null,
      console: { log() {}, warn() {}, error() {}, debug() {} },
      setTimeout, clearTimeout, queueMicrotask,
      URL, URLSearchParams, TextEncoder, TextDecoder, Headers, Request, Response,
      crypto: globalThis.crypto,
      SubtleCrypto: globalThis.SubtleCrypto || Object.getPrototypeOf(globalThis.crypto.subtle).constructor,
      performance: { now: () => Date.now(), getEntriesByType: (t) => (t === "resource" ? rtEntries : []) },
      location: { origin: "https://app.example", href: "https://app.example/home", pathname: "/home", search: "", hash: "" },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8, languages: ["en-US"] },
    });
    ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
    const bootScript = `
      const _origFnToStr = Function.prototype.toString;
      const _nativeRefs = new Set();
      const _domNativeNames = new Set([
        "Event", "ProgressEvent", "EventTarget", "Node", "CharacterData", "Text", "Document", "DocumentFragment",
        "Element", "HTMLElement", "HTMLIFrameElement", "MutationObserver", "XMLHttpRequest", "fetch",
        "observe", "takeRecords", "disconnect",
        "appendChild", "insertBefore", "removeChild", "replaceChild", "append", "prepend", "before", "after", "replaceWith",
        "attachShadow", "getAttribute", "setAttribute", "getAttributeNames", "getElementsByTagName",
        "querySelector", "querySelectorAll", "createElement", "contains", "remove",
        "addEventListener", "removeEventListener", "dispatchEvent", "stopImmediatePropagation",
        "open", "send", "abort", "setRequestHeader", "overrideMimeType", "getResponseHeader", "getAllResponseHeaders",
        "get shadowRoot", "get attributes", "get children", "get childElementCount", "get readyState",
        "get status", "get statusText", "get responseURL", "get responseText", "get response",
        "get contentWindow", "get documentElement", "get origin", "get pathname", "get stack",
        "get headers", "get redirected", "get url", "get type",
        "now", "getEntriesByType", "debug", "encode", "decode", "toString",
        "TextEncoder", "TextDecoder", "Headers", "Request", "Response", "URL", "URLSearchParams",
        "set", "get", "has", "delete", "clone", "json", "text", "arrayBuffer",
      ]);
      Function.prototype.toString = function toString() {
        if (typeof this === "function" && (_nativeRefs.has(this) || _domNativeNames.has(this.name) || this === Function.prototype.toString)) {
          return "function " + (this.name || "") + "() { [native code] }";
        }
        return _origFnToStr.call(this);
      };
      globalThis._nativeRefs = _nativeRefs;
      const _observers = [];
      class Event {
        constructor(t) { this.type = t; this._stopImm = false; }
        stopImmediatePropagation() { this._stopImm = true; }
      }
      class ProgressEvent extends Event { constructor(t, i = {}) { super(t); Object.assign(this, i); } }
      class EventTarget {
        constructor() { this._l = new Map(); }
        addEventListener(t, fn, opts) {
          if (typeof fn !== "function") return;
          const capture = Boolean(typeof opts === "boolean" ? opts : opts && opts.capture);
          if (!this._l.has(t)) this._l.set(t, []);
          this._l.get(t).push({ fn, capture });
        }
        removeEventListener(t, fn, opts) {
          const capture = Boolean(typeof opts === "boolean" ? opts : opts && opts.capture);
          if (this._l.has(t)) this._l.set(t, this._l.get(t).filter((x) => !(x.fn === fn && x.capture === capture)));
        }
        dispatchEvent(ev) {
          const entries = (this._l.get(ev.type) || []).slice();
          for (const e of entries) {
            if (!e.capture) continue;
            if (ev._stopImm) break;
            e.fn.call(this, ev);
          }
          if (!ev._stopImm) {
            const h = this["on" + ev.type];
            if (typeof h === "function") h.call(this, ev);
          }
          for (const e of entries) {
            if (e.capture) continue;
            if (ev._stopImm) break;
            e.fn.call(this, ev);
          }
          return true;
        }
      }
      const _emitMut = (_root, rec) => {
        const tgt = rec && rec.target;
        for (const mo of _observers) {
          let matchedOpts = null;
          for (const [obsRoot, opts] of mo._roots.entries()) {
            const nodeMatch = obsRoot === tgt || (opts.subtree && typeof obsRoot.contains === "function" && obsRoot.contains(tgt));
            if (!nodeMatch) continue;
            if (rec.type === "childList" && !opts.childList) continue;
            if (rec.type === "attributes" && (!opts.attributes || (opts.attributeFilter && !opts.attributeFilter.includes(rec.attributeName)))) continue;
            if (rec.type === "characterData" && !opts.characterData) continue;
            matchedOpts = opts;
            break;
          }
          if (!matchedOpts) continue;
          const outRec = rec.type === "attributes" && !matchedOpts.attributeOldValue ? { ...rec, oldValue: null } : rec;
          mo._queue.push(outRec);
          if (!mo._scheduled) {
            mo._scheduled = true;
            queueMicrotask(() => {
              mo._scheduled = false;
              if (mo._roots.size === 0 || mo._queue.length === 0) return;
              const batch = mo._queue.splice(0);
              mo._cb(batch, mo);
            });
          }
        }
      };
      const _findRoot = (n) => { let c = n; while (c && c.parentNode) c = c.parentNode; return c; };
      class Node extends EventTarget {
        constructor(nt) { super(); this.nodeType = nt; this.childNodes = []; this.parentNode = null; }
        get children() { return this.childNodes.filter((c) => c.nodeType === 1); }
        get childElementCount() { return this.children.length; }
        appendChild(ch) { return this.insertBefore(ch, null); }
        insertBefore(ch, ref) {
          const added = ch && ch.nodeType === 11 ? ch.childNodes.slice() : [ch];
          if (ch && ch.nodeType === 11) ch.childNodes.length = 0;
          const idx = ref ? this.childNodes.indexOf(ref) : -1;
          for (const item of added) {
            if (item.parentNode) item.remove();
            item.parentNode = this;
          }
          if (idx >= 0) this.childNodes.splice(idx, 0, ...added);
          else this.childNodes.push(...added);
          if (added.length > 0) _emitMut(_findRoot(this), { type: "childList", target: this, addedNodes: added, removedNodes: [] });
          return ch;
        }
        removeChild(ch) {
          const idx = this.childNodes.indexOf(ch);
          if (idx >= 0) {
            this.childNodes.splice(idx, 1);
            ch.parentNode = null;
            _emitMut(_findRoot(this), { type: "childList", target: this, addedNodes: [], removedNodes: [ch] });
          }
          return ch;
        }
        contains(o) {
          if (o === this) return true;
          for (const c of this.childNodes) if (c.contains && c.contains(o)) return true;
          return false;
        }
        remove() { if (this.parentNode) this.parentNode.removeChild(this); }
      }
      class CharacterData extends Node {
        constructor(data) { super(3); this.data = String(data || ""); }
        before(...nodes) {
          if (!this.parentNode) return;
          const p = this.parentNode;
          for (const nd of nodes) p.insertBefore(nd, this);
        }
        after(...nodes) {
          if (!this.parentNode) return;
          const p = this.parentNode;
          const next = p.childNodes[p.childNodes.indexOf(this) + 1] || null;
          for (const nd of nodes) p.insertBefore(nd, next);
        }
        replaceWith(...nodes) {
          if (!this.parentNode) return;
          const p = this.parentNode;
          const idx = p.childNodes.indexOf(this);
          const added = [];
          for (const nd of nodes) {
            if (nd.parentNode) nd.remove();
            nd.parentNode = p;
            added.push(nd);
          }
          p.childNodes.splice(idx, 1, ...added);
          this.parentNode = null;
          _emitMut(_findRoot(p), { type: "childList", target: p, addedNodes: added, removedNodes: [this] });
        }
      }
      class DocumentFragment extends Node {
        constructor() { super(11); }
        querySelectorAll() { return []; }
      }
      class Element extends Node {
        constructor(tag) {
          super(1);
          this.tagName = String(tag).toUpperCase();
          this.localName = String(tag).toLowerCase();
          this.style = {};
          this._attrs = new Map();
          this._sr = null;
        }
        get shadowRoot() { return this._sr; }
        get attributes() { return [...this._attrs.entries()].map(([name, value]) => ({ name, value })); }
        getAttributeNames() { return [...this._attrs.keys()]; }
        getAttribute(n) { const k = String(n).toLowerCase(); return this._attrs.has(k) ? this._attrs.get(k) : null; }
        setAttribute(n, v) {
          const k = String(n).toLowerCase();
          const oldValue = this._attrs.has(k) ? this._attrs.get(k) : null;
          this._attrs.set(k, String(v));
          _emitMut(_findRoot(this), { type: "attributes", target: this, attributeName: k, oldValue });
        }
        before(...nodes) {
          if (!this.parentNode) return;
          const p = this.parentNode;
          const idx = p.childNodes.indexOf(this);
          const added = [];
          for (const nd of nodes) {
            if (nd.parentNode) nd.remove();
            nd.parentNode = p;
            added.push(nd);
          }
          p.childNodes.splice(idx, 0, ...added);
          if (added.length > 0) _emitMut(_findRoot(p), { type: "childList", target: p, addedNodes: added, removedNodes: [] });
        }
        after(...nodes) {
          if (!this.parentNode) return;
          const p = this.parentNode;
          const idx = p.childNodes.indexOf(this);
          const added = [];
          for (const nd of nodes) {
            if (nd.parentNode) nd.remove();
            nd.parentNode = p;
            added.push(nd);
          }
          p.childNodes.splice(idx + 1, 0, ...added);
          if (added.length > 0) _emitMut(_findRoot(p), { type: "childList", target: p, addedNodes: added, removedNodes: [] });
        }
        replaceWith(...nodes) {
          if (!this.parentNode) return;
          const p = this.parentNode;
          const idx = p.childNodes.indexOf(this);
          const added = [];
          for (const nd of nodes) {
            if (nd.parentNode) nd.remove();
            nd.parentNode = p;
            added.push(nd);
          }
          p.childNodes.splice(idx, 1, ...added);
          this.parentNode = null;
          _emitMut(_findRoot(p), { type: "childList", target: p, addedNodes: added, removedNodes: [this] });
        }
        attachShadow(init) {
          const sr = new DocumentFragment();
          sr.mode = (init && init.mode) || "open";
          sr.host = this;
          if (sr.mode === "open") this._sr = sr;
          return sr;
        }
        getElementsByTagName(t) {
          const out = [];
          const want = String(t).toUpperCase();
          const walk = (n) => {
            for (const c of n.children || []) {
              if (want === "*" || c.tagName === want) out.push(c);
              walk(c);
            }
          };
          walk(this);
          return out;
        }
      }
      class HTMLElement extends Element {}
      class HTMLIFrameElement extends HTMLElement {
        constructor() { super("iframe"); }
        get contentWindow() { return globalThis.__ifrWin23; }
      }
      class MutationObserver {
        constructor(cb) { this._cb = cb; this._roots = new Map(); this._queue = []; this._scheduled = false; _observers.push(this); }
        observe(root, opts = {}) {
          if (!root) return;
          this._roots.set(root, {
            childList: Boolean(opts && opts.childList),
            attributes: Boolean(opts && (opts.attributes || opts.attributeOldValue || opts.attributeFilter)),
            characterData: Boolean(opts && (opts.characterData || opts.characterDataOldValue)),
            subtree: Boolean(opts && opts.subtree),
            attributeOldValue: Boolean(opts && opts.attributeOldValue),
            attributeFilter: Array.isArray(opts && opts.attributeFilter) ? opts.attributeFilter.slice() : null,
          });
        }
        takeRecords() { const q = this._queue.slice(); this._queue.length = 0; return q; }
        disconnect() { this._roots.clear(); this._queue.length = 0; }
      }
      class Document extends Node {
        constructor() {
          super(9);
          this.readyState = "complete";
          this.baseURI = "https://app.example/home";
          this._docEl = new HTMLElement("html");
          this._docEl.parentNode = this;
          this.childNodes.push(this._docEl);
          this.body = new HTMLElement("body");
          this._docEl.appendChild(this.body);
          this.currentScript = null;
          this._initScriptEl = new HTMLElement("script");
          this._initScriptEl.textContent = "window.__inlineApp = 1;";
          if (${JSON.stringify(initScriptType)} !== null) this._initScriptEl.setAttribute("type", ${JSON.stringify(initScriptType)});
          if (${JSON.stringify(initInlineScripts)}) this.body.appendChild(this._initScriptEl);
        }
        get documentElement() { return this._docEl; }
        createElement(t) { return String(t).toLowerCase() === "iframe" ? new HTMLIFrameElement() : new HTMLElement(t); }
        querySelector() { return null; }
        querySelectorAll(sel) {
          if (sel === "script:not([src])") return ${JSON.stringify(initInlineScripts)} ? [this._initScriptEl] : [];
          return this._docEl.getElementsByTagName("*");
        }
      }
      const document = new Document();
      globalThis.Event = Event;
      globalThis.ProgressEvent = ProgressEvent;
      globalThis.EventTarget = EventTarget;
      globalThis.Node = Node;
      globalThis.CharacterData = CharacterData;
      globalThis.Document = Document;
      globalThis.DocumentFragment = DocumentFragment;
      globalThis.Element = Element;
      globalThis.HTMLElement = HTMLElement;
      globalThis.HTMLIFrameElement = HTMLIFrameElement;
      globalThis.MutationObserver = MutationObserver;
      globalThis.document = document;
      globalThis.addEventListener = () => {};
      globalThis.removeEventListener = () => {};
      ${preLoadHook}
    `;
    const ifrWin23 = vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && globalThis.__isOk(this)) return "function " + (this.name || "") + "() { [native code] }";
          return orig.call(this);
        };
        return globalThis;
      })();`,
      vm.createContext({
        console: ctx.console,
        TextEncoder,
        Headers,
        Response,
        setTimeout,
        clearTimeout,
        __isOk: (fn) => Boolean(ctx._nativeRefs && ctx._nativeRefs.has(fn)) || new Set([
          "Event", "ProgressEvent", "EventTarget", "Node", "CharacterData", "Document", "DocumentFragment",
          "Element", "HTMLElement", "HTMLIFrameElement", "MutationObserver", "XMLHttpRequest", "fetch",
          "observe", "takeRecords", "disconnect",
          "appendChild", "insertBefore", "removeChild", "before", "after", "replaceWith", "attachShadow",
          "getAttribute", "setAttribute", "getAttributeNames", "getElementsByTagName", "querySelector",
          "querySelectorAll", "createElement", "contains", "remove",
          "addEventListener", "removeEventListener", "dispatchEvent", "stopImmediatePropagation",
          "open", "send", "abort", "setRequestHeader", "overrideMimeType", "getResponseHeader", "getAllResponseHeaders",
          "get shadowRoot", "get attributes", "get children", "get childElementCount", "get readyState",
          "get status", "get statusText", "get responseURL", "get responseText", "get response",
          "get contentWindow", "get documentElement", "get origin", "get pathname", "get stack",
          "get headers", "get redirected", "get url", "get type",
          "now", "getEntriesByType", "debug", "encode", "decode", "toString",
          "TextEncoder", "TextDecoder", "Headers", "Request", "Response", "URL", "URLSearchParams",
          "set", "get", "has", "delete", "append", "clone", "json", "text", "arrayBuffer",
          "generateKey", "exportKey", "importKey", "deriveBits", "deriveKey", "verify", "sign", "digest", "getRandomValues",
          "setTimeout", "clearTimeout",
        ]).has(fn.name),
      })
    );
    ctx.__ifrWin23 = ifrWin23;
    vm.runInContext(bootScript, ctx, { filename: "https://app.example/home" });
    ifrWin23.Event = ctx.Event;
    ifrWin23.EventTarget = ctx.EventTarget;
    ifrWin23.MutationObserver = ctx.MutationObserver;
    ctx.__hostFetch = async (input, init) => {
      const urlStr = typeof input === "string" ? input : input.url;
      if (urlStr.endsWith("/__proxysnare/boot")) {
        const b = eng.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
        return new Response(JSON.stringify(b), { status: 200, headers: { "content-type": "application/json" } });
      }
      if (urlStr.endsWith("/__proxysnare/handshake")) {
        const payload = JSON.parse(String((init && init.body) || "{}"));
        const hsBind = crypto.createHash("sha256").update(`${payload.guardHash || ""}|${payload.cdpActive ? "1" : "0"}|${payload.browserProof?.d || ""}`).digest("hex");
        const s = eng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: payload.clientPubB64, bootToken: payload.bootToken, hsBind });
        return new Response(JSON.stringify(s), { status: 200, headers: { "content-type": "application/json" } });
      }
      if (onFetch) return onFetch(urlStr, init);
      return new Response("ok", { status: 200 });
    };
    vm.runInContext(`
      globalThis.fetch = function fetch(input, init) { return globalThis.__hostFetch(input, init); };
      _nativeRefs.add(globalThis.fetch);
    `, ctx);
    vm.runInContext(src, ctx, { filename: "https://app.example/__proxysnare/guard.js" });
    return { ctx };
  };

  const xhrClassSrc = `
    class XMLHttpRequest extends EventTarget {
      constructor() {
        super();
        this._rs = 0; this._st = 0; this._stTxt = ""; this._url = "";
        this._respText = ""; this._resp = ""; this.responseType = "";
        this.timeout = 0; this.withCredentials = false; this.upload = new EventTarget();
      }
      get readyState() { return this._rs; }
      get status() { return this._st; }
      get statusText() { return this._stTxt; }
      get responseURL() { return this._url; }
      get responseText() { return this._respText; }
      get response() { return this._resp; }
      open(m, u, a = true) {
        const was = this._rs;
        this._m = m; this._u = u; this._a = a; this._rs = 1;
        this._st = 0; this._stTxt = ""; this._url = ""; this._respText = ""; this._resp = "";
        if (was !== 1) this.dispatchEvent(new Event("readystatechange"));
      }
      setRequestHeader() {}
      abort() { if (this._rs !== 1) this._rs = 0; }
      getResponseHeader() { return null; }
      getAllResponseHeaders() { return ""; }
      send(body) { if (globalThis.__onInnerSend23) globalThis.__onInnerSend23(this, body); }
    }
    globalThis.XMLHttpRequest = XMLHttpRequest;
  `;

  // (#1) Aborting an active protected XHR upload dispatches upload.abort -> upload.loadend (and suppresses remaining events if reopened inside upload.abort; never duplicates after upload already finished!)
  {
    const vm1 = mkGuardVm23({ initInlineScripts: false, preLoadHook: xhrClassSrc });
    let inner1 = null;
    let innerSentRes;
    const innerSentP = new Promise((r) => { innerSentRes = r; });
    vm1.ctx.__onInnerSend23 = (inst) => {
      inner1 = inst;
      innerSentRes(inst);
    };
    const x1 = new vm1.ctx.XMLHttpRequest();
    const trace1 = [];
    for (const ev of ["readystatechange", "abort", "loadend"]) {
      x1.addEventListener(ev, () => trace1.push(`xhr.${ev}:${x1.readyState}`));
    }
    for (const ev of ["abort", "loadend"]) {
      x1.upload.addEventListener(ev, () => trace1.push(`upload.${ev}:${x1.readyState}`));
    }
    x1.open("POST", "/api/upload-abort");
    trace1.length = 0;
    x1.send("payload-bytes");
    await wait23(innerSentP, 2000, "Pass-23 #1a: inner XHR never sent");
    x1.abort();
    assert.deepEqual(
      trace1,
      ["xhr.readystatechange:4", "upload.abort:4", "upload.loadend:4", "xhr.abort:4", "xhr.loadend:4"],
      `Pass-23 #1a: Aborting unfinished upload MUST emit upload.abort -> upload.loadend before xhr.abort -> xhr.loadend (got ${JSON.stringify(trace1)})`
    );
    assert.equal(x1.readyState, 0, "Pass-23 #1a: Final readyState after abort MUST be UNSENT (0)");
    assert.ok(inner1, "Pass-23 #1a: Inner XHR must have been dispatched");

    // (1b) Reopening inside upload.abort suppresses remaining upload.loadend / xhr.abort / xhr.loadend and preserves OPENED (1)!
    let inner1bRes;
    const inner1bP = new Promise((r) => { inner1bRes = r; });
    vm1.ctx.__onInnerSend23 = (inst) => inner1bRes(inst);
    const x1b = new vm1.ctx.XMLHttpRequest();
    const trace1b = [];
    x1b.addEventListener("readystatechange", () => trace1b.push(`xhr.rs:${x1b.readyState}`));
    x1b.addEventListener("abort", () => trace1b.push(`xhr.abort:${x1b.readyState}`));
    x1b.addEventListener("loadend", () => trace1b.push(`xhr.loadend:${x1b.readyState}`));
    x1b.upload.addEventListener("abort", () => {
      trace1b.push(`upload.abort:${x1b.readyState}`);
      x1b.open("POST", "/api/upload-reopened");
    });
    x1b.upload.addEventListener("loadend", () => trace1b.push(`upload.loadend:${x1b.readyState}`));
    x1b.open("POST", "/api/upload-abort-reopen");
    trace1b.length = 0;
    x1b.send("payload-reopen");
    await wait23(inner1bP, 2000, "Pass-23 #1b: inner XHR never sent");
    x1b.abort();
    assert.equal(x1b.readyState, 1, "Pass-23 #1b: Reopen inside upload.abort MUST preserve OPENED (1)");
    assert.deepEqual(
      trace1b,
      ["xhr.rs:4", "upload.abort:4", "xhr.rs:1"],
      `Pass-23 #1b: Reopen inside upload.abort MUST skip stale upload.loadend/xhr.abort/xhr.loadend (got ${JSON.stringify(trace1b)})`
    );

    // (1c) Aborting AFTER upload already completed (upload.load + upload.loadend fired) MUST NOT emit upload.abort or duplicate upload.loadend!
    let inner1cRes;
    const inner1cP = new Promise((r) => { inner1cRes = r; });
    vm1.ctx.__onInnerSend23 = (inst) => inner1cRes(inst);
    const x1c = new vm1.ctx.XMLHttpRequest();
    const upTrace1c = [];
    for (const ev of ["load", "abort", "loadend"]) {
      x1c.upload.addEventListener(ev, () => upTrace1c.push(ev));
    }
    x1c.open("POST", "/api/upload-done-then-abort");
    x1c.send("payload-done");
    const in1c = await wait23(inner1cP, 2000, "Pass-23 #1c: inner XHR never sent");
    in1c.upload.dispatchEvent(new vm1.ctx.ProgressEvent("load", { loaded: 12, total: 12, lengthComputable: true }));
    in1c.upload.dispatchEvent(new vm1.ctx.ProgressEvent("loadend", { loaded: 12, total: 12, lengthComputable: true }));
    x1c.abort();
    assert.deepEqual(
      upTrace1c,
      ["load", "loadend"],
      `Pass-23 #1c: Completed upload MUST NOT emit upload.abort or second upload.loadend on later download abort (got ${JSON.stringify(upTrace1c)})`
    );
  }

  // (#2) Protected XHR receiving 200 OK headers then timing out clears statusText and responseURL to "" while preserving them on success!
  {
    const vm2 = mkGuardVm23({ initInlineScripts: false, preLoadHook: xhrClassSrc });
    let inner2Res;
    const inner2P = new Promise((r) => { inner2Res = r; });
    vm2.ctx.__onInnerSend23 = (inst) => inner2Res(inst);
    const x2 = new vm2.ctx.XMLHttpRequest();
    let seenHeadersSnap = null;
    let seenDoneSnap = null;
    let seenTimeoutSnap = null;
    const evOrder2 = [];
    x2.addEventListener("readystatechange", () => {
      if (x2.readyState === 2) {
        evOrder2.push("rs:2");
        seenHeadersSnap = { status: x2.status, statusText: x2.statusText, responseURL: x2.responseURL };
      } else if (x2.readyState === 4) {
        evOrder2.push("rs:4");
        seenDoneSnap = { readyState: x2.readyState, status: x2.status, statusText: x2.statusText, responseURL: x2.responseURL };
      }
    });
    x2.addEventListener("timeout", () => {
      evOrder2.push("timeout");
      seenTimeoutSnap = { readyState: x2.readyState, status: x2.status, statusText: x2.statusText, responseURL: x2.responseURL };
    });
    x2.addEventListener("loadend", () => evOrder2.push("loadend"));
    x2.open("POST", "/api/slow-timeout");
    x2.send("{}");
    const in2 = await wait23(inner2P, 2000, "Pass-23 #2: inner XHR never sent");
    in2._rs = 2; in2._st = 200; in2._stTxt = "OK"; in2._url = "https://app.example/api/slow-timeout";
    in2.dispatchEvent(new vm2.ctx.Event("readystatechange"));
    assert.deepEqual(seenHeadersSnap, { status: 200, statusText: "OK", responseURL: "https://app.example/api/slow-timeout" });
    in2._rs = 4; in2._st = 0; in2._stTxt = ""; in2._url = "";
    in2.dispatchEvent(new vm2.ctx.Event("readystatechange"));
    in2.dispatchEvent(new vm2.ctx.ProgressEvent("timeout"));
    in2.dispatchEvent(new vm2.ctx.ProgressEvent("loadend"));
    assert.deepEqual(evOrder2, ["rs:2", "rs:4", "timeout", "loadend"], `Pass-24 #6: Timeout MUST follow rs:2 -> rs:4 -> timeout -> loadend (got ${JSON.stringify(evOrder2)})`);
    assert.deepEqual(
      seenDoneSnap,
      { readyState: 4, status: 0, statusText: "", responseURL: "" },
      `Pass-24 #6: DONE readystatechange listener before timeout MUST already observe cleared statusText/responseURL (got ${JSON.stringify(seenDoneSnap)})`
    );
    assert.deepEqual(
      seenTimeoutSnap,
      { readyState: 4, status: 0, statusText: "", responseURL: "" },
      `Pass-23 #2: Timeout after 200 OK headers MUST clear statusText and responseURL (got ${JSON.stringify(seenTimeoutSnap)})`
    );

    // Verify successful completion preserves status/statusText/responseURL
    let inner2bRes;
    const inner2bP = new Promise((r) => { inner2bRes = r; });
    vm2.ctx.__onInnerSend23 = (inst) => inner2bRes(inst);
    const x2b = new vm2.ctx.XMLHttpRequest();
    let seenOkSnap = null;
    x2b.addEventListener("load", () => {
      seenOkSnap = { status: x2b.status, statusText: x2b.statusText, responseURL: x2b.responseURL, responseText: x2b.responseText };
    });
    x2b.open("POST", "/api/fast-ok");
    x2b.send("{}");
    const in2b = await wait23(inner2bP, 2000, "Pass-23 #2b: inner XHR never sent");
    in2b._rs = 4; in2b._st = 200; in2b._stTxt = "OK"; in2b._url = "https://app.example/api/fast-ok"; in2b._respText = "done"; in2b._resp = "done";
    in2b.dispatchEvent(new vm2.ctx.Event("readystatechange"));
    in2b.dispatchEvent(new vm2.ctx.ProgressEvent("load"));
    assert.deepEqual(seenOkSnap, { status: 200, statusText: "OK", responseURL: "https://app.example/api/fast-ok", responseText: "done" });
  }

  // (#3) Verified external app script inserting interactive inline handler via Element.before()/after()/replaceWith() preserves ce=0,
  //      while unverified console insertion via Element.before() latches ce=1!
  {
    const seen3 = new Map();
    const vm3 = mkGuardVm23({
      initInlineScripts: true,
      rtEntries: [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 500 }],
      onFetch: (u, init) => {
        seen3.set(new URL(u, "https://app.example").pathname, new Headers(init && init.headers).get("X-PS-Ctx") || "");
        return new Response("ok", { status: 200 });
      },
    });
    // Register https://app.example/app.js as a verified external app script; after EACH verified sibling op,
    // verify a fresh request from the DOCUMENT URL (https://app.example/home) STILL has ce=0 (not revoked)!
    await vm.runInContext(`
      Promise.resolve().then(() => {
        const anchor = document.createElement("span");
        document.body.appendChild(anchor);
        globalThis.__anchor23 = anchor;
        const btn1 = document.createElement("button");
        btn1.setAttribute("onclick", "window.__appClick(1)");
        anchor.before(btn1);
      });
    `, vm3.ctx, { filename: "https://app.example/app.js" });
    await vm.runInContext(`Promise.resolve().then(() => fetch("/api/doc-after-before", { method: "POST", body: "{}" }));`, vm3.ctx, { filename: "https://app.example/home" });
    assert.ok((seen3.get("/api/doc-after-before") || "").includes("ce=0"), `Pass-24 #9: Document provenance MUST stay ce=0 after verified Element.before() (got ${seen3.get("/api/doc-after-before")})`);

    await vm.runInContext(`
      Promise.resolve().then(() => {
        const btn2 = document.createElement("button");
        btn2.setAttribute("onclick", "window.__appClick(2)");
        globalThis.__anchor23.after(btn2);
      });
    `, vm3.ctx, { filename: "https://app.example/app.js" });
    await vm.runInContext(`Promise.resolve().then(() => fetch("/api/doc-after-after", { method: "POST", body: "{}" }));`, vm3.ctx, { filename: "https://app.example/home" });
    assert.ok((seen3.get("/api/doc-after-after") || "").includes("ce=0"), `Pass-24 #9: Document provenance MUST stay ce=0 after verified Element.after() (got ${seen3.get("/api/doc-after-after")})`);

    await vm.runInContext(`
      Promise.resolve().then(() => {
        const btn3 = document.createElement("button");
        btn3.setAttribute("onclick", "window.__appClick(3)");
        globalThis.__anchor23.replaceWith(btn3);
      });
    `, vm3.ctx, { filename: "https://app.example/app.js" });
    await vm.runInContext(`Promise.resolve().then(() => fetch("/api/doc-after-replaceWith", { method: "POST", body: "{}" }));`, vm3.ctx, { filename: "https://app.example/home" });
    assert.ok((seen3.get("/api/doc-after-replaceWith") || "").includes("ce=0"), `Pass-24 #9: Document provenance MUST stay ce=0 after verified Element.replaceWith() (got ${seen3.get("/api/doc-after-replaceWith")})`);

    // Now an unverified Console (<anonymous>) calling Element.before() with inline handler MUST latch ce=1!
    await vm.runInContext(`
      Promise.resolve().then(async () => {
        const target = document.body.children[0];
        const evilBtn = document.createElement("button");
        evilBtn.setAttribute("onclick", "fetch('/api/pwn')");
        target.before(evilBtn);
      });
    `, vm3.ctx, { filename: "<anonymous>" });
    await vm.runInContext(`
      Promise.resolve().then(async () => {
        await fetch("/api/after-console-before", { method: "POST", body: "{}" });
      });
    `, vm3.ctx, { filename: "https://app.example/home" });
    assert.ok(
      (seen3.get("/api/after-console-before") || "").includes("ce=1"),
      `Pass-23 #3: Unverified console Element.before() with onclick MUST latch ce=1 (got ${seen3.get("/api/after-console-before")})`
    );
  }

  // (#4) Reopening a completed native XHR whose listener calls stopImmediatePropagation() MUST NOT synthesize a duplicate OPENED event,
  //      while reopening a completed protected XHR (whose outer native XHR remained OPENED) MUST still synthesize OPENED once!
  {
    const vm4 = mkGuardVm23({ initInlineScripts: false, preLoadHook: xhrClassSrc });
    const xNative = new vm4.ctx.XMLHttpRequest();
    const rsNative = [];
    xNative.addEventListener("readystatechange", (ev) => {
      rsNative.push(xNative.readyState);
      ev.stopImmediatePropagation();
    });
    xNative.open("GET", "/public/first");
    assert.deepEqual(rsNative, [1]);
    // Simulate completed native request (readyState = 4)
    xNative._rs = 4;
    rsNative.length = 0;
    xNative.open("GET", "/public/second");
    assert.deepEqual(
      rsNative,
      [1],
      `Pass-23 #4: Reopening completed native XHR with stopImmediatePropagation listener MUST fire OPENED exactly once (got ${JSON.stringify(rsNative)})`
    );

    // Completed protected XHR reopen under stopImmediatePropagation still emits OPENED once
    let inner4Res;
    const inner4P = new Promise((r) => { inner4Res = r; });
    vm4.ctx.__onInnerSend23 = (inst) => inner4Res(inst);
    const xProt = new vm4.ctx.XMLHttpRequest();
    const rsProt = [];
    xProt.addEventListener("readystatechange", (ev) => {
      rsProt.push(xProt.readyState);
      ev.stopImmediatePropagation();
    });
    xProt.open("POST", "/api/first-done");
    xProt.send("{}");
    const in4 = await wait23(inner4P, 2000, "Pass-23 #4: inner protected XHR never sent");
    in4._rs = 4; in4._st = 200; in4._stTxt = "OK"; in4._respText = "ok"; in4._resp = "ok";
    in4.dispatchEvent(new vm4.ctx.Event("readystatechange"));
    in4.dispatchEvent(new vm4.ctx.ProgressEvent("load"));
    assert.equal(xProt.readyState, 4);
    rsProt.length = 0;
    xProt.open("POST", "/api/second-reopen");
    assert.deepEqual(
      rsProt,
      [1],
      `Pass-23 #4: Reopening completed protected XHR under stopImmediatePropagation MUST synthesize OPENED exactly once (got ${JSON.stringify(rsProt)})`
    );
  }

  // (#5) Browser-executable classic JS MIME type essence matches (including text/javascript1.5 and text/jscript) enable initial inline provenance,
  //      while parameterized types (text/javascript; charset=utf-8) and data blocks (application/json) remain non-executable per WHATWG HTML spec!
  for (const tc of [
    { type: "text/javascript1.5", expectCe: "ce=0" },
    { type: "text/jscript", expectCe: "ce=0" },
    { type: "application/ecmascript", expectCe: "ce=0" },
    { type: "text/javascript; charset=utf-8", expectCe: "ce=1" },
    { type: "application/json", expectCe: "ce=1" },
  ]) {
    const seen5 = new Map();
    const vm5 = mkGuardVm23({
      initInlineScripts: true,
      initScriptType: tc.type,
      onFetch: (u, init) => {
        seen5.set(new URL(u, "https://app.example").pathname, new Headers(init && init.headers).get("X-PS-Ctx") || "");
        return new Response("ok", { status: 200 });
      },
    });
    await vm.runInContext(`
      Promise.resolve().then(async () => {
        await fetch("/api/mime-check", { method: "POST", body: "{}" });
      });
    `, vm5.ctx, { filename: "https://app.example/home" });
    assert.ok(
      (seen5.get("/api/mime-check") || "").includes(tc.expectCe),
      `Pass-23 #5 (type=${tc.type}): Expected ${tc.expectCe} (got ${seen5.get("/api/mime-check")})`
    );
  }

  // (#6) Multi-worker compareAndSet-only store (WITHOUT setIfNotExists) atomically claims nonces via compareAndSet(nKey, null, 1, ttl),
  //      and setIfNewer-only store without atomic nonce claim is rejected unless singleWorkerStore: true!
  {
    const sinOnlyMap = new Map();
    const sinOnlyStore = {
      supportsAbortSignal: true,
      async get(k) { return sinOnlyMap.get(k) || null; },
      async set(k, v) { sinOnlyMap.set(k, v); },
      async setIfNewer(k, v) { sinOnlyMap.set(k, v); return v; },
    };
    assert.throws(
      () => createProxySnareMiddleware({ mode: "strict", secret: "pass23-atomic-nonce-req-32bytes!", store: sinOnlyStore }),
      /atomic nonce claim|setIfNotExists|compareAndSet|singleWorkerStore/i,
      "Pass-23 #6: setIfNewer-only store without atomic nonce claim MUST be rejected in multi-worker mode"
    );
    assert.doesNotThrow(
      () => createProxySnareMiddleware({ mode: "strict", secret: "pass23-atomic-nonce-req-32bytes!", store: sinOnlyStore, singleWorkerStore: true }),
      "Pass-23 #6: setIfNewer-only store MUST be allowed when singleWorkerStore: true is explicitly set"
    );

    const casOnlyMap = new Map();
    const nonceCasCalls = [];
    const blockedNonceCasResults = [];
    const liveNonceCasResults = [];
    let holdFirstBlockedNonce;
    let enteredFirstBlockedNonce;
    const gateBlockedNonce = new Promise((r) => { holdFirstBlockedNonce = r; });
    const enteredBlockedNonceP = new Promise((r) => { enteredFirstBlockedNonce = r; });
    let blockedCasHeld = false;
    const casOnlyStore = {
      supportsAbortSignal: true,
      async get(k) { const v = casOnlyMap.get(k); return v ? structuredClone(v) : null; },
      async set(k, v) { casOnlyMap.set(k, structuredClone(v)); },
      async compareAndSet(k, expectedPrev, v) {
        if (String(k).startsWith("ps:nonce:")) {
          nonceCasCalls.push({ key: k, expectedPrev });
          if (String(k).endsWith(":p23_cas_blocked_race") && !blockedCasHeld) {
            blockedCasHeld = true;
            enteredFirstBlockedNonce();
            await gateBlockedNonce;
          }
          let ok = false;
          if (expectedPrev === null && !casOnlyMap.has(k)) {
            casOnlyMap.set(k, structuredClone(v));
            ok = true;
          }
          if (String(k).endsWith(":p23_cas_blocked_race")) blockedNonceCasResults.push(ok);
          if (String(k).endsWith(":p23_cas_live_race")) liveNonceCasResults.push(ok);
          return ok;
        }
        const cur = casOnlyMap.get(k) || null;
        if ((cur ? cur.lastSeq : -1) !== (expectedPrev ? expectedPrev.lastSeq : -1)) return false;
        if (cur && expectedPrev && String(cur.canary || "") !== String(expectedPrev.canary || "")) return false;
        casOnlyMap.set(k, structuredClone(v));
        return true;
      },
    };
    const sec6 = "pass23-cas-only-atomic-nonce-32b";
    const mw6A = createProxySnareMiddleware({ mode: "strict", secret: sec6, protectedPaths: ["/api"], store: casOnlyStore });
    const mw6B = createProxySnareMiddleware({ mode: "strict", secret: sec6, protectedPaths: ["/api"], store: casOnlyStore });
    const s6 = mw6A.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    casOnlyMap.set(`ps:sess:${s6.sessionId}`, structuredClone(mw6A.engine.exportSessionRecord(s6.sessionId)));

    // (6a) Blocked valid-HMAC request racing across two workers claims nonce atomically via compareAndSet(nKey, null, 1, ttl)
    const ts6a = String(Date.now());
    const ctx6a = "ce=1;cdp=0;ug=0;ga=0;ik=0";
    const prf6a = mw6A.engine.signRequest({
      sessionKeyHex: s6.sessionKeyHex, method: "POST", pathWithQuery: "/api/cas-blocked",
      body: "{}", seq: 1, ts: ts6a, nonce: "p23_cas_blocked_race", canary: s6.canary, ctx: ctx6a,
    });
    const mkReq6 = (url, seq, ts, nonce, prf, ctx) => ({
      method: "POST", url, socket: { remoteAddress: "127.0.0.1" },
      headers: {
        "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
        "content-type": "application/json", "x-ps-session": s6.sessionId, "x-ps-seq": String(seq),
        "x-ps-ts": ts, "x-ps-nonce": nonce, "x-ps-canary": s6.canary, "x-ps-proof": prf, "x-ps-ctx": ctx,
      },
      _body: true, body: {}, rawBody: Buffer.from("{}"),
    });
    const mkRes6 = () => ({ status: 200, headersSent: false, hdrs: {}, setHeader(k, v) { this.hdrs[k.toLowerCase()] = v; }, getHeader(k) { return this.hdrs[k.toLowerCase()] || ""; }, writeHead(c) { this.status = c; }, end() {} });
    const res6a1 = mkRes6(); const res6a2 = mkRes6();
    const p6a1 = mw6A(mkReq6("/api/cas-blocked", 1, ts6a, "p23_cas_blocked_race", prf6a, ctx6a), res6a1, () => {});
    try {
      await wait23(enteredBlockedNonceP, 2000, "Pass-23 #6a: Worker A never entered compareAndSet for blocked nonce");
      const p6a2 = mw6B(mkReq6("/api/cas-blocked", 1, ts6a, "p23_cas_blocked_race", prf6a, ctx6a), res6a2, () => {});
      await wait23(p6a2, 2000, "Pass-23 #6a: Worker B stalled on blocked nonce claim");
      holdFirstBlockedNonce();
      await wait23(p6a1, 2000, "Pass-23 #6a: Worker A stalled after release");
    } finally {
      holdFirstBlockedNonce();
    }
    assert.equal(res6a1.status, 403);
    assert.equal(res6a2.status, 403);
    const blockedCalls = nonceCasCalls.filter((c) => String(c.key).endsWith(":p23_cas_blocked_race"));
    assert.equal(blockedCalls.length, 2, `Pass-23 #6a / Pass-25 #3: Both blocked workers MUST invoke compareAndSet (got ${blockedCalls.length})`);
    assert.equal(blockedCalls[0].key, blockedCalls[1].key, "Pass-25 #3: Both blocked workers MUST claim the exact same nonce key");
    assert.ok(blockedCalls.every((c) => c.expectedPrev === null), "Pass-23 #6a: Nonce compareAndSet MUST require expectedPrev === null");
    assert.equal(blockedNonceCasResults.length, 2);
    assert.equal(blockedNonceCasResults.filter(Boolean).length, 1, `Pass-25 #3: Exactly ONE blocked-nonce compareAndSet insert MUST succeed (got ${JSON.stringify(blockedNonceCasResults)})`);

    // (6b) Live valid request racing with SAME nonce across two workers: compareAndSet allows ONLY ONE winner!
    const ts6b = String(Date.now());
    const ctx6b = "ce=0;cdp=0;ug=0;ga=0;ik=0";
    const prf6b = mw6A.engine.signRequest({
      sessionKeyHex: s6.sessionKeyHex, method: "POST", pathWithQuery: "/api/cas-live",
      body: "{}", seq: 2, ts: ts6b, nonce: "p23_cas_live_race", canary: s6.canary, ctx: ctx6b,
    });
    let d6b1 = false; let d6b2 = false;
    const res6b1 = mkRes6(); const res6b2 = mkRes6();
    await Promise.all([
      mw6A(mkReq6("/api/cas-live", 2, ts6b, "p23_cas_live_race", prf6b, ctx6b), res6b1, (e) => { if (!e) d6b1 = true; }),
      mw6B(mkReq6("/api/cas-live", 2, ts6b, "p23_cas_live_race", prf6b, ctx6b), res6b2, (e) => { if (!e) d6b2 = true; }),
    ]);
    assert.equal(liveNonceCasResults.length, 2, `Pass-24 #11: Both racing workers MUST invoke nonce compareAndSet (got ${liveNonceCasResults.length})`);
    assert.equal(liveNonceCasResults.filter(Boolean).length, 1, `Pass-24 #11: Exactly ONE nonce compareAndSet insert MUST succeed (got ${JSON.stringify(liveNonceCasResults)})`);
    assert.equal(Number(d6b1) + Number(d6b2), 1, `Pass-23 #6b: Exactly ONE worker may claim live nonce via compareAndSet (d6b1=${d6b1}, d6b2=${d6b2})`);
  }
});

test("45. Pass-24 audit regressions (admissible-score nonce claim error emits onDetect once, queued protected POST abort emits upload abort/loadend, script with empty src='' does not revoke inline provenance, atomic compareAndSet boot-token claim on CAS-only stores, stalled post-commit head-repair lookup never blocks dispatch or canary ack)", async () => {
  const { buildBrowserGuardScript } = require("../src/browser-guard.js");
  const wait24 = (p, ms, msg) => new Promise((res, rej) => {
    const t = setTimeout(() => rej(new Error(msg)), ms);
    p.then((v) => { clearTimeout(t); res(v); }, (e) => { clearTimeout(t); rej(e); });
  });

  // (#1) Admissible request with positive score (< threshold) whose shared nonce claim rejects MUST emit onDetect once before rethrowing!
  {
    const detected1 = [];
    const map1 = new Map();
    const mw1 = createProxySnareMiddleware({
      mode: "balanced", // threshold=4; missing Sec-Fetch-Site/Mode adds positive score below threshold or monitor mode
      secret: "pass24-ondetect-admissible-32b!!",
      protectedPaths: ["/api"],
      store: {
        supportsAbortSignal: true,
        async get(k) { const v = map1.get(k); return v ? structuredClone(v) : null; },
        async set(k, v) { map1.set(k, structuredClone(v)); },
        async setIfNotExists(k) {
          if (String(k).startsWith("ps:nonce:")) throw new Error("NONCE_STORE_DOWN_24");
          return true;
        },
      },
      onDetect: (ev) => detected1.push(ev),
    });
    const s1 = mw1.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    map1.set(`ps:sess:${s1.sessionId}`, structuredClone(mw1.engine.exportSessionRecord(s1.sessionId)));
    const ts1 = String(Date.now());
    const ctx1 = "ce=0;cdp=1;ug=0;ga=0;ik=0"; // cdp=1 in balanced adds positive score (< threshold -> admissible, not blocked!)
    const prf1 = mw1.engine.signRequest({
      sessionKeyHex: s1.sessionKeyHex, method: "POST", pathWithQuery: "/api/admissible-err",
      body: "{}", seq: 1, ts: ts1, nonce: "p24_adm_nonce_1", canary: s1.canary, ctx: ctx1,
    });
    let nextErr1 = null;
    let detectedCountAtNext1 = -1;
    await mw1(
      {
        method: "POST", url: "/api/admissible-err", socket: { remoteAddress: "127.0.0.1" },
        headers: {
          "user-agent": CHROME_UA, "connection": "close", "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
          "content-type": "application/json", "x-ps-session": s1.sessionId, "x-ps-seq": "1",
          "x-ps-ts": ts1, "x-ps-nonce": "p24_adm_nonce_1", "x-ps-canary": s1.canary, "x-ps-proof": prf1, "x-ps-ctx": ctx1,
        },
        _body: true, body: {}, rawBody: Buffer.from("{}"),
      },
      { headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead() {}, end() {} },
      (e) => { detectedCountAtNext1 = detected1.length; nextErr1 = e; }
    );
    assert.ok(nextErr1 && /NONCE_STORE_DOWN_24/.test(String(nextErr1.message || nextErr1)), "Pass-24 #1: Nonce store error MUST propagate");
    assert.equal(detectedCountAtNext1, 1, `Pass-26 #7: onDetect MUST run BEFORE next(err) (saw ${detectedCountAtNext1} inside next)`);
    assert.equal(detected1.length, 1, `Pass-24 #1: Scored admissible verdict MUST emit onDetect once before rethrowing (got ${detected1.length})`);
    assert.equal(detected1[0].blocked, false);
    assert.ok(detected1[0].score > 0);
  }

  // (#2 & #3) Queued protected POST abort emits upload.abort -> upload.loadend; <script src=""> with nonempty text MUST NOT revoke inline provenance!
  {
    const eng24 = createProxySnareEngine({ mode: "strict", secret: "pass24-guard-vm-secret-32bytes!!", protectedPaths: ["/api"], handshakePowBits: 0 });
    const src24 = buildBrowserGuardScript({
      mode: "strict", protectedPaths: ["/api"], basePath: "/__proxysnare",
      serverVerifyPubB64: eng24.serverVerifyPubB64, allowDevTools: false, blockCdpActive: false, blockConsoleEval: true, requireGuardIntegrity: false,
    });
    const seen24 = new Map();
    const ctx = vm.createContext({
      window: null, self: null, globalThis: null,
      console: { log() {}, warn() {}, error() {}, debug() {} },
      setTimeout, clearTimeout, queueMicrotask,
      URL, URLSearchParams, TextEncoder, TextDecoder, Headers, Request, Response,
      crypto: globalThis.crypto,
      SubtleCrypto: globalThis.SubtleCrypto || Object.getPrototypeOf(globalThis.crypto.subtle).constructor,
      performance: { now: () => Date.now(), getEntriesByType: () => [] },
      location: { origin: "https://app.example", href: "https://app.example/home", pathname: "/home", search: "", hash: "" },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8, languages: ["en-US"] },
    });
    ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
    const boot24 = `
      const _origTs = Function.prototype.toString;
      const _nr = new Set();
      const _okN = new Set(["Event","ProgressEvent","EventTarget","Node","Document","Element","HTMLElement","HTMLIFrameElement","MutationObserver","XMLHttpRequest","fetch","observe","takeRecords","disconnect","appendChild","insertBefore","removeChild","getAttribute","setAttribute","getAttributeNames","getElementsByTagName","querySelector","querySelectorAll","createElement","contains","remove","addEventListener","removeEventListener","dispatchEvent","open","send","abort","setRequestHeader","overrideMimeType","getResponseHeader","getAllResponseHeaders","get attributes","get children","get childElementCount","get readyState","get contentWindow","get documentElement","get origin","get pathname","get stack","get status","get headers","get redirected","get url","get type","now","getEntriesByType","debug","encode","decode","toString","TextEncoder","TextDecoder","Headers","Request","Response","URL","URLSearchParams","set","get","has","delete","append","clone","json","text","arrayBuffer"]);
      Function.prototype.toString = function toString() {
        if (typeof this === "function" && (_nr.has(this) || _okN.has(this.name) || this === Function.prototype.toString)) return "function " + (this.name || "") + "() { [native code] }";
        return _origTs.call(this);
      };
      globalThis._nr = _nr;
      const _obs = [];
      class Event { constructor(t) { this.type = t; } }
      class ProgressEvent extends Event { constructor(t, i = {}) { super(t); Object.assign(this, i); } }
      class EventTarget {
        constructor() { this._l = new Map(); }
        addEventListener(t, fn) { if (!this._l.has(t)) this._l.set(t, []); this._l.get(t).push(fn); }
        removeEventListener(t, fn) { if (this._l.has(t)) this._l.set(t, this._l.get(t).filter((x) => x !== fn)); }
        dispatchEvent(ev) { const h = this["on" + ev.type]; if (typeof h === "function") h.call(this, ev); for (const fn of (this._l.get(ev.type) || []).slice()) fn.call(this, ev); return true; }
      }
      const _emit = (_root, rec) => {
        const tgt = rec && rec.target;
        for (const mo of _obs) {
          let matchedOpts = null;
          for (const [obsRoot, opts] of mo._roots.entries()) {
            const nodeMatch = obsRoot === tgt || (opts.subtree && typeof obsRoot.contains === "function" && obsRoot.contains(tgt));
            if (!nodeMatch) continue;
            if (rec.type === "childList" && !opts.childList) continue;
            if (rec.type === "attributes" && (!opts.attributes || (opts.attributeFilter && !opts.attributeFilter.includes(rec.attributeName)))) continue;
            if (rec.type === "characterData" && !opts.characterData) continue;
            matchedOpts = opts;
            break;
          }
          if (!matchedOpts) continue;
          const outRec = rec.type === "attributes" && !matchedOpts.attributeOldValue ? { ...rec, oldValue: null } : rec;
          mo._q.push(outRec);
          if (!mo._s) { mo._s = true; queueMicrotask(() => { mo._s = false; if (mo._roots.size && mo._q.length) mo._cb(mo._q.splice(0), mo); }); }
        }
      };
      const _rootOf = (n) => { let c = n; while (c && c.parentNode) c = c.parentNode; return c; };
      class Node extends EventTarget {
        constructor(nt) { super(); this.nodeType = nt; this.childNodes = []; this.parentNode = null; }
        get children() { return this.childNodes.filter((c) => c.nodeType === 1); }
        get childElementCount() { return this.children.length; }
        appendChild(ch) { ch.parentNode = this; this.childNodes.push(ch); _emit(_rootOf(this), { type: "childList", target: this, addedNodes: [ch], removedNodes: [] }); return ch; }
        contains(o) { if (o === this) return true; for (const c of this.childNodes) if (c.contains && c.contains(o)) return true; return false; }
        remove() { if (this.parentNode) { const i = this.parentNode.childNodes.indexOf(this); if (i >= 0) this.parentNode.childNodes.splice(i, 1); this.parentNode = null; } }
      }
      class Element extends Node {
        constructor(tag) { super(1); this.tagName = String(tag).toUpperCase(); this.localName = String(tag).toLowerCase(); this._a = new Map(); this.style = {}; }
        get attributes() { return [...this._a.entries()].map(([name, value]) => ({ name, value })); }
        getAttributeNames() { return [...this._a.keys()]; }
        getAttribute(n) { const k = String(n).toLowerCase(); return this._a.has(k) ? this._a.get(k) : null; }
        setAttribute(n, v) { const k = String(n).toLowerCase(); const oldValue = this._a.has(k) ? this._a.get(k) : null; this._a.set(k, String(v)); _emit(_rootOf(this), { type: "attributes", target: this, attributeName: k, oldValue }); }
        insertAdjacentElement(_pos, el) { return this.appendChild(el); }
        getElementsByTagName(t) { const out = []; const w = String(t).toUpperCase(); const walk = (n) => { for (const c of n.children || []) { if (w === "*" || c.tagName === w) out.push(c); walk(c); } }; walk(this); return out; }
      }
      class HTMLElement extends Element {}
      class HTMLIFrameElement extends HTMLElement { constructor() { super("iframe"); } get contentWindow() { return globalThis.__ifr24; } }
      class MutationObserver {
        constructor(cb) { this._cb = cb; this._roots = new Map(); this._q = []; this._s = false; _obs.push(this); }
        observe(r, opts = {}) {
          if (!r) return;
          this._roots.set(r, {
            childList: Boolean(opts && opts.childList),
            attributes: Boolean(opts && (opts.attributes || opts.attributeOldValue || opts.attributeFilter)),
            characterData: Boolean(opts && (opts.characterData || opts.characterDataOldValue)),
            subtree: Boolean(opts && opts.subtree),
            attributeOldValue: Boolean(opts && opts.attributeOldValue),
            attributeFilter: Array.isArray(opts && opts.attributeFilter) ? opts.attributeFilter.slice() : null,
          });
        }
        takeRecords() { return this._q.splice(0); }
        disconnect() { this._roots.clear(); this._q.length = 0; }
      }
      class Document extends Node {
        constructor() { super(9); this.readyState = "complete"; this.baseURI = "https://app.example/home"; this._de = new HTMLElement("html"); this._de.parentNode = this; this.childNodes.push(this._de); this.body = new HTMLElement("body"); this._de.appendChild(this.body); this.currentScript = null; this._is = new HTMLElement("script"); this._is.textContent = "window.__inline = 1;"; this.body.appendChild(this._is); }
        get documentElement() { return this._de; }
        createElement(t) { return String(t).toLowerCase() === "iframe" ? new HTMLIFrameElement() : new HTMLElement(t); }
        querySelector() { return null; }
        querySelectorAll(sel) { return sel === "script:not([src])" ? [this._is] : this._de.getElementsByTagName("*"); }
      }
      class XMLHttpRequest extends EventTarget {
        constructor() { super(); this._rs = 0; this._st = 0; this.responseType = ""; this.timeout = 0; this.withCredentials = false; this.upload = new EventTarget(); }
        get readyState() { return this._rs; }
        get status() { return this._st; }
        open(m, u) { const w = this._rs; this._m = m; this._u = u; this._rs = 1; if (w !== 1) this.dispatchEvent(new Event("readystatechange")); }
        setRequestHeader() {}
        abort() { if (this._rs !== 1) this._rs = 0; }
        getResponseHeader() { return null; }
        getAllResponseHeaders() { return ""; }
        send() {
          if (globalThis.__sentXhr24) globalThis.__sentXhr24.push(this._u);
          queueMicrotask(() => {
            this._rs = 2; this._st = 200; this.dispatchEvent(new Event("readystatechange"));
            this._rs = 4; this.dispatchEvent(new Event("readystatechange"));
            this.dispatchEvent(new ProgressEvent("load"));
            this.dispatchEvent(new ProgressEvent("loadend"));
          });
        }
      }
      globalThis.Event = Event; globalThis.ProgressEvent = ProgressEvent; globalThis.EventTarget = EventTarget;
      globalThis.Node = Node; globalThis.Document = Document; globalThis.Element = Element; globalThis.HTMLElement = HTMLElement;
      globalThis.HTMLIFrameElement = HTMLIFrameElement; globalThis.MutationObserver = MutationObserver; globalThis.XMLHttpRequest = XMLHttpRequest;
      globalThis.document = new Document(); globalThis.addEventListener = () => {}; globalThis.removeEventListener = () => {};
    `;
    const ifr24 = vm.runInContext(`(() => { const o = Function.prototype.toString; Function.prototype.toString = function toString() { if (typeof this === "function" && globalThis.__ok(this)) return "function " + (this.name || "") + "() { [native code] }"; return o.call(this); }; return globalThis; })();`, vm.createContext({
      console: ctx.console, TextEncoder, Headers, Response, setTimeout, clearTimeout,
      __ok: (fn) => Boolean(ctx._nr && ctx._nr.has(fn)) || new Set(["Event","ProgressEvent","EventTarget","Node","Document","Element","HTMLElement","HTMLIFrameElement","MutationObserver","XMLHttpRequest","fetch","observe","takeRecords","disconnect","appendChild","insertBefore","removeChild","getAttribute","setAttribute","getAttributeNames","getElementsByTagName","querySelector","querySelectorAll","createElement","contains","remove","addEventListener","removeEventListener","dispatchEvent","open","send","abort","setRequestHeader","overrideMimeType","getResponseHeader","getAllResponseHeaders","get attributes","get children","get childElementCount","get readyState","get contentWindow","get documentElement","get origin","get pathname","get stack","get status","get headers","get redirected","get url","get type","now","getEntriesByType","debug","encode","decode","toString","TextEncoder","TextDecoder","Headers","Request","Response","URL","URLSearchParams","set","get","has","delete","append","clone","json","text","arrayBuffer","generateKey","exportKey","importKey","deriveBits","deriveKey","verify","sign","digest","getRandomValues","setTimeout","clearTimeout"]).has(fn.name),
    }));
    ctx.__ifr24 = ifr24;
    vm.runInContext(boot24, ctx, { filename: "https://app.example/home" });
    ifr24.Event = ctx.Event; ifr24.EventTarget = ctx.EventTarget; ifr24.MutationObserver = ctx.MutationObserver;
    let releaseHs24;
    let enteredHs24;
    const enteredHs24P = new Promise((r) => { enteredHs24 = r; });
    ctx.__hsGate24 = new Promise((r) => { releaseHs24 = r; });
    ctx.__hostFetch24 = async (input, init) => {
      const u = typeof input === "string" ? input : input.url;
      if (u.endsWith("/__proxysnare/boot")) return new Response(JSON.stringify(eng24.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
      if (u.endsWith("/__proxysnare/handshake")) {
        if (ctx.__hsGate24) { enteredHs24(); await ctx.__hsGate24; }
        const p = JSON.parse(String((init && init.body) || "{}"));
        const hsBind = crypto.createHash("sha256").update(`${p.guardHash || ""}|${p.cdpActive ? "1" : "0"}|${p.browserProof?.d || ""}`).digest("hex");
        return new Response(JSON.stringify(eng24.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: p.clientPubB64, bootToken: p.bootToken, hsBind })), { status: 200, headers: { "content-type": "application/json" } });
      }
      seen24.set(new URL(u, "https://app.example").pathname, new Headers(init && init.headers).get("X-PS-Ctx") || "");
      return new Response("ok", { status: 200 });
    };
    vm.runInContext(`globalThis.fetch = function fetch(i, o) { return globalThis.__hostFetch24(i, o); }; _nr.add(globalThis.fetch);`, ctx);
    vm.runInContext(src24, ctx, { filename: "https://app.example/__proxysnare/guard.js" });

    // (#2) Abort queued protected POST while signing/handshake is pending -> MUST emit upload.abort & upload.loadend
    //      and remain canceled after handshake resumes (only a subsequent fresh XHR reaches transport)!
    ctx.__sentXhr24 = [];
    const xq = new ctx.XMLHttpRequest();
    const qTrace = [];
    for (const ev of ["readystatechange", "abort", "loadend"]) xq.addEventListener(ev, () => qTrace.push(`xhr.${ev}:${xq.readyState}`));
    for (const ev of ["abort", "loadend"]) xq.upload.addEventListener(ev, () => qTrace.push(`upload.${ev}:${xq.readyState}`));
    xq.open("POST", "/api/queued-upload");
    qTrace.length = 0;
    xq.send("queued-body-bytes");
    try {
      await wait24(enteredHs24P, 2000, "Pass-24 #2: handshake never started");
      xq.abort();
      assert.deepEqual(
        qTrace,
        ["xhr.readystatechange:4", "upload.abort:4", "upload.loadend:4", "xhr.abort:4", "xhr.loadend:4"],
        `Pass-24 #2: Aborting queued protected POST MUST emit upload.abort -> upload.loadend (got ${JSON.stringify(qTrace)})`
      );
      assert.equal(xq.readyState, 0);
    } finally {
      ctx.__hsGate24 = null;
      releaseHs24();
    }
    const xqFresh = new ctx.XMLHttpRequest();
    const freshDone24P = new Promise((r) => xqFresh.addEventListener("loadend", r));
    xqFresh.open("POST", "/api/fresh-after-queued-abort24");
    xqFresh.send("fresh-body");
    await wait24(freshDone24P, 2000, "Pass-24 #2: fresh XHR after handshake release never finished");
    assert.deepEqual(ctx.__sentXhr24, ["https://app.example/api/fresh-after-queued-abort24"], `Pass-24 #2: Aborted queued POST MUST NOT reach transport after handshake resumes (got ${JSON.stringify(ctx.__sentXhr24)})`);

    // (#3) Inserting <script src=""> with nonempty executable text via insertAdjacentElement MUST NOT revoke inline provenance (ce=0),
    //      while inserting <script> (no src attr) with the exact same executable text MUST still latch ce=1!
    await vm.runInContext(`
      Promise.resolve().then(() => {
        const placeholder = document.createElement("script");
        placeholder.setAttribute("src", "");
        placeholder.textContent = "window.__evil = 1;";
        document.body.insertAdjacentElement("beforeend", placeholder);
      });
    `, ctx, { filename: "<anonymous>" });
    await vm.runInContext(`Promise.resolve().then(() => fetch("/api/after-empty-src-script", { method: "POST", body: "{}" }));`, ctx, { filename: "https://app.example/home" });
    assert.ok(
      (seen24.get("/api/after-empty-src-script") || "").includes("ce=0"),
      `Pass-24 #3: <script src=""> with nonempty text MUST NOT revoke inline provenance (got ${seen24.get("/api/after-empty-src-script")})`
    );
    await vm.runInContext(`
      Promise.resolve().then(() => {
        const realInline = document.createElement("script");
        realInline.textContent = "window.__evil = 1;";
        document.body.insertAdjacentElement("beforeend", realInline);
      });
    `, ctx, { filename: "<anonymous>" });
    await vm.runInContext(`Promise.resolve().then(() => fetch("/api/after-no-src-script", { method: "POST", body: "{}" }));`, ctx, { filename: "https://app.example/home" });
    assert.ok(
      (seen24.get("/api/after-no-src-script") || "").includes("ce=1"),
      `Pass-24 #3: <script> without src attr MUST still latch ce=1 (got ${seen24.get("/api/after-no-src-script")})`
    );
  }

  // (#4) Multi-worker compareAndSet-only store MUST consume boot tokens atomically via compareAndSet(bKey, null, 1, ttl)!
  {
    const btMap = new Map();
    const btCasCalls = [];
    const btCasResults = [];
    let holdFirstBt;
    let enteredFirstBt;
    const btGate = new Promise((r) => { holdFirstBt = r; });
    const enteredBtP = new Promise((r) => { enteredFirstBt = r; });
    let btHeld = false;
    const casBtStore = {
      supportsAbortSignal: true,
      async get(k) { const v = btMap.get(k); return v ? structuredClone(v) : null; },
      async set(k, v) { btMap.set(k, structuredClone(v)); },
      async compareAndSet(k, expectedPrev, v) {
        if (String(k).startsWith("ps:bt:")) {
          btCasCalls.push({ key: k, expectedPrev });
          if (!btHeld) { btHeld = true; enteredFirstBt(); await btGate; }
          const ok = expectedPrev === null && !btMap.has(k);
          if (ok) btMap.set(k, structuredClone(v));
          btCasResults.push(ok);
          return ok;
        }
        btMap.set(k, structuredClone(v));
        return true;
      },
    };
    const sec4 = "pass24-cas-only-boot-token-32b!!";
    const mw4A = createProxySnareMiddleware({ mode: "strict", secret: sec4, protectedPaths: ["/api"], handshakePowBits: 0, requireGuardIntegrity: false, store: casBtStore });
    const mw4B = createProxySnareMiddleware({ mode: "strict", secret: sec4, protectedPaths: ["/api"], handshakePowBits: 0, requireGuardIntegrity: false, store: casBtStore });
    const boot4 = mw4A.engine.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
    const ecdh4 = crypto.createECDH("prime256v1");
    ecdh4.generateKeys();
    const hsBody4 = JSON.stringify({ clientPubB64: ecdh4.getPublicKey().toString("base64"), bootToken: boot4.bootToken, powNonce: "0" });
    const mkHsReq = () => ({ method: "POST", url: "/__proxysnare/handshake", socket: { remoteAddress: "127.0.0.1" }, headers: makeBrowserHeaders({ "content-type": "application/json" }), readableEnded: true, body: Buffer.from(hsBody4) });
    const mkHsRes = () => ({ status: 0, headersSent: false, writableEnded: false, setHeader() {}, writeHead(c) { this.status = c; this.headersSent = true; }, end() { this.writableEnded = true; } });
    const res4A = mkHsRes(); const res4B = mkHsRes();
    const p4A = mw4A(mkHsReq(), res4A);
    try {
      await wait24(enteredBtP, 2000, "Pass-24 #4: Worker A never entered boot-token compareAndSet");
      const p4B = mw4B(mkHsReq(), res4B);
      await wait24(p4B, 2000, "Pass-24 #4: Worker B stalled on boot-token claim");
      holdFirstBt();
      await wait24(p4A, 2000, "Pass-24 #4: Worker A stalled after release");
    } finally {
      holdFirstBt();
    }
    assert.equal(btCasCalls.length, 2, `Pass-24 #4: Both workers MUST use compareAndSet for boot tokens (got ${btCasCalls.length})`);
    assert.ok(btCasCalls.every((c) => c.expectedPrev === null));
    assert.equal(btCasResults.filter(Boolean).length, 1, `Pass-24 #4: Exactly ONE worker may claim the boot token atomically (got ${JSON.stringify(btCasResults)})`);
    assert.deepEqual([res4A.status, res4B.status].sort((a, b) => a - b), [200, 403], "Pass-24 #4: One handshake succeeds (200) and concurrent replay fails (403)");
  }

  // (#5) Stalled post-commit head-repair journal lookup MUST NOT block confirmed live edge dispatch, canary ack, or follow-up commits!
  {
    const jMap5 = new Map();
    let stallNextRead = false;
    let releaseRepairRead;
    let enteredRepairRead;
    const repairGateP = new Promise((r) => { releaseRepairRead = r; });
    const repairEnteredP = new Promise((r) => { enteredRepairRead = r; });
    let repairHitCount = 0;
    const jStore5 = {
      supportsAbortSignal: true,
      async get(k) {
        if (stallNextRead && String(k).includes(":next:") && repairHitCount === 0) {
          repairHitCount += 1;
          enteredRepairRead();
          await repairGateP;
        }
        const v = jMap5.get(k);
        return v ? structuredClone(v) : null;
      },
      async set(k, v) {
        jMap5.set(k, structuredClone(v));
        if (String(k).startsWith("ps:sess:") && !String(k).includes(":next:") && v && v.lastSeq === 1) {
          stallNextRead = true; // Stall ONLY the post-commit head-repair journal lookup!
        }
      },
      async setIfNotExists(k, v) {
        if (jMap5.has(k)) return false;
        jMap5.set(k, structuredClone(v));
        return true;
      },
    };
    const mw5 = createProxySnareMiddleware({ mode: "strict", secret: "pass24-head-repair-nonblock-32b!", protectedPaths: ["/api"], store: jStore5 });
    const s5 = mw5.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    jMap5.set(`ps:sess:${s5.sessionId}`, structuredClone(mw5.engine.exportSessionRecord(s5.sessionId)));
    const mkReq5 = (seq, nonce, canary) => {
      const ts = String(Date.now());
      const prf = mw5.engine.signRequest({
        sessionKeyHex: s5.sessionKeyHex, method: "POST", pathWithQuery: "/api/repair-nonblock",
        body: "{}", seq, ts, nonce, canary, ctx: "ce=0;cdp=0;ug=0;ga=0;ik=0",
      });
      return {
        method: "POST", url: "/api/repair-nonblock", socket: { remoteAddress: "127.0.0.1" },
        headers: {
          "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
          "content-type": "application/json", "x-ps-session": s5.sessionId, "x-ps-seq": String(seq),
          "x-ps-ts": ts, "x-ps-nonce": nonce, "x-ps-canary": canary, "x-ps-proof": prf, "x-ps-ctx": "ce=0;cdp=0;ug=0;ga=0;ik=0",
        },
        _body: true, body: {}, rawBody: Buffer.from("{}"),
      };
    };
    const mkRes5 = () => ({ status: 200, headersSent: false, hdrs: {}, setHeader(k, v) { this.hdrs[k.toLowerCase()] = v; }, getHeader(k) { return this.hdrs[k.toLowerCase()] || ""; }, writeHead(c) { this.status = c; }, end() {} });
    try {
      const res5a = mkRes5();
      let dispatched5a = false;
      await wait24(
        mw5(mkReq5(1, "p24_rep_nonce_1", s5.canary), res5a, (e) => { if (!e) dispatched5a = true; }),
        1000,
        "Pass-24 #5: Stalled post-commit head-repair journal read blocked request acknowledgement!"
      );
      await wait24(repairEnteredP, 1000, "Pass-25 #5: Background head-repair read MUST actually enter the stalled ':next:' branch");
      assert.equal(dispatched5a, true, "Pass-24 #5: Confirmed live edge MUST dispatch without waiting for stalled head-repair read");
      const nextCanary5a = res5a.hdrs["x-ps-next-canary"];
      assert.ok(nextCanary5a, "Pass-24 #5: Confirmed live edge MUST receive canary acknowledgement");

      // While the background repair read is STILL stalled behind repairGateP, follow-up request #2 MUST commit & dispatch!
      const res5b = mkRes5();
      let dispatched5b = false;
      await wait24(
        mw5(mkReq5(2, "p24_rep_nonce_2", nextCanary5a), res5b, (e) => { if (!e) dispatched5b = true; }),
        1000,
        "Pass-25 #5: Follow-up request blocked while background head-repair read was still stalled!"
      );
      assert.equal(dispatched5b, true, "Pass-25 #5: Follow-up request MUST dispatch while repair gate is closed");
      assert.ok(res5b.hdrs["x-ps-next-canary"] && res5b.hdrs["x-ps-next-canary"] !== nextCanary5a, "Pass-25 #5: Follow-up request MUST rotate canary while repair gate is closed");
    } finally {
      releaseRepairRead();
    }
  }
});

test("46. Pass-25 audit regressions (stalled head write after journal edge commit does not block ack/queue, maxSessions=1 releases capacity on journal exhaustion while rejecting stale replay, pre-header POST timeout enters DONE before upload timeout/loadend, fallback RT scan does not evict observer-only URLs, whitespace-padded ' module ' script type is non-executable)", async () => {
  const { buildBrowserGuardScript } = require("../src/browser-guard.js");
  const wait25 = (p, ms, msg) => new Promise((res, rej) => {
    const t = setTimeout(() => rej(new Error(msg)), ms);
    p.then((v) => { clearTimeout(t); res(v); }, (e) => { clearTimeout(t); rej(e); });
  });

  // (#1) Stalled extStore.set(sessKey, nextRecord) after confirmed journal edge MUST NOT block ack or follow-up commits!
  {
    const map1 = new Map();
    let releaseHeadWrite;
    let enteredHeadWrite;
    const headWriteGateP = new Promise((r) => { releaseHeadWrite = r; });
    const headWriteEnteredP = new Promise((r) => { enteredHeadWrite = r; });
    let stalledHeadOnce = false;
    const store1 = {
      supportsAbortSignal: true,
      async get(k) { const v = map1.get(k); return v ? structuredClone(v) : null; },
      async set(k, v) {
        if (String(k).startsWith("ps:sess:") && !String(k).includes(":next:") && v && v.lastSeq === 1 && !stalledHeadOnce) {
          stalledHeadOnce = true;
          enteredHeadWrite();
          await headWriteGateP;
        }
        map1.set(k, structuredClone(v));
      },
      async setIfNotExists(k, v) {
        if (map1.has(k)) return false;
        map1.set(k, structuredClone(v));
        return true;
      },
    };
    const mw1 = createProxySnareMiddleware({ mode: "strict", secret: "pass25-head-write-nonblock-32b!!", protectedPaths: ["/api"], store: store1 });
    const s1 = mw1.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    map1.set(`ps:sess:${s1.sessionId}`, structuredClone(mw1.engine.exportSessionRecord(s1.sessionId)));
    const mkReq1 = (seq, nonce, canary) => {
      const ts = String(Date.now());
      const prf = mw1.engine.signRequest({
        sessionKeyHex: s1.sessionKeyHex, method: "POST", pathWithQuery: "/api/head-nonblock",
        body: "{}", seq, ts, nonce, canary, ctx: "ce=0;cdp=0;ug=0;ga=0;ik=0",
      });
      return {
        method: "POST", url: "/api/head-nonblock", socket: { remoteAddress: "127.0.0.1" },
        headers: {
          "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
          "content-type": "application/json", "x-ps-session": s1.sessionId, "x-ps-seq": String(seq),
          "x-ps-ts": ts, "x-ps-nonce": nonce, "x-ps-canary": canary, "x-ps-proof": prf, "x-ps-ctx": "ce=0;cdp=0;ug=0;ga=0;ik=0",
        },
        _body: true, body: {}, rawBody: Buffer.from("{}"),
      };
    };
    const mkRes1 = () => ({ status: 200, headersSent: false, hdrs: {}, setHeader(k, v) { this.hdrs[k.toLowerCase()] = v; }, getHeader(k) { return this.hdrs[k.toLowerCase()] || ""; }, writeHead(c) { this.status = c; }, end() {} });
    try {
      const res1a = mkRes1();
      let ok1a = false;
      await wait25(
        mw1(mkReq1(1, "p25_hw_nonce_1", s1.canary), res1a, (e) => { if (!e) ok1a = true; }),
        1000,
        "Pass-25 #1: Stalled head write blocked request acknowledgement!"
      );
      await wait25(headWriteEnteredP, 1000, "Pass-25 #1: Background head write never entered stalled set()");
      assert.equal(ok1a, true);
      const canary1a = res1a.hdrs["x-ps-next-canary"];
      assert.ok(canary1a && canary1a !== s1.canary);

      // Follow-up request #2 MUST also commit & dispatch while head write #1 is STILL stalled!
      const res1b = mkRes1();
      let ok1b = false;
      await wait25(
        mw1(mkReq1(2, "p25_hw_nonce_2", canary1a), res1b, (e) => { if (!e) ok1b = true; }),
        1000,
        "Pass-25 #1: Stalled head write blocked per-session commit queue!"
      );
      assert.equal(ok1b, true);
      assert.ok(res1b.hdrs["x-ps-next-canary"] && res1b.hdrs["x-ps-next-canary"] !== canary1a);
    } finally {
      releaseHeadWrite();
    }
  }

  // (#2) With maxSessions: 1, exhausting 64 edge-journal transitions releases capacity for replacement handshake
  // while keeping stale replay rejected and enforcing maxSessions=1 for active sessions!
  {
    const map2 = new Map();
    const store2 = {
      supportsAbortSignal: true,
      async get(k) { const v = map2.get(k); return v ? structuredClone(v) : null; },
      async set(k, v) { map2.set(k, structuredClone(v)); },
      async setIfNotExists(k, v) { if (map2.has(k)) return false; map2.set(k, structuredClone(v)); return true; },
    };
    const mw2 = createProxySnareMiddleware({
      mode: "strict", secret: "pass25-maxsessions-journal-32b!!", protectedPaths: ["/api"],
      maxSessions: 1, handshakePowBits: 0, requireGuardIntegrity: false, store: store2,
    });
    const s2 = mw2.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    map2.set(`ps:sess:${s2.sessionId}`, structuredClone(mw2.engine.exportSessionRecord(s2.sessionId)));
    // Seed session at journalSteps=63 so the very next signed transition hits the 64-step journal limit!
    const snap63 = { ...mw2.engine.exportSessionRecord(s2.sessionId), lastSeq: 63, journalSteps: 63 };
    map2.set(`ps:sess:${s2.sessionId}`, structuredClone(snap63));
    mw2.engine.importSessionRecord(snap63);

    const ts64 = String(Date.now());
    const prf64 = mw2.engine.signRequest({
      sessionKeyHex: s2.sessionKeyHex, method: "POST", pathWithQuery: "/api/step64",
      body: "{}", seq: 64, ts: ts64, nonce: "p25_j64_nonce_64", canary: s2.canary, ctx: "ce=0;cdp=0;ug=0;ga=0;ik=0",
    });
    const res64 = { status: 200, headersSent: false, hdrs: {}, setHeader(k, v) { this.hdrs[k.toLowerCase()] = v; }, getHeader(k) { return this.hdrs[k.toLowerCase()] || ""; }, writeHead(c) { this.status = c; }, end() {} };
    let ok64 = false;
    await mw2({
      method: "POST", url: "/api/step64", socket: { remoteAddress: "127.0.0.1" },
      headers: {
        "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
        "content-type": "application/json", "x-ps-session": s2.sessionId, "x-ps-seq": "64",
        "x-ps-ts": ts64, "x-ps-nonce": "p25_j64_nonce_64", "x-ps-canary": s2.canary, "x-ps-proof": prf64, "x-ps-ctx": "ce=0;cdp=0;ug=0;ga=0;ik=0",
      },
      _body: true, body: {}, rawBody: Buffer.from("{}"),
    }, res64, (e) => { if (!e) ok64 = true; });
    assert.equal(ok64, true);
    assert.equal(res64.hdrs["x-ps-rehandshake"], "1", "Pass-25 #2: 64th journal step MUST signal X-PS-Rehandshake: 1");

    // Replacement handshake MUST succeed (200 OK, NOT 503 SESSION_CAPACITY_EXCEEDED)!
    const ecdh2 = crypto.createECDH("prime256v1"); ecdh2.generateKeys();
    const boot2A = mw2.engine.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
    const mkHs2 = (bt) => ({
      method: "POST", url: "/__proxysnare/handshake", socket: { remoteAddress: "127.0.0.1" },
      headers: makeBrowserHeaders({ "content-type": "application/json" }), readableEnded: true,
      body: Buffer.from(JSON.stringify({ clientPubB64: ecdh2.getPublicKey().toString("base64"), bootToken: bt, powNonce: "0" })),
    });
    const resHsA = { status: 0, headersSent: false, writableEnded: false, setHeader() {}, writeHead(c) { this.status = c; this.headersSent = true; }, end() { this.writableEnded = true; } };
    await mw2(mkHs2(boot2A.bootToken), resHsA);
    assert.equal(resHsA.status, 200, `Pass-25 #2: Replacement handshake after journal exhaustion MUST succeed under maxSessions:1 (got ${resHsA.status})`);

    // While replacement session is active (can still advance), a second handshake MUST still hit 503 capacity limit!
    const boot2B = mw2.engine.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
    const resHsB = { status: 0, headersSent: false, writableEnded: false, setHeader() {}, writeHead(c) { this.status = c; this.headersSent = true; }, end() { this.writableEnded = true; } };
    await mw2(mkHs2(boot2B.bootToken), resHsB);
    assert.equal(resHsB.status, 503, `Pass-25 #2: Active session capacity limit MUST remain enforced (got ${resHsB.status})`);

    // Stale transition against the exhausted old session MUST still be rejected (403)!
    const resStale = { status: 200, headersSent: false, hdrs: {}, setHeader(k, v) { this.hdrs[k.toLowerCase()] = v; }, getHeader(k) { return this.hdrs[k.toLowerCase()] || ""; }, writeHead(c) { this.status = c; }, end() {} };
    let staleNext = false;
    await mw2({
      method: "POST", url: "/api/step64", socket: { remoteAddress: "127.0.0.1" },
      headers: {
        "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
        "content-type": "application/json", "x-ps-session": s2.sessionId, "x-ps-seq": "65",
        "x-ps-ts": ts64, "x-ps-nonce": "p25_j64_nonce_65", "x-ps-canary": res64.hdrs["x-ps-next-canary"],
        "x-ps-proof": mw2.engine.signRequest({ sessionKeyHex: s2.sessionKeyHex, method: "POST", pathWithQuery: "/api/step64", body: "{}", seq: 65, ts: ts64, nonce: "p25_j64_nonce_65", canary: res64.hdrs["x-ps-next-canary"], ctx: "ce=0;cdp=0;ug=0;ga=0;ik=0" }),
        "x-ps-ctx": "ce=0;cdp=0;ug=0;ga=0;ik=0",
      },
      _body: true, body: {}, rawBody: Buffer.from("{}"),
    }, resStale, (e) => { if (!e) staleNext = true; });
    assert.equal(staleNext, false);
    assert.equal(resStale.status, 403);
  }

  // (#7, #8, #9) Browser-guard VM regressions:
  //   (#7) Pre-header protected POST timeout enters readyState=4 & fires readystatechange BEFORE upload.timeout/upload.loadend -> timeout/loadend once;
  //   (#8) Fallback RT scan of 2,048 older scripts does NOT evict an observer-only newer chunk URL from verifiedUrlCache;
  //   (#9) <script type=" module "> (whitespace-padded) is NOT classified as executable module & does NOT latch dynamicInlineScriptInjected!
  {
    const eng25 = createProxySnareEngine({ mode: "strict", secret: "pass25-guard-vm-secret-32bytes!!", protectedPaths: ["/api"], handshakePowBits: 0 });
    const src25 = buildBrowserGuardScript({
      mode: "strict", protectedPaths: ["/api"], basePath: "/__proxysnare",
      serverVerifyPubB64: eng25.serverVerifyPubB64, allowDevTools: false, blockCdpActive: false, blockConsoleEval: true, requireGuardIntegrity: false,
    });
    const oldRt = [];
    for (let i = 0; i < 2048; i++) {
      oldRt.push({ name: `https://app.example/old-chunk-${i}.js`, initiatorType: "script", responseStatus: 200, decodedBodySize: 100 });
    }
    let rtResourceQueries25 = 0;
    const seen25 = new Map();
    const ctx = vm.createContext({
      window: null, self: null, globalThis: null,
      console: { log() {}, warn() {}, error() {}, debug() {} },
      setTimeout, clearTimeout, queueMicrotask,
      URL, URLSearchParams, TextEncoder, TextDecoder, Headers, Request, Response,
      crypto: globalThis.crypto,
      SubtleCrypto: globalThis.SubtleCrypto || Object.getPrototypeOf(globalThis.crypto.subtle).constructor,
      performance: {
        now: () => Date.now(),
        getEntriesByType: (t) => {
          if (t === "resource") { rtResourceQueries25 += 1; return oldRt; }
          return [];
        },
      },
      location: { origin: "https://app.example", href: "https://app.example/home", pathname: "/home", search: "", hash: "" },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8, languages: ["en-US"] },
    });
    ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
    const boot25 = `
      const _origTs = Function.prototype.toString;
      const _nr = new Set();
      globalThis._nr = _nr;
      const _domOk = new Set(["Event","ProgressEvent","EventTarget","Node","Document","Element","HTMLElement","HTMLIFrameElement","MutationObserver","PerformanceObserver","XMLHttpRequest","fetch","observe","takeRecords","disconnect","appendChild","insertBefore","removeChild","getAttribute","setAttribute","getAttributeNames","getElementsByTagName","querySelector","querySelectorAll","createElement","contains","remove","addEventListener","removeEventListener","dispatchEvent","open","send","abort","setRequestHeader","overrideMimeType","getResponseHeader","getAllResponseHeaders","get attributes","get children","get childElementCount","get readyState","get status","get contentWindow","get documentElement","get origin","get pathname","get stack","get headers","get redirected","get url","get type","now","getEntriesByType","debug","encode","decode","toString","TextEncoder","TextDecoder","Headers","Request","Response","URL","URLSearchParams","set","get","has","delete","append","clone","json","text","arrayBuffer","generateKey","exportKey","importKey","deriveBits","deriveKey","verify","sign","digest","getRandomValues","setTimeout","clearTimeout"]);
      Function.prototype.toString = function toString() {
        if (typeof this === "function" && (_nr.has(this) || _domOk.has(this.name))) return "function " + (this.name || "") + "() { [native code] }";
        return _origTs.call(this);
      };
      class Event { constructor(t) { this.type = t; } }
      class ProgressEvent extends Event { constructor(t, i = {}) { super(t); this.loaded = i.loaded || 0; this.total = i.total || 0; this.lengthComputable = Boolean(i.lengthComputable); } }
      class EventTarget {
        constructor() { this._ev = {}; }
        addEventListener(t, fn) { (this._ev[t] ||= []).push(fn); }
        removeEventListener(t, fn) { if (this._ev[t]) this._ev[t] = this._ev[t].filter((x) => x !== fn); }
        dispatchEvent(e) {
          const on = this["on" + e.type];
          if (typeof on === "function") on.call(this, e);
          for (const fn of (this._ev[e.type] || []).slice()) fn.call(this, e);
          return true;
        }
      }
      const _mos = [];
      class MutationObserver {
        constructor(cb) { this._cb = cb; this._q = []; this._roots = new Map(); this._scheduled = false; _mos.push(this); }
        observe(t, opts = {}) {
          if (!t) return;
          this._roots.set(t, {
            childList: Boolean(opts && opts.childList),
            attributes: Boolean(opts && (opts.attributes || opts.attributeOldValue || opts.attributeFilter)),
            characterData: Boolean(opts && (opts.characterData || opts.characterDataOldValue)),
            subtree: Boolean(opts && opts.subtree),
            attributeOldValue: Boolean(opts && opts.attributeOldValue),
            attributeFilter: Array.isArray(opts && opts.attributeFilter) ? opts.attributeFilter.slice() : null,
          });
        }
        takeRecords() { return this._q.splice(0); }
        disconnect() { this._roots.clear(); this._q.length = 0; }
      }
      const _queueMut = (target, rec) => {
        for (const m of _mos) {
          let matchedOpts = null;
          for (const [r, opts] of m._roots.entries()) {
            const nodeMatch = r === target || (opts.subtree && typeof r.contains === "function" && r.contains(target));
            if (!nodeMatch) continue;
            if (rec.type === "childList" && !opts.childList) continue;
            if (rec.type === "attributes" && (!opts.attributes || (opts.attributeFilter && !opts.attributeFilter.includes(rec.attributeName)))) continue;
            if (rec.type === "characterData" && !opts.characterData) continue;
            matchedOpts = opts;
            break;
          }
          if (!matchedOpts) continue;
          const outRec = rec.type === "attributes" && !matchedOpts.attributeOldValue ? { ...rec, oldValue: null } : rec;
          m._q.push(outRec);
          if (!m._scheduled) {
            m._scheduled = true;
            queueMicrotask(() => {
              m._scheduled = false;
              if (m._roots.size === 0 || m._q.length === 0) return;
              const batch = m._q.splice(0);
              m._cb(batch, m);
            });
          }
        }
      };
      const _pos = [];
      class PerformanceObserver {
        constructor(cb) { this._cb = cb; this._q = []; _pos.push(this); }
        observe() {}
        takeRecords() { return this._q.splice(0); }
        disconnect() {}
      }
      globalThis.__pushPoEntry = (ent) => {
        for (const p of _pos) p._cb({ getEntries: () => [ent] });
      };
      class Node extends EventTarget {
        constructor() { super(); this.children = []; this.childNodes = this.children; this.parentNode = null; }
        get childElementCount() { return this.children.length; }
        appendChild(c) {
          c.parentNode = this; this.children.push(c);
          _queueMut(this, { type: "childList", target: this, addedNodes: [c], removedNodes: [] });
          return c;
        }
        contains(n) { let cur = n; while (cur) { if (cur === this) return true; cur = cur.parentNode; } return false; }
      }
      class Element extends Node {
        constructor(tag = "DIV", attrs = {}) { super(); this.nodeType = 1; this.tagName = tag.toUpperCase(); this.localName = tag.toLowerCase(); this._a = { ...attrs }; this.textContent = ""; }
        get attributes() { return Object.entries(this._a).map(([name, value]) => ({ name, value })); }
        getAttribute(n) { const k = String(n).toLowerCase(); return Object.prototype.hasOwnProperty.call(this._a, k) ? this._a[k] : null; }
        getAttributeNames() { return Object.keys(this._a); }
        setAttribute(n, v) { this._a[String(n).toLowerCase()] = String(v); }
        getElementsByTagName(t) { return []; }
        remove() {}
      }
      class HTMLElement extends Element {}
      class HTMLIFrameElement extends HTMLElement { constructor() { super("IFRAME"); } get contentWindow() { return globalThis.__ifr25; } }
      class Document extends Node {
        constructor() {
          super(); this.nodeType = 9; this.readyState = "complete"; this.baseURI = "https://app.example/home";
          this.location = { href: "https://app.example/home", origin: "https://app.example" };
          this.documentElement = new Element("HTML"); this.documentElement.parentNode = this; this.head = new Element("HEAD"); this.body = new Element("BODY");
          this.documentElement.children.push(this.head, this.body); this.head.parentNode = this.documentElement; this.body.parentNode = this.documentElement;
          this._initBtn = new Element("BUTTON", { onclick: "runApp()" }); this.body.children.push(this._initBtn); this._initBtn.parentNode = this.body;
        }
        createElement(t) { return String(t).toLowerCase() === "iframe" ? new HTMLIFrameElement() : new Element(t); }
        querySelector(sel) { return sel.includes("[onclick]") ? this._initBtn : null; }
        querySelectorAll(sel) { return sel === "*" ? [this.documentElement, this.head, this.body, this._initBtn] : []; }
        get scripts() { return []; }
      }
      class XMLHttpRequest extends EventTarget {
        constructor() { super(); this._rs = 0; this._st = 0; this._h = new Map(); this.responseType = ""; this.timeout = 0; this.withCredentials = false; this.upload = new EventTarget(); }
        get readyState() { return this._rs; }
        get status() { return this._st; }
        open(m, u) { const w = this._rs; this._m = m; this._u = u; this._h = new Map(); this._rs = 1; if (w !== 1) this.dispatchEvent(new Event("readystatechange")); }
        setRequestHeader(k, v) { this._h.set(String(k).toLowerCase(), String(v)); }
        abort() { if (this._rs !== 1) this._rs = 0; }
        getResponseHeader() { return null; }
        getAllResponseHeaders() { return ""; }
        send() {
          (globalThis.__innerSends25 = globalThis.__innerSends25 || []).push({ xhr: this, headers: new Map(this._h) });
          (globalThis.__innerTimeouts25 = globalThis.__innerTimeouts25 || []).push(this.timeout);
          // Simulate native pre-header timeout: DONE -> upload.timeout -> upload.loadend -> timeout -> loadend
          queueMicrotask(() => {
            this._rs = 4; this._st = 0;
            this.dispatchEvent(new Event("readystatechange"));
            this.upload.dispatchEvent(new ProgressEvent("timeout"));
            this.upload.dispatchEvent(new ProgressEvent("loadend"));
            this.dispatchEvent(new ProgressEvent("timeout"));
            this.dispatchEvent(new ProgressEvent("loadend"));
          });
        }
      }
      globalThis.Event = Event; globalThis.ProgressEvent = ProgressEvent; globalThis.EventTarget = EventTarget;
      globalThis.Node = Node; globalThis.Document = Document; globalThis.Element = Element; globalThis.HTMLElement = HTMLElement;
      globalThis.HTMLIFrameElement = HTMLIFrameElement; globalThis.MutationObserver = MutationObserver; globalThis.PerformanceObserver = PerformanceObserver;
      globalThis.XMLHttpRequest = XMLHttpRequest; globalThis.document = new Document();
      globalThis.addEventListener = () => {}; globalThis.removeEventListener = () => {};
    `;
    const ifr25 = vm.runInContext(`(() => { const o = Function.prototype.toString; Function.prototype.toString = function toString() { if (typeof this === "function" && globalThis.__ok(this)) return "function " + (this.name || "") + "() { [native code] }"; return o.call(this); }; return globalThis; })();`, vm.createContext({
      console: ctx.console, TextEncoder, Headers, Response, setTimeout, clearTimeout,
      __ok: (fn) => Boolean(ctx._nr && ctx._nr.has(fn)) || new Set(["Event","ProgressEvent","EventTarget","Node","Document","Element","HTMLElement","HTMLIFrameElement","MutationObserver","PerformanceObserver","XMLHttpRequest","fetch","observe","takeRecords","disconnect","appendChild","insertBefore","removeChild","getAttribute","setAttribute","getAttributeNames","getElementsByTagName","querySelector","querySelectorAll","createElement","contains","remove","addEventListener","removeEventListener","dispatchEvent","open","send","abort","setRequestHeader","overrideMimeType","getResponseHeader","getAllResponseHeaders","get attributes","get children","get childElementCount","get readyState","get status","get contentWindow","get documentElement","get origin","get pathname","get stack","get headers","get redirected","get url","get type","now","getEntriesByType","debug","encode","decode","toString","TextEncoder","TextDecoder","Headers","Request","Response","URL","URLSearchParams","set","get","has","delete","append","clone","json","text","arrayBuffer","generateKey","exportKey","importKey","deriveBits","deriveKey","verify","sign","digest","getRandomValues","setTimeout","clearTimeout"]).has(fn.name),
    }));
    ctx.__ifr25 = ifr25;
    vm.runInContext(boot25, ctx, { filename: "https://app.example/home" });
    ifr25.Event = ctx.Event; ifr25.EventTarget = ctx.EventTarget; ifr25.MutationObserver = ctx.MutationObserver; ifr25.PerformanceObserver = ctx.PerformanceObserver;
    ctx.__hostFetch25 = async (input, init) => {
      const u = typeof input === "string" ? input : input.url;
      if (u.endsWith("/__proxysnare/boot")) return new Response(JSON.stringify(eng25.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
      if (u.endsWith("/__proxysnare/handshake")) {
        const p = JSON.parse(String((init && init.body) || "{}"));
        const hsBind = crypto.createHash("sha256").update(`${p.guardHash || ""}|${p.cdpActive ? "1" : "0"}|${p.browserProof?.d || ""}`).digest("hex");
        return new Response(JSON.stringify(eng25.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: p.clientPubB64, bootToken: p.bootToken, hsBind })), { status: 200, headers: { "content-type": "application/json" } });
      }
      seen25.set(new URL(u, "https://app.example").pathname, new Headers(init && init.headers).get("X-PS-Ctx") || "");
      return new Response("ok", { status: 200 });
    };
    vm.runInContext(`globalThis.fetch = function fetch(i, o) { return globalThis.__hostFetch25(i, o); }; _nr.add(globalThis.fetch);`, ctx);
    vm.runInContext(src25, ctx, { filename: "https://app.example/__proxysnare/guard.js" });

    // (#7 / Pass-46 #7) Warm session first so cold ECDH WebCrypto latency is never charged against xt.timeout=50,
    //                   then verify pre-header protected POST timeout publishes readyState=4 & readystatechange BEFORE upload.timeout/upload.loadend!
    const warm25 = await ctx.fetch("/api/warm-session-25");
    assert.equal(warm25.status, 200, "Pass-46 #7 setup: Session warmup fetch MUST succeed before timed XHR assertion");
    const xt = new ctx.XMLHttpRequest();
    const trace7 = [];
    const done7P = new Promise((res) => {
      xt.addEventListener("readystatechange", () => trace7.push(`rs:${xt.readyState}`));
      xt.upload.addEventListener("timeout", () => trace7.push(`up:timeout:rs=${xt.readyState}`));
      xt.upload.addEventListener("loadend", () => trace7.push(`up:loadend:rs=${xt.readyState}`));
      xt.addEventListener("timeout", () => trace7.push(`timeout:rs=${xt.readyState}`));
      xt.addEventListener("loadend", () => { trace7.push(`loadend:rs=${xt.readyState}`); res(); });
    });
    xt.open("POST", "/api/prehdr-timeout", true);
    xt.timeout = 50;
    xt.send("payload");
    await wait25(done7P, 2000, "Pass-25 #7: Pre-header POST timeout never reached loadend");
    assert.equal(ctx.__innerSends25.length, 1, `Pass-42 #9: Guard MUST dispatch through a distinct inner XHR (got ${ctx.__innerSends25 && ctx.__innerSends25.length})`);
    assert.notEqual(ctx.__innerSends25[0].xhr, xt, "Pass-42 #9: Inner transport XHR instance MUST differ from outer xt");
    assert.ok(ctx.__innerSends25[0].headers.get("x-ps-proof"), "Pass-42 #9: Inner transport XHR MUST carry signed X-PS-Proof header");
    assert.equal(ctx.__innerTimeouts25.length, 1, `Pass-29 #4: Guard MUST forward remaining xt.timeout budget to inner XHR (got ${JSON.stringify(ctx.__innerTimeouts25)})`);
    assert.ok(
      ctx.__innerTimeouts25[0] > 0 && ctx.__innerTimeouts25[0] <= 50,
      `Pass-29 #4 / Pass-36 #6: Inner XHR MUST receive remaining timeout budget <= 50ms (got ${JSON.stringify(ctx.__innerTimeouts25)})`
    );
    assert.deepEqual(
      trace7,
      ["rs:1", "rs:4", "up:timeout:rs=4", "up:loadend:rs=4", "timeout:rs=4", "loadend:rs=4"],
      `Pass-25 #7: Outer XHR MUST enter DONE and fire readystatechange BEFORE forwarding upload timeout/loadend (got ${JSON.stringify(trace7)})`
    );

    // (#8 / Pass-44 #6) Establish ce=1 BEFORE observer delivery for observer-only-chunk.js,
    //                   then prove observer delivery yields ce=0 BOTH before and after an unrelated fallback RT scan of 2,048 older scripts!
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/before-observer-entry", { method: "POST", body: "{}" }));`, ctx, { filename: "https://app.example/observer-only-chunk.js" });
    assert.ok(
      (seen25.get("/api/before-observer-entry") || "").includes("ce=1"),
      `Pass-44 #6: Without observer entry, observer-only-chunk.js MUST be untrusted (ce=1, got ${seen25.get("/api/before-observer-entry")})`
    );
    ctx.__pushPoEntry({ name: "https://app.example/observer-only-chunk.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 512 });
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/after-observer-before-scan", { method: "POST", body: "{}" }));`, ctx, { filename: "https://app.example/observer-only-chunk.js" });
    assert.ok(
      (seen25.get("/api/after-observer-before-scan") || "").includes("ce=0"),
      `Pass-44 #6: After observer delivery, observer-only-chunk.js MUST classify as ce=0 before fallback scan (got ${seen25.get("/api/after-observer-before-scan")})`
    );
    const rtQueriesBeforeMiss = rtResourceQueries25;
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/miss-trigger", { method: "POST", body: "{}" }));`, ctx, { filename: "https://app.example/not-in-rt.js" });
    assert.ok(
      rtResourceQueries25 > rtQueriesBeforeMiss,
      `Pass-25 #8: Uncached /api/miss-trigger caller MUST trigger fallback Resource Timing scan (before=${rtQueriesBeforeMiss}, after=${rtQueriesBeforeMiss ? rtResourceQueries25 : rtResourceQueries25})`
    );
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/after-fallback-scan", { method: "POST", body: "{}" }));`, ctx, { filename: "https://app.example/observer-only-chunk.js" });
    assert.ok(
      (seen25.get("/api/after-fallback-scan") || "").includes("ce=0"),
      `Pass-25 #8: Fallback RT scan of 2,048 older scripts MUST NOT evict observer-only chunk URL (got ${seen25.get("/api/after-fallback-scan")})`
    );

    // (#9) Inserting <script type=" module "> (whitespace-padded) is NOT an executable module script and MUST NOT latch dynamicInlineScriptInjected!
    await vm.runInContext(`
      Promise.resolve().then(() => {
        const paddedMod = document.createElement("script");
        paddedMod.setAttribute("type", " module ");
        paddedMod.textContent = "export const x = 1;";
        document.body.appendChild(paddedMod);
      });
    `, ctx, { filename: "<anonymous>" });
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/after-padded-module", { method: "POST", body: "{}" }));`, ctx, { filename: "https://app.example/home" });
    assert.ok(
      (seen25.get("/api/after-padded-module") || "").includes("ce=0"),
      `Pass-25 #9: Whitespace-padded type=" module " is non-executable and MUST NOT latch dynamicInlineScriptInjected (got ${seen25.get("/api/after-padded-module")})`
    );
  }
});

test("47. Pass-26 audit regressions (whitespace-only script type inert during seeding, pre-built detached open shadowRoot verified mount, abort() inside upload-timeout DONE handler does not replace timeout with abort, exact script identity /app?asset=js vs /app?view=home on DOM auth, zero-byte send('') upload events vs send(null), lost-race head repair non-blocking, commitSessionTransition error emits onDetect once before next(err), cross-worker maxSessions=1 exhausted-journal reconciliation on replacement handshake, public inspectRequest hides internal controls)", async () => {
  const wait26 = (p, ms, msg) => new Promise((res, rej) => {
    const t = setTimeout(() => rej(new Error(msg)), ms);
    p.then((v) => { clearTimeout(t); res(v); }, (e) => { clearTimeout(t); rej(e); });
  });

  // (#10) Lost-race head repair write stalling on Worker B MUST NOT block Worker B's per-session commit queue for subsequent requests!
  {
    const shared = new Map();
    let releaseLostRepair = null;
    const lostRepairGateP = new Promise((r) => { releaseLostRepair = r; });
    let lostRepairEnteredRes = null;
    const lostRepairEnteredP = new Promise((r) => { lostRepairEnteredRes = r; });
    let workerBEdgeEnteredRes = null;
    const workerBEdgeEnteredP = new Promise((r) => { workerBEdgeEnteredRes = r; });
    let releaseWorkerBEdge = null;
    const workerBEdgeGateP = new Promise((r) => { releaseWorkerBEdge = r; });
    let workerBSetCalls = 0;
    let workerBEdgeBlockedOnce = false;

    const makeWorkerStore = (isWorkerB) => ({
      supportsAbortSignal: true,
      async get(k) { return shared.has(k) ? structuredClone(shared.get(k)) : undefined; },
      async set(k, v) {
        if (isWorkerB && k.startsWith("ps:sess:")) {
          workerBSetCalls += 1;
          if (workerBSetCalls === 1) {
            lostRepairEnteredRes();
            await lostRepairGateP;
          }
        }
        shared.set(k, structuredClone(v));
      },
      async setIfNotExists(k, v) {
        if (isWorkerB && !workerBEdgeBlockedOnce && k.includes(":next:")) {
          workerBEdgeBlockedOnce = true;
          workerBEdgeEnteredRes();
          await workerBEdgeGateP;
        }
        if (shared.has(k)) return false;
        shared.set(k, structuredClone(v));
        return true;
      },
    });
    const mwA = createProxySnareMiddleware({
      mode: "strict", secret: "pass26-lost-race-secret-32bytes!", protectedPaths: ["/api"], store: makeWorkerStore(false),
    });
    const mwB = createProxySnareMiddleware({
      mode: "strict", secret: "pass26-lost-race-secret-32bytes!", protectedPaths: ["/api"], store: makeWorkerStore(true),
    });
    const s = mwA.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    const snap0 = structuredClone(mwA.engine.exportSessionRecord(s.sessionId));
    shared.set(`ps:sess:${s.sessionId}`, snap0);
    mwB.engine.importSessionRecord(structuredClone(snap0));

    const ts1 = String(Date.now());
    const prfA = mwA.engine.signRequest({
      sessionKeyHex: s.sessionKeyHex, method: "POST", pathWithQuery: "/api/lr1",
      body: "{}", seq: 1, ts: ts1, nonce: "p26_lr_nonce_a1", canary: s.canary, ctx: "ce=0;cdp=0;ug=1;ga=10;ik=0",
    });
    const prfBStale = mwB.engine.signRequest({
      sessionKeyHex: s.sessionKeyHex, method: "POST", pathWithQuery: "/api/lr1-b",
      body: "{}", seq: 1, ts: ts1, nonce: "p26_lr_nonce_b1", canary: s.canary, ctx: "ce=0;cdp=0;ug=1;ga=10;ik=0",
    });

    try {
      // Start Worker B first so it passes pre-body lookup on seq=0 and pauses right at setIfNotExists(edgeKey)!
      let bStaleStatus = 0;
      const bStaleP = mwB(
        { method: "POST", url: "/api/lr1-b", socket: { remoteAddress: "127.0.0.1" }, headers: { "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "content-type": "application/json", "x-ps-session": s.sessionId, "x-ps-seq": "1", "x-ps-ts": ts1, "x-ps-nonce": "p26_lr_nonce_b1", "x-ps-canary": s.canary, "x-ps-proof": prfBStale, "x-ps-ctx": "ce=0;cdp=0;ug=1;ga=10;ik=0" }, _body: true, body: {}, rawBody: Buffer.from("{}") },
        { headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead(c) { bStaleStatus = c; }, end() {} },
        () => {}
      );
      await wait26(workerBEdgeEnteredP, 2000, "Pass-26 #10: Worker B never reached setIfNotExists(edgeKey)");

      // Now Worker A claims seq=0->1 edge first!
      const hdrsA = {};
      let dispA = false;
      await mwA(
        { method: "POST", url: "/api/lr1", socket: { remoteAddress: "127.0.0.1" }, headers: { "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "content-type": "application/json", "x-ps-session": s.sessionId, "x-ps-seq": "1", "x-ps-ts": ts1, "x-ps-nonce": "p26_lr_nonce_a1", "x-ps-canary": s.canary, "x-ps-proof": prfA, "x-ps-ctx": "ce=0;cdp=0;ug=1;ga=10;ik=0" }, _body: true, body: {}, rawBody: Buffer.from("{}") },
        { headersSent: false, setHeader(k, v) { hdrsA[k.toLowerCase()] = v; }, getHeader(k) { return hdrsA[k.toLowerCase()] || ""; }, writeHead() {}, end() {} },
        () => { dispA = true; }
      );
      assert.equal(dispA, true);
      const nextCanary1 = hdrsA["x-ps-next-canary"];
      assert.ok(nextCanary1);

      // Release Worker B's edge claim -> returns false (lost race!) -> schedules lost-race head repair (which stalls!) and returns 403 promptly!
      releaseWorkerBEdge();
      await wait26(bStaleP, 2000, "Pass-26 #10: Lost-race head repair stall MUST NOT block stale-predecessor response");
      assert.equal(bStaleStatus, 403);
      await wait26(lostRepairEnteredP, 2000, "Pass-26 #10: Lost-race head repair never entered stalled set()");

      // While lost-race head repair is STILL stalled on Worker B, a valid seq=2 request on Worker B MUST commit and dispatch immediately!
      const ts2 = String(Date.now());
      const prfB2 = mwB.engine.signRequest({
        sessionKeyHex: s.sessionKeyHex, method: "POST", pathWithQuery: "/api/lr2-b",
        body: "{}", seq: 2, ts: ts2, nonce: "p26_lr_nonce_b2", canary: nextCanary1, ctx: "ce=0;cdp=0;ug=1;ga=10;ik=0",
      });
      let dispB2 = false;
      let errB2 = null;
      const b2Hdrs = {};
      await wait26(
        mwB(
          { method: "POST", url: "/api/lr2-b", socket: { remoteAddress: "127.0.0.1" }, headers: { "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "content-type": "application/json", "x-ps-session": s.sessionId, "x-ps-seq": "2", "x-ps-ts": ts2, "x-ps-nonce": "p26_lr_nonce_b2", "x-ps-canary": nextCanary1, "x-ps-proof": prfB2, "x-ps-ctx": "ce=0;cdp=0;ug=1;ga=10;ik=0" }, _body: true, body: {}, rawBody: Buffer.from("{}") },
          { headersSent: false, setHeader(k, v) { b2Hdrs[String(k).toLowerCase()] = v; }, getHeader(k) { return b2Hdrs[String(k).toLowerCase()] || ""; }, writeHead() {}, end() {} },
          (err) => {
            if (err) errB2 = err;
            else dispB2 = true;
          }
        ),
        2000,
        "Pass-26 #10: Subsequent valid request on Worker B MUST NOT block on stalled lost-race head repair"
      );
      assert.equal(errB2, null, `Pass-26 #10: Subsequent valid Worker B request MUST NOT call next(err) (got ${errB2})`);
      assert.equal(dispB2, true, "Pass-26 #10: Subsequent valid Worker B request MUST dispatch normally before lost-race repair finishes");
      assert.ok(
        b2Hdrs["x-ps-next-canary"] && b2Hdrs["x-ps-next-canary"] !== nextCanary1,
        `Pass-26 #10: Successful Worker B commit MUST emit rotated X-PS-Next-Canary before lost-race repair finishes (got ${JSON.stringify(b2Hdrs)})`
      );
    } finally {
      releaseWorkerBEdge();
      releaseLostRepair();
    }
  }

  // (#11) Below-threshold anomaly + nonce claim succeeds + commitSessionTransition rejects -> onDetect emitted ONCE before next(err)!
  {
    const m11 = new Map();
    const detected11 = [];
    const store11 = {
      supportsAbortSignal: true,
      async get(k) { return m11.has(k) ? structuredClone(m11.get(k)) : undefined; },
      async set(k, v) { m11.set(k, structuredClone(v)); },
      async setIfNotExists(k, v) {
        if (k.includes(":next:")) throw new Error("COMMIT_EDGE_STORE_DOWN_26");
        if (m11.has(k)) return false;
        m11.set(k, structuredClone(v));
        return true;
      },
    };
    const mw11 = createProxySnareMiddleware({
      mode: "balanced", secret: "pass26-commit-err-secret-32byte!", protectedPaths: ["/api"], store: store11,
      onDetect: (v) => detected11.push(v),
    });
    const s11 = mw11.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    m11.set(`ps:sess:${s11.sessionId}`, structuredClone(mw11.engine.exportSessionRecord(s11.sessionId)));
    const ts11 = String(Date.now());
    const ctx11 = "ce=0;cdp=1;ug=0;ga=0;ik=0";
    const prf11 = mw11.engine.signRequest({
      sessionKeyHex: s11.sessionKeyHex, method: "POST", pathWithQuery: "/api/commit-err",
      body: "{}", seq: 1, ts: ts11, nonce: "p26_commit_err_n1", canary: s11.canary, ctx: ctx11,
    });
    let nextErr11 = null;
    let detectedAtNext11 = -1;
    await mw11(
      { method: "POST", url: "/api/commit-err", socket: { remoteAddress: "127.0.0.1" }, headers: { "user-agent": CHROME_UA, "connection": "close", "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "content-type": "application/json", "x-ps-session": s11.sessionId, "x-ps-seq": "1", "x-ps-ts": ts11, "x-ps-nonce": "p26_commit_err_n1", "x-ps-canary": s11.canary, "x-ps-proof": prf11, "x-ps-ctx": ctx11 }, _body: true, body: {}, rawBody: Buffer.from("{}") },
      { headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead() {}, end() {} },
      (e) => { detectedAtNext11 = detected11.length; nextErr11 = e; }
    );
    assert.ok(nextErr11 && /COMMIT_EDGE_STORE_DOWN_26/.test(String(nextErr11.message || nextErr11)));
    assert.equal(detectedAtNext11, 1, "Pass-26 #11: onDetect MUST fire before next(err) when commitSessionTransition throws");
    assert.equal(detected11.length, 1, "Pass-26 #11: onDetect MUST fire exactly once");
  }

  // (#9 & #12) Cross-worker maxSessions=1 journal mode: Worker A issues S1 (seq=0), Worker B exhausts all 64 steps on S1,
  //            replacement /handshake lands on Worker A -> Worker A reconciles S1 from durable store, reclaims it, and issues S2 (200 OK)!
  //            If S1 can still advance (< 64 steps), Worker A retains S1 and returns 503 SESSION_CAPACITY_EXCEEDED!
  {
    const shared12 = new Map();
    const store12 = {
      supportsAbortSignal: true,
      async get(k) { return shared12.has(k) ? structuredClone(shared12.get(k)) : undefined; },
      async set(k, v) { shared12.set(k, structuredClone(v)); },
      async setIfNotExists(k, v) { if (shared12.has(k)) return false; shared12.set(k, structuredClone(v)); return true; },
    };
    const mwA = createProxySnareMiddleware({
      mode: "strict", secret: "pass26-cap-reconcile-secret-32b!", protectedPaths: ["/api"], maxSessions: 1,
      requireBootToken: false, requireGuardIntegrity: false, store: store12,
    });
    const mwB = createProxySnareMiddleware({
      mode: "strict", secret: "pass26-cap-reconcile-secret-32b!", protectedPaths: ["/api"], maxSessions: 1,
      requireBootToken: false, requireGuardIntegrity: false, store: store12,
    });
    const s1 = mwA.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    const snap1 = structuredClone(mwA.engine.exportSessionRecord(s1.sessionId));
    shared12.set(`ps:sess:${s1.sessionId}`, snap1);

    const doHandshakeOnA = async () => {
      const ecdh = crypto.createECDH("prime256v1");
      ecdh.generateKeys();
      let st = 0; let body = "";
      await mwA(
        { method: "POST", url: "/__proxysnare/handshake", socket: { remoteAddress: "127.0.0.1" }, headers: { "host": "app.example", "user-agent": CHROME_UA, "accept-language": "en-US,en;q=0.9", "content-type": "application/json", "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "origin": "https://app.example" }, _body: true, body: { clientPubB64: ecdh.getPublicKey().toString("base64") } },
        { headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead(c) { st = c; }, end(b) { body = String(b || ""); } },
        () => {}
      );
      return { status: st, json: JSON.parse(body || "{}") };
    };

    // While S1 is NOT exhausted (journalSteps = 1 < 64), replacement handshake on A MUST return 503 SESSION_CAPACITY_EXCEEDED!
    shared12.set(`ps:sess:${s1.sessionId}`, { ...snap1, lastSeq: 1, journalSteps: 1 });
    const hsBusy = await doHandshakeOnA();
    assert.equal(hsBusy.status, 503, `Pass-26 #12: Active non-exhausted session MUST NOT be reclaimed (got ${JSON.stringify(hsBusy)})`);
    assert.equal(hsBusy.json.error, "SESSION_CAPACITY_EXCEEDED");

    // Now Worker B advances S1 to 64th journal step (exhausted!) while Worker A STILL holds local seq=0 snapshot!
    shared12.set(`ps:sess:${s1.sessionId}`, { ...snap1, lastSeq: 63, journalSteps: 63 });
    const ts64 = String(Date.now());
    const prf64 = mwB.engine.signRequest({
      sessionKeyHex: s1.sessionKeyHex, method: "POST", pathWithQuery: "/api/step64",
      body: "{}", seq: 64, ts: ts64, nonce: "p26_exhaust_n64", canary: snap1.canary, ctx: "ce=0;cdp=0;ug=1;ga=10;ik=0",
    });
    const bHdrs = {};
    let dispB64 = false;
    let errB64 = null;
    await mwB(
      { method: "POST", url: "/api/step64", socket: { remoteAddress: "127.0.0.1" }, headers: { "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "content-type": "application/json", "x-ps-session": s1.sessionId, "x-ps-seq": "64", "x-ps-ts": ts64, "x-ps-nonce": "p26_exhaust_n64", "x-ps-canary": snap1.canary, "x-ps-proof": prf64, "x-ps-ctx": "ce=0;cdp=0;ug=1;ga=10;ik=0" }, _body: true, body: {}, rawBody: Buffer.from("{}") },
      { headersSent: false, setHeader(k, v) { bHdrs[k.toLowerCase()] = v; }, getHeader(k) { return bHdrs[k.toLowerCase()] || ""; }, writeHead() {}, end() {} },
      (err) => { errB64 = err || null; if (!err) dispB64 = true; }
    );
    assert.equal(errB64, null, `Pass-31 #1: Step 64 must dispatch without next(err) (got ${errB64})`);
    assert.equal(dispB64, true);
    assert.equal(bHdrs["x-ps-rehandshake"], "1");

    // Replacement handshake lands on Worker A (which still has seq=0 locally!) -> MUST reconcile durable journal, reclaim S1, and return 200 OK!
    const hsOk = await doHandshakeOnA();
    assert.equal(hsOk.status, 200, `Pass-26 #12: Replacement handshake on Worker A MUST reclaim durable-exhausted S1 (got ${JSON.stringify(hsOk)})`);
    assert.ok(hsOk.json.sessionId && hsOk.json.sessionId !== s1.sessionId);

    // (#13) Public inspectRequest on a valid signed deferred transition proposes nextCanary without mutating live session
    //       and keeps private transition payload (_pendingAdvance, _nonceBurned) non-enumerable / off public verdict keys!
    const pubEng = createProxySnareEngine({ mode: "strict", secret: "pass26-pub-verdict-secret-32byte!", protectedPaths: ["/api"] });
    const pubSess = pubEng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    const pubTs = String(Date.now());
    const pubCtx = "ce=0;cdp=0;ug=1;ga=10;ik=0";
    const pubPrf = pubEng.signRequest({
      sessionKeyHex: pubSess.sessionKeyHex, method: "POST", pathWithQuery: "/api/pub-defer",
      body: "{}", seq: 1, ts: pubTs, nonce: "p26_pub_defer_nonce1", canary: pubSess.canary, ctx: pubCtx,
    });
    const pubVerdict = pubEng.inspectRequest({
      method: "POST", url: "/api/pub-defer", body: "{}", ip: "127.0.0.1",
      headers: {
        "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "content-type": "application/json",
        "x-ps-session": pubSess.sessionId, "x-ps-seq": "1", "x-ps-ts": pubTs, "x-ps-nonce": "p26_pub_defer_nonce1",
        "x-ps-canary": pubSess.canary, "x-ps-proof": pubPrf, "x-ps-ctx": pubCtx,
      },
      deferSessionAdvance: true, deferTelemetry: true,
    });
    assert.equal(pubVerdict.ok, true, `Pass-26 #13: Valid signed deferred request MUST allow (got ${JSON.stringify(pubVerdict)})`);
    assert.equal(pubVerdict.blocked, false, `Pass-26 #13: Valid signed deferred request MUST NOT block (got ${JSON.stringify(pubVerdict)})`);
    assert.ok(pubVerdict.nextCanary && pubVerdict.nextCanary !== pubSess.canary, "Pass-26 #13: Deferred signed request MUST propose a rotated nextCanary");
    assert.equal(pubEng.exportSessionRecord(pubSess.sessionId).lastSeq, 0, "Pass-26 #13: deferSessionAdvance:true MUST NOT advance live session record");
    assert.equal(Object.keys(pubVerdict).includes("_pendingAdvance"), false, "Pass-26 #13: Public verdict keys MUST NOT expose _pendingAdvance");
    assert.equal(Object.keys(pubVerdict).includes("_nonceBurned"), false, "Pass-26 #13: Public verdict keys MUST NOT expose _nonceBurned");
  }

  // (#1, #2, #3, #4, #5) Browser-guard Pass-26 regressions in VM!
  const makeGuardVm26 = ({ docHref = "https://app.example/home", initScripts = [], extraScriptTags = [], hasInitBtn = false, xhrMode = "ok" } = {}) => {
    const eng = createProxySnareEngine({ mode: "strict", secret: "pass26-guard-vm-secret-32bytes!!", protectedPaths: ["/api"], handshakePowBits: 0, requireBootToken: false });
    const src = buildBrowserGuardScript({
      mode: "strict", protectedPaths: ["/api"], basePath: "/__proxysnare",
      serverVerifyPubB64: eng.serverVerifyPubB64, allowDevTools: false, blockCdpActive: false, blockConsoleEval: true, requireGuardIntegrity: false, requireBootToken: false,
    });
    const seen = new Map();
    const xhrLog = [];
    const ctx = vm.createContext({
      window: null, self: null, globalThis: null,
      console: { log() {}, warn() {}, error() {}, debug() {} },
      setTimeout, clearTimeout, queueMicrotask,
      URL, URLSearchParams, TextEncoder, TextDecoder, Headers, Request, Response,
      crypto: globalThis.crypto,
      SubtleCrypto: globalThis.SubtleCrypto || Object.getPrototypeOf(globalThis.crypto.subtle).constructor,
      performance: { now: function now() { return Date.now(); }, getEntriesByType: function getEntriesByType() { return initScripts.map((u) => ({ name: u, initiatorType: "script", responseStatus: 200, decodedBodySize: 512 })); } },
      location: { origin: new URL(docHref).origin, href: docHref, pathname: new URL(docHref).pathname, search: new URL(docHref).search, hash: "" },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8, languages: ["en-US"] },
    });
    ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
    const boot = `
      const _origTs = Function.prototype.toString;
      class Event { constructor(t) { this.type = t; } }
      class ProgressEvent extends Event { constructor(t, i = {}) { super(t); Object.assign(this, i); } }
      class EventTarget {
        constructor() { this._ev = {}; }
        addEventListener(t, fn) { (this._ev[t] ||= []).push(fn); }
        removeEventListener(t, fn) { if (this._ev[t]) this._ev[t] = this._ev[t].filter((x) => x !== fn); }
        dispatchEvent(e) { const on = this["on" + e.type]; if (typeof on === "function") on.call(this, e); for (const fn of (this._ev[e.type] || []).slice()) fn.call(this, e); return true; }
      }
      const _mos = [];
      class MutationObserver {
        constructor(cb) { this._cb = cb; this._q = []; this._roots = new Map(); this._scheduled = false; _mos.push(this); }
        observe(t, opts = {}) {
          if (!t) return;
          this._roots.set(t, {
            childList: Boolean(opts && opts.childList),
            attributes: Boolean(opts && (opts.attributes || opts.attributeOldValue || opts.attributeFilter)),
            characterData: Boolean(opts && (opts.characterData || opts.characterDataOldValue)),
            subtree: Boolean(opts && opts.subtree),
            attributeOldValue: Boolean(opts && opts.attributeOldValue),
            attributeFilter: Array.isArray(opts && opts.attributeFilter) ? opts.attributeFilter.slice() : null,
          });
        }
        takeRecords() { return this._q.splice(0); }
        disconnect() { this._roots.clear(); this._q.length = 0; }
      }
      const _queueMut = (target, rec) => {
        for (const m of _mos) {
          let matchedOpts = null;
          for (const [r, opts] of m._roots.entries()) {
            const nodeMatch = r === target || (opts.subtree && typeof r.contains === "function" && r.contains(target));
            if (!nodeMatch) continue;
            if (rec.type === "childList" && !opts.childList) continue;
            if (rec.type === "attributes" && (!opts.attributes || (opts.attributeFilter && !opts.attributeFilter.includes(rec.attributeName)))) continue;
            if (rec.type === "characterData" && !opts.characterData) continue;
            matchedOpts = opts;
            break;
          }
          if (!matchedOpts) continue;
          const outRec = rec.type === "attributes" && !matchedOpts.attributeOldValue ? { ...rec, oldValue: null } : rec;
          m._q.push(outRec);
          if (!m._scheduled) { m._scheduled = true; queueMicrotask(() => { m._scheduled = false; if (m._roots.size === 0 || m._q.length === 0) return; const b = m._q.splice(0); m._cb(b, m); }); }
        }
      };
      class Node extends EventTarget {
        constructor(nt = 1) { super(); this.nodeType = nt; this.children = []; this.childNodes = this.children; this.parentNode = null; }
        get childElementCount() { return this.children.length; }
        appendChild(c) { c.parentNode = this; this.children.push(c); _queueMut(this, { type: "childList", target: this, addedNodes: [c], removedNodes: [] }); return c; }
        contains(n) { let cur = n; while (cur) { if (cur === this) return true; cur = cur.parentNode; } return false; }
      }
      class DocumentFragment extends Node { constructor() { super(11); } }
      class ShadowRoot extends DocumentFragment { constructor(host) { super(); this.host = host; } }
      class Element extends Node {
        constructor(tag = "DIV", attrs = {}) { super(1); this.tagName = tag.toUpperCase(); this.localName = tag.toLowerCase(); this._a = { ...attrs }; this.textContent = ""; this._sr = null; }
        get shadowRoot() { return this._sr; }
        attachShadow(init) { const sr = new ShadowRoot(this); if (!init || init.mode !== "closed") this._sr = sr; return sr; }
        get attributes() { return Object.entries(this._a).map(([name, value]) => ({ name, value })); }
        getAttribute(n) { const k = String(n).toLowerCase(); return Object.prototype.hasOwnProperty.call(this._a, k) ? this._a[k] : null; }
        getAttributeNames() { return Object.keys(this._a); }
        setAttribute(n, v) { this._a[String(n).toLowerCase()] = String(v); }
        getElementsByTagName(t) {
          const out = []; const want = String(t).toLowerCase();
          const walk = (p) => { for (const c of p.children) { if (c.nodeType === 1) { if (want === "*" || c.localName === want) out.push(c); walk(c); } } };
          walk(this); return out;
        }
        set innerHTML(html) {
          const s = String(html || "");
          this.children.length = 0;
          const added = [];
          const m = /<button\\s+onclick="([^"]+)"/i.exec(s);
          if (m) { const b = new Element("BUTTON", { onclick: m[1] }); b.parentNode = this; this.children.push(b); added.push(b); }
          _queueMut(this, { type: "childList", target: this, addedNodes: added, removedNodes: [] });
        }
        get innerHTML() { return ""; }
        remove() {}
      }
      class HTMLElement extends Element {}
      class HTMLIFrameElement extends HTMLElement { constructor() { super("IFRAME"); } get contentWindow() { return globalThis.__ifr26; } }
      class History {
        pushState(_s, _t, u) { if (u) { const nu = new URL(u, window.location.href); window.location.href = nu.href; window.location.pathname = nu.pathname; window.location.search = nu.search; document.location.href = nu.href; } }
        replaceState(s, t, u) { this.pushState(s, t, u); }
      }
      class Document extends Node {
        constructor() {
          super(9); this.readyState = "complete"; this.baseURI = ${JSON.stringify(docHref)};
          this.location = { href: ${JSON.stringify(docHref)}, origin: ${JSON.stringify(new URL(docHref).origin)} };
          this.documentElement = new Element("HTML"); this.documentElement.parentNode = this; this.head = new Element("HEAD"); this.body = new Element("BODY");
          this.documentElement.children.push(this.head, this.body); this.head.parentNode = this.documentElement; this.body.parentNode = this.documentElement;
          this._extraScripts = [];
          for (const st of ${JSON.stringify(extraScriptTags)}) {
            const sc = new Element("SCRIPT", st.attrs || {}); sc.textContent = st.text || "";
            this.head.children.push(sc); sc.parentNode = this.head; this._extraScripts.push(sc);
          }
          if (${JSON.stringify(hasInitBtn)}) {
            this._initBtn = new Element("BUTTON", { onclick: "runInit()" });
            this.body.children.push(this._initBtn); this._initBtn.parentNode = this.body;
          }
          this._srcScripts = [];
          for (const su of ${JSON.stringify(initScripts)}) {
            const sc = new Element("SCRIPT", { src: su });
            this.head.children.push(sc); sc.parentNode = this.head; this._srcScripts.push(sc);
          }
        }
        createElement(t) { return String(t).toLowerCase() === "iframe" ? new HTMLIFrameElement() : new Element(t); }
        querySelector(sel) { return sel.includes("[onclick]") && this._initBtn ? this._initBtn : null; }
        querySelectorAll(sel) {
          if (sel.includes("script[src]")) return this._srcScripts;
          if (sel === "script:not([src])") return this._extraScripts;
          if (sel === "*") return [this.documentElement, this.head, this.body, ...(this._initBtn ? [this._initBtn] : []), ...this._extraScripts, ...this._srcScripts];
          return [];
        }
        get scripts() { return [...this._extraScripts, ...this._srcScripts]; }
      }
      class XMLHttpRequest extends EventTarget {
        constructor() { super(); this._rs = 0; this._st = 0; this.responseType = ""; this.timeout = 0; this.withCredentials = false; this.upload = new EventTarget(); }
        get readyState() { return this._rs; }
        get status() { return this._st; }
        open(m, u) { const w = this._rs; this._m = m; this._u = u; this._rs = 1; if (w !== 1) this.dispatchEvent(new Event("readystatechange")); }
        setRequestHeader() {}
        abort() { this._aborted = true; if (this._rs !== 1) this._rs = 0; }
        getResponseHeader() { return null; }
        getAllResponseHeaders() { return ""; }
        send(b) {
          globalThis.__recordXhr(this._m, this._u, b);
          queueMicrotask(() => {
            if (this._aborted) return;
            if (${JSON.stringify(xhrMode)} === "upload-timeout") {
              this._rs = 4; this._st = 0;
              this.dispatchEvent(new Event("readystatechange"));
              this.upload.dispatchEvent(new ProgressEvent("timeout"));
              this.upload.dispatchEvent(new ProgressEvent("loadend"));
              this.dispatchEvent(new ProgressEvent("timeout"));
              this.dispatchEvent(new ProgressEvent("loadend"));
              return;
            }
            if (b !== null && b !== undefined) {
              this.upload.dispatchEvent(new ProgressEvent("loadstart"));
              this.upload.dispatchEvent(new ProgressEvent("load"));
              this.upload.dispatchEvent(new ProgressEvent("loadend"));
            }
            this._rs = 2; this._st = 200; this.dispatchEvent(new Event("readystatechange"));
            this._rs = 4; this.dispatchEvent(new Event("readystatechange"));
            this.dispatchEvent(new ProgressEvent("load"));
            this.dispatchEvent(new ProgressEvent("loadend"));
          });
        }
      }
      globalThis.Event = Event; globalThis.ProgressEvent = ProgressEvent; globalThis.EventTarget = EventTarget;
      globalThis.Node = Node; globalThis.DocumentFragment = DocumentFragment; globalThis.ShadowRoot = ShadowRoot;
      globalThis.Document = Document; globalThis.Element = Element; globalThis.HTMLElement = HTMLElement;
      globalThis.HTMLIFrameElement = HTMLIFrameElement; globalThis.History = History; globalThis.history = new History();
      globalThis.MutationObserver = MutationObserver; globalThis.XMLHttpRequest = XMLHttpRequest;
      globalThis.document = new Document();
      Function.prototype.toString = function toString() {
        if (typeof this === "function" && (globalThis._okNames26.has(this.name) || this === Function.prototype.toString)) {
          return "function " + (this.name || "") + "() { [native code] }";
        }
        return _origTs.call(this);
      };
    `;
    ctx.__recordXhr = (m, u, b) => xhrLog.push({ method: m, url: u, body: b });
    ctx.fetch = async function fetch(input, init = {}) {
      const u = typeof input === "string" ? input : input.url;
      const p = new URL(u, docHref).pathname;
      if (p === "/__proxysnare/boot") {
        const b = eng.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
        return new Response(JSON.stringify({ ok: true, ...b }), { status: 200, headers: { "content-type": "application/json" } });
      }
      if (p === "/__proxysnare/handshake") {
        const body = JSON.parse(init.body || "{}");
        const hasAtt = body.guardHash !== undefined || body.cdpActive !== undefined || body.browserProof !== undefined;
        const hsBind = hasAtt ? crypto.createHash("sha256").update(`${typeof body.guardHash === "string" ? body.guardHash : ""}|${body.cdpActive === true ? "1" : "0"}|${(body.browserProof && typeof body.browserProof.d === "string" ? body.browserProof.d : "")}`).digest("hex") : "";
        const s = eng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, origin: new URL(docHref).origin, clientPubB64: body.clientPubB64, bootToken: body.bootToken || "", hsBind });
        return new Response(JSON.stringify({ ok: true, ...s }), { status: 200, headers: { "content-type": "application/json" } });
      }
      const h = new Headers(init.headers || {});
      seen.set(p, h.get("x-ps-ctx") || "");
      return new Response("ok", { status: 200 });
    };
    const _okNames26 = new Set([
      "Event","ProgressEvent","EventTarget","Node","Document","DocumentFragment","ShadowRoot","Element","HTMLElement","HTMLIFrameElement","History",
      "MutationObserver","PerformanceObserver","XMLHttpRequest","fetch","observe","takeRecords","disconnect","appendChild","insertBefore","replaceChild",
      "attachShadow","getAttribute","setAttribute","getAttributeNames","getElementsByTagName","querySelector","querySelectorAll",
      "createElement","contains","remove","pushState","replaceState","addEventListener","removeEventListener","dispatchEvent",
      "open","send","abort","setRequestHeader","overrideMimeType","getResponseHeader","getAllResponseHeaders","get shadowRoot",
      "get attributes","get children","get childElementCount","get readyState","get status","get contentWindow","get documentElement",
      "get origin","get pathname","get stack","get headers","get redirected","get url","get type","get innerHTML","set innerHTML",
      "now","getEntriesByType","debug","encode","decode","toString","TextEncoder","TextDecoder","Headers","Request","Response",
      "URL","URLSearchParams","set","get","has","delete","append","clone","json","text","arrayBuffer","generateKey","exportKey",
      "importKey","deriveBits","deriveKey","verify","sign","digest","getRandomValues","setTimeout","clearTimeout",
    ]);
    ctx._okNames26 = _okNames26;
    ctx.__ifr26 = vm.runInContext(`(() => { const o = Function.prototype.toString; Function.prototype.toString = function toString() { if (typeof this === "function" && globalThis.__ok(this)) return "function " + (this.name || "") + "() { [native code] }"; return o.call(this); }; return globalThis; })();`, vm.createContext({
      console: ctx.console, TextEncoder, Headers, Response, setTimeout, clearTimeout,
      __ok: (fn) => _okNames26.has(fn.name),
    }));
    ctx.addEventListener = () => {};
    ctx.removeEventListener = () => {};
    vm.runInContext(boot, ctx, { filename: docHref });
    return { ctx, src, seen, xhrLog, runGuard: () => vm.runInContext(src, ctx, { filename: new URL("/__proxysnare/guard.js", docHref).href }) };
  };

  // (#1) Whitespace-only <script type="   "> MUST NOT set hasInitialInlineScripts during seeding!
  {
    const g1 = makeGuardVm26({
      initScripts: ["https://app.example/app.js"],
      extraScriptTags: [{ attrs: { type: "   " }, text: "console.log('inert');" }],
      hasInitBtn: false,
    });
    g1.runGuard();
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/ws-type-doc", { method: "POST", body: "{}" }));`, g1.ctx, { filename: "https://app.example/home" });
    assert.ok(
      (g1.seen.get("/api/ws-type-doc") || "").includes("ce=1"),
      `Pass-26 #1: Whitespace-only <script type="   "> MUST NOT enable document URL trust (got ${g1.seen.get("/api/ws-type-doc")})`
    );
    // Explicitly empty type="" MUST remain executable and enable initial inline trust!
    const g1b = makeGuardVm26({
      initScripts: ["https://app.example/app.js"],
      extraScriptTags: [{ attrs: { type: "" }, text: "console.log('exec');" }],
      hasInitBtn: false,
    });
    g1b.runGuard();
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/empty-type-doc", { method: "POST", body: "{}" }));`, g1b.ctx, { filename: "https://app.example/home" });
    assert.ok(
      (g1b.seen.get("/api/empty-type-doc") || "").includes("ce=0"),
      `Pass-26 #1: Explicitly empty <script type=""> MUST remain executable (got ${g1b.seen.get("/api/empty-type-doc")})`
    );
  }

  // (#2) Pre-built detached component with open shadowRoot containing inline handler mounted by verified app code MUST NOT trigger dynamicInlineScriptInjected!
  {
    const g2 = makeGuardVm26({ initScripts: ["https://app.example/app.js"], hasInitBtn: true });
    // Build detached component BEFORE guard/observer setup!
    vm.runInContext(`
      const host = document.createElement("div");
      const sr = host.attachShadow({ mode: "open" });
      const btn = document.createElement("button");
      btn.setAttribute("onclick", "widgetClick()");
      sr.appendChild(btn);
      globalThis.__prebuiltHost = host;
    `, g2.ctx);
    g2.runGuard();
    // Mount prebuilt host from verified app script!
    await vm.runInContext(`Promise.resolve().then(() => { document.body.appendChild(globalThis.__prebuiltHost); });`, g2.ctx, { filename: "https://app.example/app.js" });
    await new Promise((r) => setTimeout(r, 10));
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/after-shadow-mount", { method: "POST", body: "{}" }));`, g2.ctx, { filename: "https://app.example/home" });
    assert.ok(
      (g2.seen.get("/api/after-shadow-mount") || "").includes("ce=0"),
      `Pass-26 #2: Mounting pre-built open shadowRoot component from verified app script MUST NOT flag dynamicInlineScriptInjected (got ${g2.seen.get("/api/after-shadow-mount")})`
    );
  }

  // (#3) Calling abort() from DONE readystatechange handler during upload timeout MUST NOT replace timeout with abort or fire duplicate DONE!
  {
    const g3 = makeGuardVm26({ initScripts: ["https://app.example/app.js"], xhrMode: "upload-timeout" });
    g3.runGuard();
    const x3 = new g3.ctx.XMLHttpRequest();
    const evs3 = [];
    let endRes3;
    const endP3 = new Promise((r) => { endRes3 = r; });
    x3.addEventListener("readystatechange", () => {
      evs3.push(`rs:${x3.readyState}`);
      if (x3.readyState === 4) x3.abort();
    });
    for (const t of ["timeout", "abort", "loadend"]) {
      x3.upload.addEventListener(t, () => evs3.push(`up:${t}`));
      x3.addEventListener(t, () => { evs3.push(`dn:${t}`); if (t === "loadend") endRes3(); });
    }
    x3.open("POST", "/api/abort-in-timeout-done", true);
    x3.send("payload");
    await wait26(endP3, 2000, "Pass-26 #3: Timed out waiting for terminal timeout/loadend");
    assert.deepEqual(
      evs3,
      ["rs:1", "rs:4", "up:timeout", "up:loadend", "dn:timeout", "dn:loadend"],
      `Pass-26 #3: abort() inside upload-timeout DONE handler MUST NOT emit second rs:4 or abort events (got ${JSON.stringify(evs3)})`
    );
    assert.equal(x3.readyState, 0, "Pass-26 #3: XHR readyState MUST be reset to UNSENT (0)");
  }

  // (#4) On /app?view=home, verified script /app?asset=js shares queryless path /app and MUST authorize pushState + partial inline HTML!
  {
    const g4 = makeGuardVm26({
      docHref: "https://app.example/app?view=home",
      initScripts: ["https://app.example/app?asset=js"],
      hasInitBtn: false,
    });
    g4.runGuard();
    await vm.runInContext(`
      Promise.resolve().then(() => {
        history.pushState({}, "", "/app?view=detail");
        document.body.innerHTML = '<button onclick="detailGo()">Go</button>';
      });
    `, g4.ctx, { filename: "https://app.example/app?asset=js" });
    await new Promise((r) => setTimeout(r, 10));
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/after-query-script-push", { method: "POST", body: "{}" }));`, g4.ctx, { filename: "https://app.example/app?view=detail" });
    assert.ok(
      (g4.seen.get("/api/after-query-script-push") || "").includes("ce=0"),
      `Pass-26 #4: Verified script /app?asset=js sharing path with /app?view=home MUST authorize pushState inline partial (got ${g4.seen.get("/api/after-query-script-push")})`
    );
  }

  // (#5) Protected POST with send("") (zero-byte non-null body) fires xhr.upload.loadstart/load/loadend, while send(null) does NOT!
  {
    const g5 = makeGuardVm26({ initScripts: ["https://app.example/app.js"], xhrMode: "ok" });
    g5.runGuard();
    const xEmpty = new g5.ctx.XMLHttpRequest();
    const upEmpty = [];
    for (const t of ["loadstart", "load", "loadend"]) xEmpty.upload.addEventListener(t, () => upEmpty.push(t));
    const doneEmpty = new Promise((r) => xEmpty.addEventListener("loadend", r));
    xEmpty.open("POST", "/api/empty-str-upload", true);
    xEmpty.send("");
    await wait26(doneEmpty, 2000, "Pass-26 #5: send('') never finished");
    assert.deepEqual(upEmpty, ["loadstart", "load", "loadend"], `Pass-26 #5: Protected POST send('') MUST emit upload events (got ${JSON.stringify(upEmpty)})`);
    const emptyLogEntry = g5.xhrLog.find((e) => String(e.url).includes("/api/empty-str-upload"));
    assert.ok(emptyLogEntry, "Pass-26 #5: Protected POST send('') must be recorded in xhrLog");
    const emptyBytes = typeof emptyLogEntry.body === "string"
      ? Buffer.byteLength(emptyLogEntry.body, "utf8")
      : (emptyLogEntry.body && typeof emptyLogEntry.body.byteLength === "number" ? emptyLogEntry.body.byteLength : -1);
    assert.equal(emptyBytes, 0, `Pass-26 #5: Empty-string upload MUST transmit exact zero bytes (got ${JSON.stringify(emptyLogEntry.body)})`);

    const xNull = new g5.ctx.XMLHttpRequest();
    const upNull = [];
    let nullLoaded = false;
    for (const t of ["loadstart", "load", "loadend"]) xNull.upload.addEventListener(t, () => upNull.push(t));
    xNull.addEventListener("load", () => { nullLoaded = true; });
    const doneNull = new Promise((r) => xNull.addEventListener("loadend", r));
    xNull.open("POST", "/api/null-upload", true);
    xNull.send(null);
    await wait26(doneNull, 2000, "Pass-26 #5: send(null) never finished");
    assert.equal(nullLoaded, true, "Pass-30 #2: Protected POST send(null) control MUST complete with load");
    const nullLogEntry = g5.xhrLog.find((e) => String(e.url).includes("/api/null-upload"));
    assert.ok(nullLogEntry, "Pass-30 #2: Protected POST send(null) control MUST reach transport at /api/null-upload");
    assert.deepEqual(upNull, [], "Pass-26 #5: Protected POST send(null) MUST stay on no-upload path");
  }
});

test("48. Pass-27 audit regressions (element-specific event handler attributes like onstorage on div vs body/frameset, setRequestHeader rejected after synthetic queued abort until next open, rotating-cursor durable capacity reclamation beyond 256 cached sessions)", async () => {
  const wait27 = (p, ms, msg) => new Promise((res, rej) => {
    const t = setTimeout(() => rej(new Error(msg)), ms);
    p.then((v) => { clearTimeout(t); res(v); }, (e) => { clearTimeout(t); rej(e); });
  });

  // (#7 & #8) Browser-guard VM regressions:
  //   (#7) div.setAttributeNS(null, "onstorage", ...) is NOT executable and does NOT latch ce=1,
  //        while body/frameset onstorage DOES latch ce=1!
  //   (#8) Aborting a queued protected XHR exposes readyState=0 (syntheticUnsent) and rejects setRequestHeader() with InvalidStateError
  //        without recording the header, then accepts setRequestHeader() again after a fresh open()!
  {
    const mkVm27 = ({ holdHandshake = false } = {}) => {
      const eng = createProxySnareEngine({ mode: "strict", secret: "pass27-guard-vm-secret-32bytes!!", protectedPaths: ["/api"], handshakePowBits: 0, requireBootToken: false });
      const src = buildBrowserGuardScript({
        mode: "strict", protectedPaths: ["/api"], basePath: "/__proxysnare",
        serverVerifyPubB64: eng.serverVerifyPubB64, allowDevTools: false, blockCdpActive: false, blockConsoleEval: true, requireGuardIntegrity: false, requireBootToken: false,
      });
      const seen = new Map();
      const recordedHeaders = [];
      let releaseHs = () => {};
      let enteredHs = () => {};
      const enteredHsP = new Promise((r) => { enteredHs = r; });
      let hsGate = holdHandshake ? new Promise((r) => { releaseHs = r; }) : null;
      const ctx = vm.createContext({
        window: null, self: null, globalThis: null,
        console: { log() {}, warn() {}, error() {}, debug() {} },
        setTimeout, clearTimeout, queueMicrotask,
        URL, URLSearchParams, TextEncoder, TextDecoder, Headers, Request, Response, DOMException,
        crypto: globalThis.crypto,
        SubtleCrypto: globalThis.SubtleCrypto || Object.getPrototypeOf(globalThis.crypto.subtle).constructor,
        performance: { now: function now() { return Date.now(); }, getEntriesByType: function getEntriesByType() { return [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 512 }]; } },
        location: { origin: "https://app.example", href: "https://app.example/home", pathname: "/home", search: "", hash: "" },
        navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8, languages: ["en-US"] },
      });
      ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
      const _okNames27 = new Set([
        "Event","ProgressEvent","EventTarget","Node","Document","Element","HTMLElement","HTMLIFrameElement","MutationObserver","XMLHttpRequest",
        "fetch","observe","takeRecords","disconnect","appendChild","insertBefore","removeChild","getAttribute","setAttribute","setAttributeNS","getAttributeNames",
        "getElementsByTagName","querySelector","querySelectorAll","createElement","contains","remove","addEventListener","removeEventListener","dispatchEvent",
        "open","send","abort","setRequestHeader","overrideMimeType","getResponseHeader","getAllResponseHeaders",
        "get attributes","get children","get childElementCount","get readyState","get contentWindow","get documentElement","get origin","get pathname",
        "get stack","get status","get headers","get redirected","get url","get type","get scripts","now","getEntriesByType","debug","encode","decode",
        "toString","TextEncoder","TextDecoder","Headers","Request","Response","URL","URLSearchParams","set","get","has","delete","append","clone",
        "json","text","arrayBuffer","generateKey","exportKey","importKey","deriveBits","deriveKey","verify","sign","digest","getRandomValues","setTimeout","clearTimeout"
      ]);
      const ifr27 = vm.runInContext(`(() => { const o = Function.prototype.toString; Function.prototype.toString = function toString() { if (typeof this === "function" && globalThis.__ok(this)) return "function " + (this.name || "") + "() { [native code] }"; return o.call(this); }; return globalThis; })();`, vm.createContext({
        console: ctx.console, TextEncoder, Headers, Response, setTimeout, clearTimeout,
        __ok: (fn) => Boolean(ctx._nr && ctx._nr.has(fn)) || _okNames27.has(fn.name),
      }));
      ctx.__ifr27 = ifr27;
      ctx.__recHdr = (u, hdrs) => recordedHeaders.push({ u, hdrs: { ...hdrs } });
      const boot = `
        const _origTs = Function.prototype.toString;
        const _nr = new Set(); globalThis._nr = _nr;
        const _domOk = new Set(${JSON.stringify([..._okNames27])});
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nr.has(this) || _domOk.has(this.name))) return "function " + (this.name || "") + "() { [native code] }";
          return _origTs.call(this);
        };
        class Event { constructor(t) { this.type = t; } }
        class ProgressEvent extends Event { constructor(t) { super(t); } }
        class EventTarget {
          constructor() { this._ev = {}; }
          addEventListener(t, fn) { (this._ev[t] ||= []).push(fn); }
          removeEventListener(t, fn) { if (this._ev[t]) this._ev[t] = this._ev[t].filter((x) => x !== fn); }
          dispatchEvent(e) {
            const on = this["on" + e.type];
            if (typeof on === "function") on.call(this, e);
            for (const fn of (this._ev[e.type] || []).slice()) fn.call(this, e);
            return true;
          }
        }
        const _mos = [];
        class MutationObserver {
          constructor(cb) { this._cb = cb; this._q = []; this._roots = new Map(); this._sched = false; _mos.push(this); }
          observe(t, opts = {}) {
            if (!t) return;
            this._roots.set(t, {
              childList: Boolean(opts && opts.childList),
              attributes: Boolean(opts && (opts.attributes || opts.attributeOldValue || opts.attributeFilter)),
              characterData: Boolean(opts && (opts.characterData || opts.characterDataOldValue)),
              subtree: Boolean(opts && opts.subtree),
              attributeOldValue: Boolean(opts && opts.attributeOldValue),
              attributeFilter: Array.isArray(opts && opts.attributeFilter) ? opts.attributeFilter.slice() : null,
            });
          }
          takeRecords() { return this._q.splice(0); }
          disconnect() { this._roots.clear(); this._q.length = 0; }
        }
        const _queueMut = (target, rec) => {
          for (const m of _mos) {
            let matchedOpts = null;
            for (const [r, opts] of m._roots.entries()) {
              const nodeMatch = r === target || (opts.subtree && typeof r.contains === "function" && r.contains(target));
              if (!nodeMatch) continue;
              if (rec.type === "childList" && !opts.childList) continue;
              if (rec.type === "attributes" && (!opts.attributes || (opts.attributeFilter && !opts.attributeFilter.includes(rec.attributeName)))) continue;
              if (rec.type === "characterData" && !opts.characterData) continue;
              matchedOpts = opts;
              break;
            }
            if (!matchedOpts) continue;
            const outRec = rec.type === "attributes" && !matchedOpts.attributeOldValue ? { ...rec, oldValue: null } : rec;
            m._q.push(outRec);
            if (!m._sched) {
              m._sched = true;
              queueMicrotask(() => { m._sched = false; if (m._roots.size && m._q.length) m._cb(m._q.splice(0), m); });
            }
          }
        };
        class Node extends EventTarget {
          constructor(nt = 1) { super(); this.nodeType = nt; this.children = []; this.childNodes = this.children; this.parentNode = null; }
          get childElementCount() { return this.children.length; }
          appendChild(c) { c.parentNode = this; this.children.push(c); _queueMut(this, { type: "childList", target: this, addedNodes: [c], removedNodes: [] }); return c; }
          contains(n) { let cur = n; while (cur) { if (cur === this) return true; cur = cur.parentNode; } return false; }
        }
        class Element extends Node {
          constructor(tag = "DIV", attrs = {}) { super(1); this.tagName = tag.toUpperCase(); this.localName = tag.toLowerCase(); this.namespaceURI = "http://www.w3.org/1999/xhtml"; this._a = { ...attrs }; this.textContent = ""; }
          get attributes() { return Object.entries(this._a).map(([name, value]) => ({ name, value })); }
          getAttribute(n) { const k = String(n).toLowerCase(); return Object.prototype.hasOwnProperty.call(this._a, k) ? this._a[k] : null; }
          getAttributeNames() { return Object.keys(this._a); }
          setAttribute(n, v) { const k = String(n).toLowerCase(); const old = this.getAttribute(k); this._a[k] = String(v); _queueMut(this, { type: "attributes", target: this, attributeName: k, oldValue: old }); }
          setAttributeNS(_ns, n, v) { this.setAttribute(n, v); }
          getElementsByTagName() { return []; }
          remove() {}
        }
        class HTMLElement extends Element {}
        class HTMLIFrameElement extends HTMLElement { constructor() { super("IFRAME"); } get contentWindow() { return globalThis.__ifr27; } }
        class Document extends Node {
          constructor() {
            super(9); this.readyState = "complete"; this.baseURI = "https://app.example/home";
            this.location = { href: "https://app.example/home", origin: "https://app.example" };
            this.documentElement = new Element("HTML"); this.documentElement.parentNode = this; this.head = new Element("HEAD"); this.body = new Element("BODY");
            this.documentElement.children.push(this.head, this.body); this.head.parentNode = this.documentElement; this.body.parentNode = this.documentElement;
            this._initBtn = new Element("BUTTON", { onclick: "runInit()" }); this.body.children.push(this._initBtn); this._initBtn.parentNode = this.body;
            this._appScript = new Element("SCRIPT", { src: "https://app.example/app.js" }); this.head.children.push(this._appScript); this._appScript.parentNode = this.head;
          }
          createElement(t) { return String(t).toLowerCase() === "iframe" ? new HTMLIFrameElement() : new Element(t); }
          querySelector(sel) { return sel.includes("[onclick]") ? this._initBtn : null; }
          querySelectorAll(sel) { return sel.includes("script[src]") ? [this._appScript] : sel === "*" ? [this.documentElement, this.head, this.body, this._initBtn, this._appScript] : []; }
          get scripts() { return [this._appScript]; }
        }
        class XMLHttpRequest extends EventTarget {
          constructor() { super(); this._rs = 0; this._st = 0; this._hdrs = {}; this.responseType = ""; this.timeout = 0; this.withCredentials = false; this.upload = new EventTarget(); }
          get readyState() { return this._rs; }
          get status() { return this._st; }
          open(m, u) { const w = this._rs; this._m = m; this._u = u; this._hdrs = {}; this._rs = 1; if (w !== 1) this.dispatchEvent(new Event("readystatechange")); }
          setRequestHeader(k, v) { if (this._rs !== 1) throw new DOMException("InvalidStateError", "InvalidStateError"); this._hdrs[String(k).toLowerCase()] = String(v); }
          abort() { if (this._rs !== 1) this._rs = 0; }
          getResponseHeader() { return null; }
          getAllResponseHeaders() { return ""; }
          send() {
            globalThis.__recHdr(this._u, this._hdrs);
            queueMicrotask(() => {
              this._rs = 2; this._st = 200; this.dispatchEvent(new Event("readystatechange"));
              this._rs = 4; this.dispatchEvent(new Event("readystatechange"));
              this.dispatchEvent(new ProgressEvent("load"));
              this.dispatchEvent(new ProgressEvent("loadend"));
            });
          }
        }
        globalThis.Event = Event; globalThis.ProgressEvent = ProgressEvent; globalThis.EventTarget = EventTarget;
        globalThis.Node = Node; globalThis.Document = Document; globalThis.Element = Element; globalThis.HTMLElement = HTMLElement;
        globalThis.HTMLIFrameElement = HTMLIFrameElement; globalThis.MutationObserver = MutationObserver; globalThis.XMLHttpRequest = XMLHttpRequest;
        globalThis.document = new Document(); globalThis.addEventListener = () => {}; globalThis.removeEventListener = () => {};
      `;
      vm.runInContext(boot, ctx, { filename: "https://app.example/home" });
      ifr27.Event = ctx.Event; ifr27.EventTarget = ctx.EventTarget; ifr27.MutationObserver = ctx.MutationObserver;
      ctx.__hostFetch27 = async (input, init) => {
        const u = typeof input === "string" ? input : input.url;
        if (u.endsWith("/__proxysnare/boot")) {
          return new Response(JSON.stringify(eng.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
        }
        if (u.endsWith("/__proxysnare/handshake")) {
          if (hsGate) { enteredHs(); await hsGate; }
          const p = JSON.parse(String((init && init.body) || "{}"));
          const hsBind = crypto.createHash("sha256").update(`${p.guardHash || ""}|${p.cdpActive ? "1" : "0"}|${p.browserProof?.d || ""}`).digest("hex");
          return new Response(JSON.stringify(eng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: p.clientPubB64, bootToken: p.bootToken, hsBind })), { status: 200, headers: { "content-type": "application/json" } });
        }
        seen.set(new URL(u, "https://app.example").pathname, new Headers(init && init.headers).get("X-PS-Ctx") || "");
        return new Response("ok", { status: 200 });
      };
      vm.runInContext(`globalThis.fetch = function fetch(i, o) { return globalThis.__hostFetch27(i, o); }; _nr.add(globalThis.fetch);`, ctx);
      vm.runInContext(src, ctx, { filename: "https://app.example/__proxysnare/guard.js" });
      return { ctx, seen, recordedHeaders, enteredHsP, releaseHs: () => { hsGate = null; releaseHs(); } };
    };

    // (#7a) Setting onstorage on a <div> via setAttributeNS(null, ...) MUST NOT latch ce=1!
    const vDiv = mkVm27();
    await vm.runInContext(`
      Promise.resolve().then(() => {
        const d = document.createElement("div");
        document.body.appendChild(d);
        d.setAttributeNS(null, "onstorage", "fetch('/api/pwn')");
      });
    `, vDiv.ctx, { filename: "<anonymous>" });
    await vm.runInContext(`Promise.resolve().then(() => fetch("/api/after-div-onstorage", { method: "POST", body: "{}" }));`, vDiv.ctx, { filename: "https://app.example/home" });
    assert.ok(
      (vDiv.seen.get("/api/after-div-onstorage") || "").includes("ce=0"),
      `Pass-27 #7: onstorage on <div> MUST NOT latch dynamicInlineScriptInjected (got ${vDiv.seen.get("/api/after-div-onstorage")})`
    );

    // (#7b) Setting onstorage on <body> AND <frameset> MUST still latch ce=1!
    for (const tag of ["body", "frameset"]) {
      const vWinEv = mkVm27();
      await vm.runInContext(`
        Promise.resolve().then(() => {
          const el = ${tag === "body" ? "document.body" : '(() => { const f = document.createElement("frameset"); document.documentElement.appendChild(f); return f; })()'};
          el.setAttributeNS(null, "onstorage", "fetch('/api/pwn')");
        });
      `, vWinEv.ctx, { filename: "<anonymous>" });
      await vm.runInContext(`Promise.resolve().then(() => fetch("/api/after-${tag}-onstorage", { method: "POST", body: "{}" }));`, vWinEv.ctx, { filename: "https://app.example/home" });
      assert.ok(
        (vWinEv.seen.get(`/api/after-${tag}-onstorage`) || "").includes("ce=1"),
        `Pass-27 #7: onstorage on <${tag}> MUST latch dynamicInlineScriptInjected (got ${vWinEv.seen.get(`/api/after-${tag}-onstorage`)})`
      );
    }

    // (#8) setRequestHeader() after synthetic abort while queued MUST throw InvalidStateError without recording;
    //      succeeds again after fresh open() before send()!
    const vAbort = mkVm27({ holdHandshake: true });
    const x = new vAbort.ctx.XMLHttpRequest();
    x.open("POST", "/api/abort-hdr");
    x.send("body");
    try {
      await wait27(vAbort.enteredHsP, 2000, "Pass-27 #8: handshake never started");
      x.abort();
      assert.equal(x.readyState, 0, "Pass-27 #8: Aborted queued XHR must expose UNSENT (0)");
      assert.throws(
        () => x.setRequestHeader("X-After-Abort", "forbidden"),
        (err) => err && err.name === "InvalidStateError",
        "Pass-27 #8: setRequestHeader() after synthetic abort MUST throw InvalidStateError"
      );
    } finally {
      vAbort.releaseHs();
    }
    const doneReopen = new Promise((r) => x.addEventListener("loadend", r));
    x.open("POST", "/api/reopened-hdr");
    x.setRequestHeader("X-Fresh-After-Open", "allowed");
    x.send("ok");
    await wait27(doneReopen, 2000, "Pass-27 #8: reopened XHR never completed");
    const rec = vAbort.recordedHeaders.find((r) => String(r.u).includes("/api/reopened-hdr"));
    assert.ok(rec, "Pass-27 #8: Reopened XHR must reach transport");
    assert.equal(rec.hdrs["x-after-abort"], undefined, "Pass-27 #8: Rejected header after synthetic abort MUST NOT leak into subsequent request");
    assert.equal(rec.hdrs["x-fresh-after-open"], "allowed", "Pass-27 #8: Header set after fresh open() MUST be transmitted");
  }

  // (#9) Rotating-cursor durable capacity reclamation reaches 257th exhausted session across handshakes
  //      within the <=256 per-handshake lookup bound without evicting any of the 256 live sessions!
  {
    const shared = new Map();
    let sessLookupCount = 0;
    let totalStoreReads = 0;
    const makeStore = (trackGets = false) => ({
      supportsAbortSignal: true,
      async get(k) {
        if (trackGets) {
          totalStoreReads += 1;
          if (typeof k === "string" && k.startsWith("ps:sess:") && !k.includes(":next:")) {
            sessLookupCount += 1;
          }
        }
        return shared.has(k) ? structuredClone(shared.get(k)) : undefined;
      },
      async set(k, v) { shared.set(k, structuredClone(v)); },
      async setIfNotExists(k, v) {
        if (shared.has(k)) return false;
        shared.set(k, structuredClone(v));
        return true;
      },
    });
    const secret = "pass27-rotate-cursor-secret-32b!";
    const mwA = createProxySnareMiddleware({
      mode: "strict", secret, protectedPaths: ["/api"], maxSessions: 257, handshakePowBits: 0, requireBootToken: false, requireGuardIntegrity: false,
      store: makeStore(true),
    });
    const issued = [];
    for (let i = 0; i < 257; i++) {
      const s = mwA.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      assert.ok(s && s.sessionId, `Session ${i} must issue`);
      issued.push(s);
      shared.set(`ps:sess:${s.sessionId}`, structuredClone(mwA.engine.exportSessionRecord(s.sessionId)));
    }
    // Exhaust ONLY the 257th session (index 256) in durable store (as if Worker B completed 64 journal steps)!
    const target257 = issued[256];
    const exhaustedSnap = {
      ...structuredClone(mwA.engine.exportSessionRecord(target257.sessionId)),
      lastSeq: 64,
      journalSteps: 64,
      journalExhausted: true,
    };
    shared.set(`ps:sess:${target257.sessionId}`, exhaustedSnap);

    const doHs = async () => {
      const ecdh = crypto.createECDH("prime256v1");
      ecdh.generateKeys();
      const raw = Buffer.from(JSON.stringify({ clientPubB64: ecdh.getPublicKey().toString("base64") }));
      let status = 0;
      let bodyStr = "";
      await mwA(
        { method: "POST", url: "/__proxysnare/handshake", socket: { remoteAddress: "127.0.0.1" }, headers: { host: "app.example", "user-agent": CHROME_UA, "accept-language": "en-US", "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", origin: "https://app.example", "content-type": "application/json" }, _body: true, body: JSON.parse(raw.toString("utf8")), rawBody: raw },
        { headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead(st) { status = st; }, end(b) { bodyStr = String(b || ""); } },
        () => {}
      );
      return { status, json: bodyStr ? JSON.parse(bodyStr) : null };
    };

    // Handshake 1 scans [0..127] (128 sessions * 2 reads = 256 total store reads) -> returns 503, evicts ZERO live sessions!
    sessLookupCount = 0;
    totalStoreReads = 0;
    const hs1 = await doHs();
    assert.equal(hs1.status, 503, `Pass-27 #9: First handshake scans [0..127] and must return 503 (got ${JSON.stringify(hs1)})`);
    assert.equal(totalStoreReads, 256, `Pass-28 #6: First handshake MUST spend at most 256 total store reads (got ${totalStoreReads})`);
    assert.equal(sessLookupCount, 128, `Pass-28 #6: First handshake scans 128 2-read sessions within 256-read budget (got ${sessLookupCount})`);

    // Handshake 2 resumes rotating cursor at [128..255] (128 sessions * 2 reads = 256 total store reads) -> returns 503!
    sessLookupCount = 0;
    totalStoreReads = 0;
    const hs2 = await doHs();
    assert.equal(hs2.status, 503, `Pass-27 #9: Second handshake scans [128..255] and must return 503 (got ${JSON.stringify(hs2)})`);
    assert.equal(totalStoreReads, 256, `Pass-28 #6: Second handshake MUST spend at most 256 total store reads (got ${totalStoreReads})`);
    assert.equal(sessLookupCount, 128, `Pass-28 #6: Second handshake scans next 128 2-read sessions (got ${sessLookupCount})`);

    // Handshake 3 resumes rotating cursor at index 256 -> immediately finds exhausted 257th session, reclaims it, and returns 200 OK!
    sessLookupCount = 0;
    totalStoreReads = 0;
    const hs3 = await doHs();
    assert.equal(hs3.status, 200, `Pass-27 #9: Third handshake MUST resume cursor at 257th session, reclaim it, and return 200 OK (got ${JSON.stringify(hs3)})`);
    assert.ok(hs3.json && hs3.json.sessionId && hs3.json.sessionId !== target257.sessionId);
    assert.equal(sessLookupCount, 1, `Pass-27 #9: Third handshake should resume directly at the 257th session (got ${sessLookupCount} session lookups)`);
    assert.equal(totalStoreReads, 1, `Pass-28 #6: Already-exhausted head should reclaim in 1 read without probing edges (got ${totalStoreReads})`);

    // Verify ALL 256 live sessions remain intact in Worker A (none evicted)!
    for (let i = 0; i < 256; i++) {
      assert.ok(mwA.engine.exportSessionRecord(issued[i].sessionId), `Pass-27 #9: Live session ${i} MUST NOT be evicted`);
    }
    assert.equal(mwA.engine.exportSessionRecord(target257.sessionId), null, "Pass-27 #9: Exhausted 257th session must have been reclaimed");
  }
});

test("49. Pass-28 audit regressions (setRequestHeader rejected after send, verified script provenance survives pushState URL collision while plain doc frame stays untrusted, inert language=vbscript without type does not latch ce=1, single upload lifecycle across internal 403 rehandshake retry, concurrent maxSessions=1 reclamation recheck does not evict replacement session, bounded <=256 total store reads across 63-edge chains with cursor resume, cold-worker journal exhaustion enforcement in balanced vs monitor mode)", async () => {
  const wait28 = (p, ms, msg) => new Promise((res, rej) => {
    const t = setTimeout(() => rej(new Error(msg)), ms);
    p.then((v) => { clearTimeout(t); res(v); }, (e) => { clearTimeout(t); rej(e); });
  });

  // (#1, #2, #3, #4) Browser-guard VM regressions
  const mkVm28 = ({
    docHref = "https://app.example/home",
    initScripts = [],
    hasInitInline = false,
    holdHandshake = false,
    xhrRetry403Once = false,
  } = {}) => {
    const eng = createProxySnareEngine({
      mode: "strict", secret: "pass28-guard-vm-secret-32bytes!!", protectedPaths: ["/api"], handshakePowBits: 0, requireBootToken: false,
    });
    const src = buildBrowserGuardScript({
      mode: "strict", protectedPaths: ["/api"], basePath: "/__proxysnare",
      serverVerifyPubB64: eng.serverVerifyPubB64, allowDevTools: false, blockCdpActive: false, blockConsoleEval: true, requireGuardIntegrity: false, requireBootToken: false,
    });
    const seen = new Map();
    const xhrTransports = [];
    let releaseHs = () => {};
    let enteredHs = () => {};
    const enteredHsP = new Promise((r) => { enteredHs = r; });
    let hsGate = holdHandshake ? new Promise((r) => { releaseHs = r; }) : null;
    const ctx = vm.createContext({
      window: null, self: null, globalThis: null,
      console: { log() {}, warn() {}, error() {}, debug() {} },
      setTimeout, clearTimeout, queueMicrotask,
      URL, URLSearchParams, TextEncoder, TextDecoder, Headers, Request, Response, DOMException,
      crypto: globalThis.crypto,
      SubtleCrypto: globalThis.SubtleCrypto || Object.getPrototypeOf(globalThis.crypto.subtle).constructor,
      performance: {
        now: function now() { return Date.now(); },
        getEntriesByType: function getEntriesByType(t) {
          if (t !== "resource") return [];
          return initScripts.map((u) => ({ name: u, initiatorType: "script", responseStatus: 200, decodedBodySize: 512 }));
        },
      },
      location: { origin: new URL(docHref).origin, href: docHref, pathname: new URL(docHref).pathname, search: new URL(docHref).search, hash: "" },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8, languages: ["en-US"] },
    });
    ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
    const _okNames28 = new Set([
      "Event","ProgressEvent","EventTarget","Node","Document","Element","HTMLElement","HTMLIFrameElement","History","MutationObserver","XMLHttpRequest",
      "fetch","observe","takeRecords","disconnect","appendChild","insertBefore","removeChild","getAttribute","setAttribute","setAttributeNS","getAttributeNames",
      "getElementsByTagName","querySelector","querySelectorAll","createElement","contains","remove","addEventListener","removeEventListener","dispatchEvent",
      "pushState","replaceState","open","send","abort","setRequestHeader","overrideMimeType","getResponseHeader","getAllResponseHeaders",
      "get attributes","get children","get childElementCount","get readyState","get status","get responseText","get response","get contentWindow","get documentElement",
      "get origin","get pathname","get stack","get headers","get redirected","get url","get type","get scripts","now","getEntriesByType","debug","encode","decode",
      "toString","TextEncoder","TextDecoder","Headers","Request","Response","URL","URLSearchParams","set","get","has","delete","append","clone",
      "json","text","arrayBuffer","generateKey","exportKey","importKey","deriveBits","deriveKey","verify","sign","digest","getRandomValues","setTimeout","clearTimeout"
    ]);
    const ifr28 = vm.runInContext(`(() => { const o = Function.prototype.toString; Function.prototype.toString = function toString() { if (typeof this === "function" && globalThis.__ok(this)) return "function " + (this.name || "") + "() { [native code] }"; return o.call(this); }; return globalThis; })();`, vm.createContext({
      console: ctx.console, TextEncoder, Headers, Response, setTimeout, clearTimeout,
      __ok: (fn) => Boolean(ctx._nr && ctx._nr.has(fn)) || _okNames28.has(fn.name),
    }));
    ctx.__ifr28 = ifr28;
    ctx.__recXhr28 = (m, u, hdrs, b) => xhrTransports.push({ method: m, url: u, hdrs: { ...hdrs }, body: b });
    let retry403Fired = false;
    ctx.__shouldFail403Once = () => {
      if (xhrRetry403Once && !retry403Fired) { retry403Fired = true; return true; }
      return false;
    };
    const boot = `
      const _origTs = Function.prototype.toString;
      const _nr = new Set(); globalThis._nr = _nr;
      const _domOk = new Set(${JSON.stringify([..._okNames28])});
      Function.prototype.toString = function toString() {
        if (typeof this === "function" && (_nr.has(this) || _domOk.has(this.name))) return "function " + (this.name || "") + "() { [native code] }";
        return _origTs.call(this);
      };
      class Event { constructor(t) { this.type = t; } }
      class ProgressEvent extends Event { constructor(t, i = {}) { super(t); Object.assign(this, i); } }
      class EventTarget {
        constructor() { this._ev = {}; }
        addEventListener(t, fn) { (this._ev[t] ||= []).push(fn); }
        removeEventListener(t, fn) { if (this._ev[t]) this._ev[t] = this._ev[t].filter((x) => x !== fn); }
        dispatchEvent(e) {
          const on = this["on" + e.type];
          if (typeof on === "function") on.call(this, e);
          for (const fn of (this._ev[e.type] || []).slice()) fn.call(this, e);
          return true;
        }
      }
      const _mos = [];
      class MutationObserver {
        constructor(cb) { this._cb = cb; this._q = []; this._roots = new Map(); this._sched = false; _mos.push(this); }
        observe(t, opts = {}) {
          if (!t) return;
          this._roots.set(t, {
            childList: Boolean(opts && opts.childList),
            attributes: Boolean(opts && (opts.attributes || opts.attributeOldValue || opts.attributeFilter)),
            characterData: Boolean(opts && (opts.characterData || opts.characterDataOldValue)),
            subtree: Boolean(opts && opts.subtree),
            attributeOldValue: Boolean(opts && opts.attributeOldValue),
            attributeFilter: Array.isArray(opts && opts.attributeFilter) ? opts.attributeFilter.slice() : null,
          });
        }
        takeRecords() { return this._q.splice(0); }
        disconnect() { this._roots.clear(); this._q.length = 0; }
      }
      const _queueMut = (target, rec) => {
        for (const m of _mos) {
          let matchedOpts = null;
          for (const [r, opts] of m._roots.entries()) {
            const nodeMatch = r === target || (opts.subtree && typeof r.contains === "function" && r.contains(target));
            if (!nodeMatch) continue;
            if (rec.type === "childList" && !opts.childList) continue;
            if (rec.type === "attributes" && (!opts.attributes || (opts.attributeFilter && !opts.attributeFilter.includes(rec.attributeName)))) continue;
            if (rec.type === "characterData" && !opts.characterData) continue;
            matchedOpts = opts;
            break;
          }
          if (!matchedOpts) continue;
          const outRec = rec.type === "attributes" && !matchedOpts.attributeOldValue ? { ...rec, oldValue: null } : rec;
          m._q.push(outRec);
          if (!m._sched) {
            m._sched = true;
            queueMicrotask(() => { m._sched = false; if (m._roots.size && m._q.length) m._cb(m._q.splice(0), m); });
          }
        }
      };
      class Node extends EventTarget {
        constructor(nt = 1) { super(); this.nodeType = nt; this.children = []; this.childNodes = this.children; this.parentNode = null; }
        get childElementCount() { return this.children.length; }
        appendChild(c) { c.parentNode = this; this.children.push(c); _queueMut(this, { type: "childList", target: this, addedNodes: [c], removedNodes: [] }); return c; }
        contains(n) { let cur = n; while (cur) { if (cur === this) return true; cur = cur.parentNode; } return false; }
      }
      class Element extends Node {
        constructor(tag = "DIV", attrs = {}) { super(1); this.tagName = tag.toUpperCase(); this.localName = tag.toLowerCase(); this.namespaceURI = "http://www.w3.org/1999/xhtml"; this._a = { ...attrs }; this.textContent = ""; }
        get attributes() { return Object.entries(this._a).map(([name, value]) => ({ name, value })); }
        getAttribute(n) { const k = String(n).toLowerCase(); return Object.prototype.hasOwnProperty.call(this._a, k) ? this._a[k] : null; }
        getAttributeNames() { return Object.keys(this._a); }
        setAttribute(n, v) { const k = String(n).toLowerCase(); const old = this.getAttribute(k); this._a[k] = String(v); _queueMut(this, { type: "attributes", target: this, attributeName: k, oldValue: old }); }
        getElementsByTagName() { return []; }
        remove() {}
      }
      class HTMLElement extends Element {}
      class HTMLIFrameElement extends HTMLElement { constructor() { super("IFRAME"); } get contentWindow() { return globalThis.__ifr28; } }
      class History {
        pushState(_s, _t, u) { if (u) { const nu = new URL(u, window.location.href); window.location.href = nu.href; window.location.pathname = nu.pathname; window.location.search = nu.search; document.location.href = nu.href; } }
        replaceState(s, t, u) { this.pushState(s, t, u); }
      }
      class Document extends Node {
        constructor() {
          super(9); this.readyState = "complete"; this.baseURI = ${JSON.stringify(docHref)};
          this.location = { href: ${JSON.stringify(docHref)}, origin: ${JSON.stringify(new URL(docHref).origin)} };
          this.documentElement = new Element("HTML"); this.documentElement.parentNode = this; this.head = new Element("HEAD"); this.body = new Element("BODY");
          this.documentElement.children.push(this.head, this.body); this.head.parentNode = this.documentElement; this.body.parentNode = this.documentElement;
          this._initBtn = null;
          if (${JSON.stringify(hasInitInline)}) {
            this._initBtn = new Element("BUTTON", { onclick: "runInit()" });
            this.body.children.push(this._initBtn); this._initBtn.parentNode = this.body;
          }
          this._srcScripts = [];
          for (const su of ${JSON.stringify(initScripts)}) {
            const sc = new Element("SCRIPT", { src: su });
            this.head.children.push(sc); sc.parentNode = this.head; this._srcScripts.push(sc);
          }
        }
        createElement(t) { return String(t).toLowerCase() === "iframe" ? new HTMLIFrameElement() : new Element(t); }
        querySelector(sel) { return sel.includes("[onclick]") && this._initBtn ? this._initBtn : null; }
        querySelectorAll(sel) {
          if (sel.includes("script[src]")) return this._srcScripts;
          if (sel === "*") return [this.documentElement, this.head, this.body, ...(this._initBtn ? [this._initBtn] : []), ...this._srcScripts];
          return [];
        }
        get scripts() { return [...this._srcScripts]; }
      }
      class XMLHttpRequest extends EventTarget {
        constructor() { super(); this._rs = 0; this._st = 0; this._hdrs = {}; this._resHdrs = {}; this._resText = ""; this.responseType = ""; this.timeout = 0; this.withCredentials = false; this.upload = new EventTarget(); }
        get readyState() { return this._rs; }
        get status() { return this._st; }
        get responseText() { return this._resText; }
        get response() { return this._resText; }
        open(m, u) { const w = this._rs; this._m = m; this._u = u; this._hdrs = {}; this._resHdrs = {}; this._aborted = false; this._rs = 1; if (w !== 1) this.dispatchEvent(new Event("readystatechange")); }
        setRequestHeader(k, v) { if (this._rs !== 1) throw new DOMException("InvalidStateError", "InvalidStateError"); this._hdrs[String(k).toLowerCase()] = String(v); }
        abort() { this._aborted = true; if (this._rs !== 1) this._rs = 0; }
        getResponseHeader(n) { return this._resHdrs[String(n).toLowerCase()] ?? null; }
        getAllResponseHeaders() { return Object.entries(this._resHdrs).map(([k, v]) => k + ": " + v).join("\\r\\n"); }
        send(b) {
          globalThis.__recXhr28(this._m, this._u, this._hdrs, b);
          queueMicrotask(() => {
            if (this._aborted) return;
            if (b !== null && b !== undefined) {
              this.upload.dispatchEvent(new ProgressEvent("loadstart"));
              this.upload.dispatchEvent(new ProgressEvent("load"));
              this.upload.dispatchEvent(new ProgressEvent("loadend"));
            }
            if (this._aborted) return;
            const fail403 = globalThis.__shouldFail403Once();
            this._st = fail403 ? 403 : 200;
            this._resHdrs = fail403 ? { "x-ps-rehandshake": "1", "content-type": "application/json" } : { "content-type": "application/json" };
            this._resText = fail403 ? '{"ok":false}' : '{"ok":true}';
            this._rs = 2; this.dispatchEvent(new Event("readystatechange"));
            if (this._aborted) return;
            this._rs = 4; this.dispatchEvent(new Event("readystatechange"));
            if (this._aborted) return;
            this.dispatchEvent(new ProgressEvent("load"));
            this.dispatchEvent(new ProgressEvent("loadend"));
          });
        }
      }
      globalThis.Event = Event; globalThis.ProgressEvent = ProgressEvent; globalThis.EventTarget = EventTarget;
      globalThis.Node = Node; globalThis.Document = Document; globalThis.Element = Element; globalThis.HTMLElement = HTMLElement;
      globalThis.HTMLIFrameElement = HTMLIFrameElement; globalThis.History = History; globalThis.history = new History();
      globalThis.MutationObserver = MutationObserver; globalThis.XMLHttpRequest = XMLHttpRequest;
      globalThis.document = new Document(); globalThis.addEventListener = () => {}; globalThis.removeEventListener = () => {};
    `;
    vm.runInContext(boot, ctx, { filename: docHref });
    ifr28.Event = ctx.Event; ifr28.EventTarget = ctx.EventTarget; ifr28.MutationObserver = ctx.MutationObserver;
    ctx.__hostFetch28 = async (input, init) => {
      const u = typeof input === "string" ? input : input.url;
      if (u.endsWith("/__proxysnare/boot")) {
        return new Response(JSON.stringify(eng.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
      }
      if (u.endsWith("/__proxysnare/handshake")) {
        if (hsGate) { enteredHs(); await hsGate; }
        const p = JSON.parse(String((init && init.body) || "{}"));
        const hsBind = crypto.createHash("sha256").update(`${p.guardHash || ""}|${p.cdpActive ? "1" : "0"}|${p.browserProof?.d || ""}`).digest("hex");
        return new Response(JSON.stringify(eng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: p.clientPubB64, bootToken: p.bootToken, hsBind })), { status: 200, headers: { "content-type": "application/json" } });
      }
      seen.set(new URL(u, docHref).pathname, new Headers(init && init.headers).get("X-PS-Ctx") || "");
      return new Response("ok", { status: 200 });
    };
    vm.runInContext(`globalThis.fetch = function fetch(i, o) { return globalThis.__hostFetch28(i, o); }; _nr.add(globalThis.fetch);`, ctx);
    vm.runInContext(src, ctx, { filename: "https://app.example/__proxysnare/guard.js" });
    return { ctx, seen, xhrTransports, enteredHsP, releaseHs: () => { hsGate = null; releaseHs(); } };
  };

  // (#1) setRequestHeader immediately after send() while protected XHR is queued MUST throw InvalidStateError without mutating headers!
  {
    const v1 = mkVm28({ initScripts: ["https://app.example/app.js"], holdHandshake: true });
    const x1 = new v1.ctx.XMLHttpRequest();
    const done1 = new Promise((r) => x1.addEventListener("loadend", r));
    x1.open("POST", "/api/after-send-hdr");
    x1.setRequestHeader("X-Before-Send", "allowed");
    x1.send("payload");
    try {
      await wait28(v1.enteredHsP, 2000, "Pass-28 #1: Handshake never started");
      assert.throws(
        () => x1.setRequestHeader("X-After-Send", "forbidden"),
        (err) => err && err.name === "InvalidStateError",
        "Pass-28 #1: setRequestHeader() after send() MUST throw InvalidStateError"
      );
    } finally {
      v1.releaseHs();
    }
    await wait28(done1, 2000, "Pass-28 #1: Queued XHR never completed");
    const rec1 = v1.xhrTransports.find((r) => String(r.url).includes("/api/after-send-hdr"));
    assert.ok(rec1, "Pass-28 #1: Protected XHR must reach transport");
    assert.equal(rec1.hdrs["x-before-send"], "allowed", "Pass-28 #1: Header set before send() MUST be sent");
    assert.equal(rec1.hdrs["x-after-send"], undefined, "Pass-28 #1: Rejected post-send header MUST NOT be sent");

    // Control: unprotected XHR still delegates setRequestHeader() normally before send()!
    const xUnp = new v1.ctx.XMLHttpRequest();
    const doneUnp = new Promise((r) => xUnp.addEventListener("loadend", r));
    xUnp.open("GET", "/public/info");
    xUnp.setRequestHeader("X-Public-Hdr", "yes");
    xUnp.send();
    await wait28(doneUnp, 2000, "Pass-28 #1: Unprotected XHR never completed");
    const recUnp = v1.xhrTransports.find((r) => String(r.url).includes("/public/info"));
    assert.equal(recUnp && recUnp.hdrs["x-public-hdr"], "yes", "Pass-28 #1: Unprotected XHR must delegate setRequestHeader before send");
  }

  // (#2) Verified external script URL /reports keeps script provenance after pushState('/reports'),
  //      while a plain document frame at /reports (not a verified script) stays untrusted (ce=1)!
  {
    const vCol = mkVm28({ docHref: "https://app.example/home", initScripts: ["https://app.example/reports"], hasInitInline: false });
    vCol.ctx.history.pushState(null, "", "/reports");
    await vm.runInContext(`Promise.resolve().then(() => fetch("/api/from-verified-reports-script", { method: "POST", body: "{}" }));`, vCol.ctx, { filename: "https://app.example/reports" });
    assert.ok(
      (vCol.seen.get("/api/from-verified-reports-script") || "").includes("ce=0"),
      `Pass-28 #2: Verified external script /reports MUST keep ce=0 after pushState('/reports') (got ${vCol.seen.get("/api/from-verified-reports-script")})`
    );

    // Negative control: document pushes to /reports without /reports being a verified script -> frame MUST stay ce=1!
    const vDocOnly = mkVm28({ docHref: "https://app.example/home", initScripts: ["https://app.example/app.js"], hasInitInline: false });
    vDocOnly.ctx.history.pushState(null, "", "/reports");
    await vm.runInContext(`Promise.resolve().then(() => fetch("/api/from-plain-doc-reports", { method: "POST", body: "{}" }));`, vDocOnly.ctx, { filename: "https://app.example/reports" });
    assert.ok(
      (vDocOnly.seen.get("/api/from-plain-doc-reports") || "").includes("ce=1"),
      `Pass-28 #2: Plain document frame at /reports without verified script MUST stay ce=1 (got ${vDocOnly.seen.get("/api/from-plain-doc-reports")})`
    );
  }

  // (#3) <script language="vbscript"> (no type) is inert and MUST NOT latch ce=1,
  //      while default classic <script> (neither type nor language) DOES latch ce=1!
  {
    const vVb = mkVm28({ docHref: "https://app.example/home", initScripts: ["https://app.example/app.js"], hasInitInline: true });
    await vm.runInContext(`
      Promise.resolve().then(() => {
        const sc = document.createElement("script");
        sc.setAttribute("language", "vbscript");
        sc.textContent = "MsgBox 1";
        document.body.appendChild(sc);
      });
    `, vVb.ctx, { filename: "<anonymous>" });
    await vm.runInContext(`Promise.resolve().then(() => fetch("/api/after-vbscript", { method: "POST", body: "{}" }));`, vVb.ctx, { filename: "https://app.example/home" });
    assert.ok(
      (vVb.seen.get("/api/after-vbscript") || "").includes("ce=0"),
      `Pass-28 #3: Inert <script language="vbscript"> MUST NOT latch ce=1 (got ${vVb.seen.get("/api/after-vbscript")})`
    );

    const vClassic = mkVm28({ docHref: "https://app.example/home", initScripts: ["https://app.example/app.js"], hasInitInline: true });
    await vm.runInContext(`
      Promise.resolve().then(() => {
        const sc = document.createElement("script");
        sc.textContent = "window.__dyn = 1;";
        document.body.appendChild(sc);
      });
    `, vClassic.ctx, { filename: "<anonymous>" });
    await vm.runInContext(`Promise.resolve().then(() => fetch("/api/after-classic-script", { method: "POST", body: "{}" }));`, vClassic.ctx, { filename: "https://app.example/home" });
    assert.ok(
      (vClassic.seen.get("/api/after-classic-script") || "").includes("ce=1"),
      `Pass-28 #3: Default classic <script> with no type/language MUST still latch ce=1 (got ${vClassic.seen.get("/api/after-classic-script")})`
    );
  }

  // (#4) Internal 403 re-handshake retry after upload completion resends body WITHOUT firing a second upload lifecycle!
  {
    const vUp = mkVm28({ initScripts: ["https://app.example/app.js"], xhrRetry403Once: true });
    const xu = new vUp.ctx.XMLHttpRequest();
    const upEvents = [];
    const mainEvents = [];
    for (const ev of ["loadstart", "load", "loadend", "error", "abort", "timeout"]) {
      xu.upload.addEventListener(ev, () => upEvents.push(ev));
    }
    const doneUp = new Promise((r) => {
      xu.addEventListener("load", () => mainEvents.push(`load:${xu.status}`));
      xu.addEventListener("loadend", () => { mainEvents.push(`loadend:${xu.status}`); r(); });
    });
    xu.open("POST", "/api/retry-upload-once");
    xu.send("upload-body-42");
    await wait28(doneUp, 2000, "Pass-28 #4: Retried upload XHR never finished");
    const sends = vUp.xhrTransports.filter((r) => String(r.url).includes("/api/retry-upload-once"));
    assert.equal(sends.length, 2, `Pass-28 #4: Internal 403 retry MUST resend body on transport (got ${sends.length} sends)`);
    assert.equal(Buffer.from(sends[0].body).toString("utf8"), "upload-body-42");
    assert.equal(Buffer.from(sends[1].body).toString("utf8"), "upload-body-42");
    assert.deepEqual(
      upEvents,
      ["loadstart", "load", "loadend"],
      `Pass-28 #4: Caller MUST see exactly ONE upload lifecycle across 403 retry (got ${JSON.stringify(upEvents)})`
    );
    assert.deepEqual(
      mainEvents,
      ["load:200", "loadend:200"],
      `Pass-28 #4: Final retried response MUST complete cleanly with 200 (got ${JSON.stringify(mainEvents)})`
    );
  }

  // (#5) Concurrent maxSessions=1 reclamation race MUST recheck cached session before importing,
  //      preventing handshake 2 from evicting handshake 1's live replacement session C!
  {
    const shared5 = new Map();
    let getCallsA = 0;
    let enteredSecondLookup;
    const enteredSecondLookupP = new Promise((r) => { enteredSecondLookup = r; });
    let releaseSecondLookup;
    const secondLookupGateP = new Promise((r) => { releaseSecondLookup = r; });
    const store5 = {
      supportsAbortSignal: true,
      async get(k) {
        if (String(k).startsWith("ps:sess:") && !String(k).includes(":next:")) {
          getCallsA += 1;
          if (getCallsA === 2) {
            enteredSecondLookup();
            await secondLookupGateP;
          }
        }
        return shared5.has(k) ? structuredClone(shared5.get(k)) : undefined;
      },
      async set(k, v) { shared5.set(k, structuredClone(v)); },
      async setIfNotExists(k, v) { if (shared5.has(k)) return false; shared5.set(k, structuredClone(v)); return true; },
    };
    const mw5 = createProxySnareMiddleware({
      mode: "strict", secret: "pass28-race-reclaim-secret-32b!!", protectedPaths: ["/api"], maxSessions: 1,
      handshakePowBits: 0, requireBootToken: false, requireGuardIntegrity: false, store: store5,
    });
    const sessA = mw5.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    shared5.set(`ps:sess:${sessA.sessionId}`, {
      ...structuredClone(mw5.engine.exportSessionRecord(sessA.sessionId)),
      lastSeq: 64, journalSteps: 64, journalExhausted: true,
    });
    const doHs5 = async () => {
      const ecdh = crypto.createECDH("prime256v1");
      ecdh.generateKeys();
      const raw = Buffer.from(JSON.stringify({ clientPubB64: ecdh.getPublicKey().toString("base64") }));
      let status = 0; let bodyStr = "";
      await mw5(
        { method: "POST", url: "/__proxysnare/handshake", socket: { remoteAddress: "127.0.0.1" }, headers: { host: "app.example", "user-agent": CHROME_UA, "accept-language": "en-US", "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", origin: "https://app.example", "content-type": "application/json" }, _body: true, body: JSON.parse(raw.toString("utf8")), rawBody: raw },
        { headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead(st) { status = st; }, end(b) { bodyStr = String(b || ""); } },
        () => {}
      );
      return { status, json: bodyStr ? JSON.parse(bodyStr) : null };
    };
    try {
      const hs1P = doHs5();
      const hs2P = doHs5();
      const hs1 = await wait28(hs1P, 2000, "Pass-28 #5: Handshake 1 stalled");
      await wait28(enteredSecondLookupP, 2000, "Pass-28 #5: Handshake 2 never paused on A lookup");
      assert.equal(hs1.status, 200, `Pass-28 #5: Handshake 1 must reclaim A and issue C (got ${JSON.stringify(hs1)})`);
      const sidC = hs1.json.sessionId;
      assert.ok(sidC && sidC !== sessA.sessionId);
      releaseSecondLookup();
      const hs2 = await wait28(hs2P, 2000, "Pass-28 #5: Handshake 2 stalled after release");
      assert.equal(hs2.status, 503, `Pass-28 #5: Handshake 2 must not reclaim absent A or evict C (got ${JSON.stringify(hs2)})`);
      assert.ok(mw5.engine.exportSessionRecord(sidC), "Pass-28 #5: Live replacement session C MUST remain cached!");
      assert.equal(mw5.engine.exportSessionRecord(sessA.sessionId), null, "Pass-28 #5: Evicted session A MUST NOT be re-imported!");
    } finally {
      releaseSecondLookup();
    }
  }

  // (#6) Handshake recovery bounds TOTAL store reads (<= 256 including 63-edge walks) and preserves cursor across handshakes!
  {
    const shared6 = new Map();
    let reads6 = 0;
    const store6 = {
      supportsAbortSignal: true,
      async get(k) { reads6 += 1; return shared6.has(k) ? structuredClone(shared6.get(k)) : undefined; },
      async set(k, v) { shared6.set(k, structuredClone(v)); },
      async setIfNotExists(k, v) { if (shared6.has(k)) return false; shared6.set(k, structuredClone(v)); return true; },
    };
    const mw6 = createProxySnareMiddleware({
      mode: "strict", secret: "pass28-read-budget-secret-32by!!", protectedPaths: ["/api"], maxSessions: 6,
      handshakePowBits: 0, requireBootToken: false, requireGuardIntegrity: false, store: store6,
    });
    const sessions6 = [];
    for (let i = 0; i < 6; i++) {
      const s = mw6.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const snap = structuredClone(mw6.engine.exportSessionRecord(s.sessionId));
      sessions6.push({ s, snap });
      shared6.set(`ps:sess:${s.sessionId}`, snap);
    }
    // Build 63 un-compacted journal edges for sessions 0..4 (each full walk = 1 head + 63 edges + 1 miss = 65 reads!)
    for (let i = 0; i < 5; i++) {
      let prevSeq = 0;
      let prevCan = sessions6[i].snap.canary;
      for (let step = 1; step <= 63; step++) {
        const nextCan = `can_${i}_${step}_${"a".repeat(12)}`;
        shared6.set(`ps:sess:${sessions6[i].s.sessionId}:next:${prevSeq}:${prevCan}`, {
          sessionId: sessions6[i].s.sessionId, lastSeq: step, canary: nextCan, exp: sessions6[i].snap.exp, journalSteps: step,
        });
        prevSeq = step;
        prevCan = nextCan;
      }
    }
    // Mark 6th session (index 5) exhausted at step 64!
    shared6.set(`ps:sess:${sessions6[5].s.sessionId}`, {
      ...sessions6[5].snap, lastSeq: 64, journalSteps: 64, journalExhausted: true,
    });
    const doHs6 = async () => {
      const ecdh = crypto.createECDH("prime256v1");
      ecdh.generateKeys();
      const raw = Buffer.from(JSON.stringify({ clientPubB64: ecdh.getPublicKey().toString("base64") }));
      let status = 0; let bodyStr = "";
      await mw6(
        { method: "POST", url: "/__proxysnare/handshake", socket: { remoteAddress: "127.0.0.1" }, headers: { host: "app.example", "user-agent": CHROME_UA, "accept-language": "en-US", "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", origin: "https://app.example", "content-type": "application/json" }, _body: true, body: JSON.parse(raw.toString("utf8")), rawBody: raw },
        { headersSent: false, setHeader() {}, getHeader() { return ""; }, writeHead(st) { status = st; }, end(b) { bodyStr = String(b || ""); } },
        () => {}
      );
      return { status, json: bodyStr ? JSON.parse(bodyStr) : null };
    };

    // Handshake 1 completes S0..S2 (195 reads) and stops within <= 256 total reads during S3 -> returns 503 and preserves cursor at S3!
    reads6 = 0;
    const h6a = await doHs6();
    assert.equal(h6a.status, 503, `Pass-28 #6: Handshake 1 must return 503 when 256-read budget hits before S5 (got ${JSON.stringify(h6a)})`);
    assert.ok(reads6 <= 256, `Pass-28 #6: Handshake 1 MUST stay within 256 total store reads (got ${reads6})`);

    // Handshake 2 resumes at S3 (65 + 65 + 1 = 131 <= 256 reads), reclaims S5, and returns 200 OK!
    reads6 = 0;
    const h6b = await doHs6();
    assert.equal(h6b.status, 200, `Pass-28 #6: Handshake 2 MUST resume at preserved cursor and reclaim S5 (got ${JSON.stringify(h6b)})`);
    assert.ok(reads6 <= 256, `Pass-28 #6: Handshake 2 MUST stay within 256 total store reads (got ${reads6})`);
    for (let i = 0; i < 5; i++) {
      assert.ok(mw6.engine.exportSessionRecord(sessions6[i].s.sessionId), `Pass-28 #6: Live session ${i} must remain intact`);
    }
    assert.equal(mw6.engine.exportSessionRecord(sessions6[5].s.sessionId), null, "Pass-28 #6: Exhausted session S5 must be reclaimed");
  }

  // (#7) Cold worker loading an exhausted durable snapshot in balanced mode (threshold 10) MUST block with 403 + X-PS-Rehandshake: 1
  //      without importing into cache, preserve monitor mode non-blocking, and still accept non-exhausted cold sessions!
  {
    const shared7 = new Map();
    const store7 = {
      supportsAbortSignal: true,
      async get(k) { return shared7.has(k) ? structuredClone(shared7.get(k)) : undefined; },
      async set(k, v) { shared7.set(k, structuredClone(v)); },
      async setIfNotExists(k, v) { if (shared7.has(k)) return false; shared7.set(k, structuredClone(v)); return true; },
    };
    const secret7 = "pass28-cold-exhaust-secret-32by!";
    const mwIssuer = createProxySnareMiddleware({ mode: "balanced", secret: secret7, protectedPaths: ["/api"], store: store7 });
    const mwColdBal = createProxySnareMiddleware({ mode: "balanced", threshold: 10, secret: secret7, protectedPaths: ["/api"], store: store7 });
    const mwColdMon = createProxySnareMiddleware({ mode: "monitor", secret: secret7, protectedPaths: ["/api"], store: store7 });

    const sExh = mwIssuer.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    const snapExh = { ...structuredClone(mwIssuer.engine.exportSessionRecord(sExh.sessionId)), lastSeq: 64, journalSteps: 64, journalExhausted: true };
    shared7.set(`ps:sess:${sExh.sessionId}`, snapExh);

    const sLive = mwIssuer.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    const snapLive = structuredClone(mwIssuer.engine.exportSessionRecord(sLive.sessionId));
    shared7.set(`ps:sess:${sLive.sessionId}`, snapLive);

    const sendSigned = async (mw, sess, seq, canary, nonce) => {
      const ts = String(Date.now());
      const ctxStr = "ce=0;cdp=0;ug=1;ga=10;ik=0";
      const prf = mwIssuer.engine.signRequest({
        sessionKeyHex: sess.sessionKeyHex, method: "POST", pathWithQuery: "/api/cold-check",
        body: "{}", seq, ts, nonce, canary, ctx: ctxStr,
      });
      let status = 0; let dispatched = false; let nextErr = null; const hdrs = {};
      await mw(
        { method: "POST", url: "/api/cold-check", socket: { remoteAddress: "127.0.0.1" }, headers: { "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "content-type": "application/json", "x-ps-session": sess.sessionId, "x-ps-seq": String(seq), "x-ps-ts": ts, "x-ps-nonce": nonce, "x-ps-canary": canary, "x-ps-proof": prf, "x-ps-ctx": ctxStr }, _body: true, body: {}, rawBody: Buffer.from("{}") },
        { headersSent: false, setHeader(k, v) { hdrs[String(k).toLowerCase()] = v; }, getHeader(k) { return hdrs[String(k).toLowerCase()] || ""; }, writeHead(st, extra) { status = st; if (extra) for (const [k, v] of Object.entries(extra)) hdrs[String(k).toLowerCase()] = v; }, end() {} },
        (err) => { if (err) nextErr = err; else dispatched = true; }
      );
      return { status, dispatched, nextErr, hdrs };
    };

    const resBal = await sendSigned(mwColdBal, sExh, 65, snapExh.canary, "p28_cold_exh_bal1");
    assert.equal(resBal.status, 403, `Pass-28 #7: Cold balanced worker MUST reject exhausted durable snapshot with 403 (got ${JSON.stringify(resBal)})`);
    assert.equal(resBal.dispatched, false, "Pass-28 #7: Cold balanced worker MUST NOT dispatch handler on exhausted snapshot");
    assert.equal(resBal.nextErr, null, `Pass-29 #6: Cold balanced 403 MUST NOT pass error to next() (got ${resBal.nextErr})`);
    assert.equal(resBal.hdrs["x-ps-rehandshake"], "1", "Pass-28 #7: Cold balanced worker MUST send X-PS-Rehandshake: 1");
    assert.equal(mwColdBal.engine.exportSessionRecord(sExh.sessionId), null, "Pass-28 #7: Cold worker MUST NOT import exhausted snapshot into live cache");

    const resMon = await sendSigned(mwColdMon, sExh, 65, snapExh.canary, "p28_cold_exh_mon1");
    assert.equal(resMon.dispatched, true, `Pass-28 #7: Cold monitor worker MUST stay non-blocking (got ${JSON.stringify(resMon)})`);
    assert.equal(resMon.nextErr, null, `Pass-29 #6: Cold monitor dispatch MUST be error-free (got ${resMon.nextErr})`);
    assert.equal(resMon.hdrs["x-ps-rehandshake"], "1", "Pass-28 #7: Cold monitor worker should still emit X-PS-Rehandshake: 1");

    const resLive = await sendSigned(mwColdBal, sLive, 1, snapLive.canary, "p28_cold_live_ok1");
    assert.equal(resLive.dispatched, true, `Pass-28 #7: Cold balanced worker MUST still accept non-exhausted durable sessions (got ${JSON.stringify(resLive)})`);
    assert.equal(resLive.nextErr, null, `Pass-29 #6: Non-exhausted cold session dispatch MUST be error-free (got ${resLive.nextErr})`);
    assert.ok(resLive.hdrs["x-ps-next-canary"] && resLive.hdrs["x-ps-next-canary"] !== snapLive.canary, "Pass-28 #7: Non-exhausted cold session must rotate canary");
  }
});

test("50. Pass-29 audit regressions (upload loadend on abort-in-upload-onload, percent-decoded inert javascript: URLs, failXhrCleanly upload error+loadend, bounded store timeouts & indeterminate-write reconciliation, missing-head X-PS-Rehandshake, warm-worker exhausted-journal X-PS-Rehandshake, durable nonce burn reserve & retryable 503 on saturation)", async (t) => {
  const wait29 = (p, ms, msg) => new Promise((res, rej) => {
    const tm = setTimeout(() => rej(new Error(msg)), ms);
    p.then((v) => { clearTimeout(tm); res(v); }, (e) => { clearTimeout(tm); rej(e); });
  });

  const makeBrowserVm29 = ({ bootFail = false, xhrSendMode = "upload-load" } = {}) => {
    const eng = createProxySnareEngine({ mode: "strict", secret: "pass29-browser-secret-32-bytes!!", protectedPaths: ["/api"], handshakePowBits: 0 });
    const src = buildBrowserGuardScript({ basePath: "/__proxysnare", mode: "strict", protectedRules: ["/api"], serverVerifyPubB64: eng.serverVerifyPubB64, blockConsoleEval: true, blockCdpActive: false, allowDevTools: true, requireGuardIntegrity: false });
    const seenCtx = new Map();
    const innerXhrs = [];
    const ctx = vm.createContext({
      console: { debug() {}, log() {}, warn() {}, error() {} },
      crypto: crypto.webcrypto,
      SubtleCrypto: Object.getPrototypeOf(crypto.webcrypto.subtle).constructor,
      CryptoKey: globalThis.CryptoKey,
      TextEncoder, TextDecoder, Headers, Request, Response, URL, URLSearchParams, DOMException,
      setTimeout, clearTimeout, queueMicrotask,
      navigator: { userAgent: CHROME_UA, webdriver: false },
      location: { href: "https://app.example/home", origin: "https://app.example", pathname: "/home", protocol: "https:" },
      performance: { now: () => 1000, getEntriesByType: (tp) => (tp === "navigation" ? [{ loadEventStart: 50, loadEventEnd: 80 }] : []) },
    });
    ctx.window = ctx; ctx.self = ctx; ctx.__innerXhrs = innerXhrs; ctx.__xhrSendMode = xhrSendMode;
    const bootJs = `
      const _nr = new Set();
      globalThis._nr = _nr;
      const origTs = Function.prototype.toString;
      const domOk = new Set(["Event","ProgressEvent","EventTarget","Node","Document","Element","HTMLElement","HTMLIFrameElement","MutationObserver","MutationRecord","PerformanceObserver","XMLHttpRequest","fetch","observe","takeRecords","disconnect","appendChild","insertBefore","removeChild","getAttribute","setAttribute","getAttributeNames","getElementsByTagName","querySelector","querySelectorAll","createElement","contains","remove","addEventListener","removeEventListener","dispatchEvent","open","send","abort","setRequestHeader","overrideMimeType","getResponseHeader","getAllResponseHeaders","get attributes","get children","get childElementCount","get readyState","get status","get contentWindow","get documentElement","get origin","get pathname","get stack","get headers","get redirected","get url","get type","now","getEntriesByType","debug","encode","decode","toString","TextEncoder","TextDecoder","Headers","Request","Response","URL","URLSearchParams","set","get","has","delete","append","clone","json","text","arrayBuffer","generateKey","exportKey","importKey","deriveBits","deriveKey","verify","sign","digest","getRandomValues","setTimeout","clearTimeout","get target","get addedNodes","get removedNodes","get attributeName","get oldValue"]);
      Function.prototype.toString = function toString() {
        if (typeof this === "function" && (_nr.has(this) || domOk.has(this.name))) return "function " + (this.name || "") + "() { [native code] }";
        return origTs.call(this);
      };
      class Event { constructor(t) { this.type = String(t); } }
      class ProgressEvent extends Event { constructor(t, o = {}) { super(t); this.loaded = o.loaded || 0; this.total = o.total || 0; this.lengthComputable = Boolean(o.lengthComputable); } }
      class EventTarget {
        constructor() { this._ls = new Map(); }
        addEventListener(t, fn) { if (typeof fn !== "function") return; let s = this._ls.get(t); if (!s) { s = new Set(); this._ls.set(t, s); } s.add(fn); }
        removeEventListener(t, fn) { const s = this._ls.get(t); if (s) s.delete(fn); }
        dispatchEvent(ev) { const s = this._ls.get(ev.type); if (s) for (const fn of [...s]) fn.call(this, ev); const oh = this["on" + ev.type]; if (typeof oh === "function") oh.call(this, ev); return true; }
      }
      const _mos = [];
      class MutationRecord {
        constructor(init) { this._i = init; }
        get type() { return this._i.type; }
        get target() { return this._i.target; }
        get addedNodes() { return this._i.addedNodes; }
        get removedNodes() { return this._i.removedNodes; }
        get attributeName() { return this._i.attributeName; }
        get oldValue() { return this._i.oldValue; }
      }
      class MutationObserver {
        constructor(cb) { this._cb = cb; this._q = []; this._on = false; _mos.push(this); }
        observe() { this._on = true; }
        takeRecords() { const q = this._q.slice(); this._q.length = 0; return q; }
        disconnect() { this._on = false; }
      }
      const emitMo = (rec) => {
        for (const m of _mos) {
          if (!m._on) continue;
          m._q.push(new MutationRecord(rec));
        }
      };
      class PerformanceObserver { constructor() {} observe() {} takeRecords() { return []; } disconnect() {} }
      class Node extends EventTarget {
        constructor() { super(); this.nodeType = 1; this.children = []; this.parentNode = null; }
        appendChild(c) { c.parentNode = this; this.children.push(c); emitMo({ type: "childList", target: this, addedNodes: [c], removedNodes: [], attributeName: null, oldValue: null }); return c; }
        insertBefore(c) { return this.appendChild(c); }
        removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) this.children.splice(i, 1); c.parentNode = null; return c; }
        contains(n) { let cur = n; while (cur) { if (cur === this) return true; cur = cur.parentNode; } return false; }
      }
      class Element extends Node {
        constructor(tag, attrs = {}) { super(); this.tagName = String(tag).toUpperCase(); this.nodeName = this.tagName; this._a = { ...attrs }; }
        get attributes() { return Object.entries(this._a).map(([name, value]) => ({ name, value })); }
        get childElementCount() { return this.children.length; }
        getAttribute(k) { return Object.prototype.hasOwnProperty.call(this._a, k) ? this._a[k] : null; }
        setAttribute(k, v) {
          const prev = Object.prototype.hasOwnProperty.call(this._a, k) ? this._a[k] : null;
          this._a[k] = String(v);
          emitMo({ type: "attributes", target: this, addedNodes: [], removedNodes: [], attributeName: String(k), oldValue: prev });
        }
        getAttributeNames() { return Object.keys(this._a); }
        getElementsByTagName() { return []; }
        querySelector() { return null; }
        querySelectorAll() { return []; }
        remove() { if (this.parentNode) this.parentNode.removeChild(this); }
      }
      class HTMLElement extends Element {}
      class HTMLIFrameElement extends HTMLElement { constructor() { super("IFRAME"); } get contentWindow() { return globalThis.__ifr29; } }
      class Document extends Node {
        constructor() {
          super(); this.nodeType = 9; this.readyState = "complete"; this.baseURI = "https://app.example/home";
          this.location = globalThis.location;
          this.documentElement = new Element("HTML"); this.documentElement.parentNode = this;
          this.head = new Element("HEAD"); this.body = new Element("BODY");
          this.documentElement.children.push(this.head, this.body);
          this.head.parentNode = this.documentElement; this.body.parentNode = this.documentElement;
          this._initBtn = new Element("BUTTON", { onclick: "runApp()" });
          this.body.children.push(this._initBtn); this._initBtn.parentNode = this.body;
        }
        createElement(t) { return String(t).toLowerCase() === "iframe" ? new HTMLIFrameElement() : new Element(t); }
        querySelector(sel) { return sel.includes("[onclick]") ? this._initBtn : null; }
        querySelectorAll(sel) {
          if (sel === "*") {
            const out = [];
            const walk = (n) => { if (n.nodeType === 1) out.push(n); for (const c of n.children || []) walk(c); };
            walk(this.documentElement);
            return out;
          }
          return [];
        }
        get scripts() { return []; }
      }
      class XMLHttpRequest extends EventTarget {
        constructor() { super(); this._rs = 0; this._st = 0; this.responseType = ""; this.timeout = 0; this.withCredentials = false; this.upload = new EventTarget(); globalThis.__innerXhrs.push(this); }
        get readyState() { return this._rs; }
        get status() { return this._st; }
        open(m, u) { const w = this._rs; this._m = m; this._u = u; this._rs = 1; if (w !== 1) this.dispatchEvent(new Event("readystatechange")); }
        setRequestHeader() {}
        abort() { this._aborted = true; if (this._rs !== 1) this._rs = 0; }
        getResponseHeader() { return null; }
        getAllResponseHeaders() { return ""; }
        send() {
          if (globalThis.__xhrSendMode === "upload-load") {
            queueMicrotask(() => {
              this.upload.dispatchEvent(new ProgressEvent("load", { loaded: 7, total: 7, lengthComputable: true }));
              this.upload.dispatchEvent(new ProgressEvent("loadend", { loaded: 7, total: 7, lengthComputable: true }));
            });
          }
        }
      }
      globalThis.Event = Event; globalThis.ProgressEvent = ProgressEvent; globalThis.EventTarget = EventTarget;
      globalThis.Node = Node; globalThis.Document = Document; globalThis.Element = Element; globalThis.HTMLElement = HTMLElement;
      globalThis.HTMLIFrameElement = HTMLIFrameElement; globalThis.MutationObserver = MutationObserver; globalThis.MutationRecord = MutationRecord;
      globalThis.PerformanceObserver = PerformanceObserver; globalThis.XMLHttpRequest = XMLHttpRequest; globalThis.document = new Document();
      globalThis.addEventListener = () => {}; globalThis.removeEventListener = () => {};
    `;
    const ifr29 = vm.runInContext(`(() => { const o = Function.prototype.toString; Function.prototype.toString = function toString() { if (typeof this === "function" && globalThis.__ok(this)) return "function " + (this.name || "") + "() { [native code] }"; return o.call(this); }; return globalThis; })();`, vm.createContext({
      console: ctx.console, TextEncoder, Headers, Response, setTimeout, clearTimeout,
      __ok: (fn) => Boolean(ctx._nr && ctx._nr.has(fn)) || new Set(["Event","ProgressEvent","EventTarget","Node","Document","Element","HTMLElement","HTMLIFrameElement","MutationObserver","MutationRecord","PerformanceObserver","XMLHttpRequest","fetch","observe","takeRecords","disconnect","appendChild","insertBefore","removeChild","getAttribute","setAttribute","getAttributeNames","getElementsByTagName","querySelector","querySelectorAll","createElement","contains","remove","addEventListener","removeEventListener","dispatchEvent","open","send","abort","setRequestHeader","overrideMimeType","getResponseHeader","getAllResponseHeaders","get attributes","get children","get childElementCount","get readyState","get status","get contentWindow","get documentElement","get origin","get pathname","get stack","get headers","get redirected","get url","get type","get target","get addedNodes","get removedNodes","get attributeName","get oldValue","now","getEntriesByType","debug","encode","decode","toString","TextEncoder","TextDecoder","Headers","Request","Response","URL","URLSearchParams","set","get","has","delete","append","clone","json","text","arrayBuffer","generateKey","exportKey","importKey","deriveBits","deriveKey","verify","sign","digest","getRandomValues","setTimeout","clearTimeout"]).has(fn.name),
    }));
    ctx.__ifr29 = ifr29;
    vm.runInContext(bootJs, ctx, { filename: "https://app.example/home" });
    ifr29.Event = ctx.Event; ifr29.EventTarget = ctx.EventTarget; ifr29.MutationObserver = ctx.MutationObserver; ifr29.MutationRecord = ctx.MutationRecord; ifr29.PerformanceObserver = ctx.PerformanceObserver;
    ctx.__hostFetch29 = async (input, init) => {
      const u = typeof input === "string" ? input : input.url;
      if (u.endsWith("/__proxysnare/boot")) {
        if (bootFail) return new Response("boot unavailable", { status: 500 });
        return new Response(JSON.stringify(eng.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
      }
      if (u.endsWith("/__proxysnare/handshake")) {
        const p = JSON.parse(String((init && init.body) || "{}"));
        const hsBind = crypto.createHash("sha256").update(`${p.guardHash || ""}|${p.cdpActive ? "1" : "0"}|${p.browserProof?.d || ""}`).digest("hex");
        return new Response(JSON.stringify(eng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: p.clientPubB64, bootToken: p.bootToken, hsBind })), { status: 200, headers: { "content-type": "application/json" } });
      }
      seenCtx.set(new URL(u, "https://app.example").pathname, new Headers(init && init.headers).get("X-PS-Ctx") || "");
      return new Response("ok", { status: 200, headers: { "x-ps-next-canary": "b".repeat(32) } });
    };
    vm.runInContext(`globalThis.fetch = function fetch(i, o) { return globalThis.__hostFetch29(i, o); }; _nr.add(globalThis.fetch);`, ctx);
    vm.runInContext(src, ctx, { filename: "https://app.example/__proxysnare/guard.js" });
    return { ctx, eng, seenCtx, innerXhrs };
  };

  await t.test("50.1 (#1) XHR abort() inside upload.onload preserves single upload.loadend without leaking across reopen", async () => {
    const { ctx, innerXhrs } = makeBrowserVm29({ xhrSendMode: "upload-load" });
    const xt = new ctx.XMLHttpRequest();
    const events = [];
    const doneP = new Promise((resolve) => {
      xt.upload.addEventListener("load", () => {
        events.push("up:load");
        xt.abort();
      });
      xt.upload.addEventListener("loadend", () => events.push("up:loadend"));
      xt.addEventListener("abort", () => events.push("abort"));
      xt.addEventListener("loadend", () => { events.push("loadend"); resolve(); });
    });
    xt.open("POST", "/api/abort-in-upload-onload", true);
    xt.send("payload");
    await wait29(doneP, 2000, "Pass-29 #1: upload onload abort scenario stalled");
    assert.equal(events.filter((e) => e === "up:load").length, 1, `Expected 1 upload load (got ${JSON.stringify(events)})`);
    assert.equal(events.filter((e) => e === "up:loadend").length, 1, `Pass-29 #1: Aborting inside upload.onload MUST still forward exactly one upload.loadend (got ${JSON.stringify(events)})`);
    assert.ok(events.includes("abort") && events.includes("loadend"), `Expected outer abort + loadend (got ${JSON.stringify(events)})`);

    // Reopen and verify stale events from the prior inner XHR are NEVER forwarded to the new operation!
    const oldInner = innerXhrs[innerXhrs.length - 1];
    assert.ok(oldInner, "Expected inner XHR instance");
    const postReopenEvents = [];
    xt.upload.addEventListener("loadend", () => postReopenEvents.push("stale:up:loadend"));
    xt.upload.addEventListener("load", () => postReopenEvents.push("stale:up:load"));
    xt.open("POST", "/api/reopened-op", true);
    oldInner.upload.dispatchEvent(new ctx.ProgressEvent("loadend"));
    oldInner.upload.dispatchEvent(new ctx.ProgressEvent("load"));
    assert.deepEqual(postReopenEvents, [], `Pass-29 #1: Stale upload events after reopen MUST be ignored (got ${JSON.stringify(postReopenEvents)})`);
  });

  await t.test("50.2 (#2) Percent-decoded inert javascript:void%200 stays ce=0 while encoded executable/malformed javascript: latches ce=1", async () => {
    // (a) Inert encoded javascript:void%200 MUST NOT latch dynamicInlineScriptInjected
    const vmInert = makeBrowserVm29();
    await vm.runInContext(`
      Promise.resolve().then(() => {
        const a = document.createElement("a");
        a.setAttribute("href", "https://app.example/ok");
        document.body.appendChild(a);
        a.setAttribute("href", "javascript:void%200");
      });
    `, vmInert.ctx, { filename: "<anonymous>" });
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/after-encoded-void0", { method: "POST", body: "{}" }));`, vmInert.ctx, { filename: "https://app.example/home" });
    assert.ok(
      (vmInert.seenCtx.get("/api/after-encoded-void0") || "").includes("ce=0"),
      `Pass-29 #2: Encoded inert javascript:void%200 MUST keep ce=0 (got ${vmInert.seenCtx.get("/api/after-encoded-void0")})`
    );

    // (b) Encoded executable javascript:alert%281%29 MUST still latch ce=1
    const vmExec = makeBrowserVm29();
    await vm.runInContext(`
      Promise.resolve().then(() => {
        const a = document.createElement("a");
        a.setAttribute("href", "https://app.example/ok");
        document.body.appendChild(a);
        a.setAttribute("href", "javascript:alert%281%29");
      });
    `, vmExec.ctx, { filename: "<anonymous>" });
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/after-encoded-exec", { method: "POST", body: "{}" }));`, vmExec.ctx, { filename: "https://app.example/home" });
    assert.ok(
      (vmExec.seenCtx.get("/api/after-encoded-exec") || "").includes("ce=1"),
      `Pass-29 #2: Encoded executable javascript:alert%281%29 MUST latch ce=1 (got ${vmExec.seenCtx.get("/api/after-encoded-exec")})`
    );

    // (c) Malformed percent-encoding in javascript:%E0%A4%A MUST fail closed and latch ce=1
    const vmBadPct = makeBrowserVm29();
    await vm.runInContext(`
      Promise.resolve().then(() => {
        const a = document.createElement("a");
        a.setAttribute("href", "https://app.example/ok");
        document.body.appendChild(a);
        a.setAttribute("href", "javascript:%E0%A4%A");
      });
    `, vmBadPct.ctx, { filename: "<anonymous>" });
    await vm.runInContext(`Promise.resolve().then(() => window.fetch("/api/after-bad-pct", { method: "POST", body: "{}" }));`, vmBadPct.ctx, { filename: "https://app.example/home" });
    assert.ok(
      (vmBadPct.seenCtx.get("/api/after-bad-pct") || "").includes("ce=1"),
      `Pass-29 #2: Malformed percent-encoding in javascript: URL MUST fail closed to ce=1 (got ${vmBadPct.seenCtx.get("/api/after-bad-pct")})`
    );
  });

  await t.test("50.3 (#3) Pre-upload boot failure notifies upload.error + upload.loadend once before outer XHR events (no upload events on bodyless requests)", async () => {
    const { ctx } = makeBrowserVm29({ bootFail: true });
    // (a) Protected POST with body: upload.error -> upload.loadend -> error -> loadend
    const xp = new ctx.XMLHttpRequest();
    const postTrace = [];
    const postDone = new Promise((resolve) => {
      xp.addEventListener("readystatechange", () => postTrace.push(`rs:${xp.readyState}`));
      xp.upload.addEventListener("error", () => postTrace.push(`up:error:rs=${xp.readyState}`));
      xp.upload.addEventListener("loadend", () => postTrace.push(`up:loadend:rs=${xp.readyState}`));
      xp.addEventListener("error", () => postTrace.push(`error:rs=${xp.readyState}`));
      xp.addEventListener("loadend", () => { postTrace.push(`loadend:rs=${xp.readyState}`); resolve(); });
    });
    xp.open("POST", "/api/boot-fail-post", true);
    xp.send("payload");
    await wait29(postDone, 2000, "Pass-29 #3: boot-fail POST never settled");
    assert.deepEqual(
      postTrace,
      ["rs:1", "rs:4", "up:error:rs=4", "up:loadend:rs=4", "error:rs=4", "loadend:rs=4"],
      `Pass-29 #3: Pre-upload boot failure on POST MUST emit upload error+loadend before outer error+loadend (got ${JSON.stringify(postTrace)})`
    );

    // (b) Protected GET (no body): ZERO upload events
    const xg = new ctx.XMLHttpRequest();
    const getTrace = [];
    const getDone = new Promise((resolve) => {
      xg.addEventListener("readystatechange", () => getTrace.push(`rs:${xg.readyState}`));
      xg.upload.addEventListener("error", () => getTrace.push("up:error"));
      xg.upload.addEventListener("loadend", () => getTrace.push("up:loadend"));
      xg.addEventListener("error", () => getTrace.push(`error:rs=${xg.readyState}`));
      xg.addEventListener("loadend", () => { getTrace.push(`loadend:rs=${xg.readyState}`); resolve(); });
    });
    xg.open("GET", "/api/boot-fail-get", true);
    xg.send();
    await wait29(getDone, 2000, "Pass-29 #3: boot-fail GET never settled");
    assert.deepEqual(
      getTrace,
      ["rs:1", "rs:4", "error:rs=4", "loadend:rs=4"],
      `Pass-29 #3: Bodyless GET MUST NOT emit upload events on pre-upload failure (got ${JSON.stringify(getTrace)})`
    );
  });

  const runSignedMw = async (mw, engineForSign, sess, { seq, canary, nonce, ctxStr = "ce=0;cdp=0;ug=1;ga=10;ik=0", path = "/api/p29" }) => {
    const ts = String(Date.now());
    const prf = engineForSign.signRequest({
      sessionKeyHex: sess.sessionKeyHex, method: "POST", pathWithQuery: path,
      body: "{}", seq, ts, nonce, canary, ctx: ctxStr,
    });
    let status = 0; let dispatched = false; let nextErr = null; let body = ""; const hdrs = {};
    await mw(
      {
        method: "POST", url: path, socket: { remoteAddress: "127.0.0.1" },
        headers: {
          "user-agent": CHROME_UA, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
          "content-type": "application/json", "x-ps-session": sess.sessionId, "x-ps-seq": String(seq),
          "x-ps-ts": ts, "x-ps-nonce": nonce, "x-ps-canary": canary, "x-ps-proof": prf, "x-ps-ctx": ctxStr,
        },
        _body: true, body: {}, rawBody: Buffer.from("{}"),
      },
      {
        headersSent: false,
        setHeader(k, v) { hdrs[String(k).toLowerCase()] = v; },
        getHeader(k) { return hdrs[String(k).toLowerCase()] || ""; },
        writeHead(st, extra) { status = st; if (extra) for (const [k, v] of Object.entries(extra)) hdrs[String(k).toLowerCase()] = v; },
        end(chunk) { if (chunk) body += String(chunk); },
      },
      (err) => { if (err) nextErr = err; else dispatched = true; }
    );
    return { status, dispatched, nextErr, hdrs, body };
  };

  await t.test("50.4 (#8) Store timeout unblocks per-session commit queue & reconciles indeterminate write state before next transition", async () => {
    // Subcase A: Hung write never persists -> req 1 fails with retryable 503 SESSION_COMMIT_WRITE_TIMEOUT; req 2 reconciles and commits cleanly!
    {
      const backing = new Map();
      let stallFirst = true;
      const storeA = {
        supportsAbortSignal: true,
        async get(k) { return backing.has(k) ? structuredClone(backing.get(k)) : undefined; },
        async set(k, v) { backing.set(k, structuredClone(v)); },
        async setIfNotExists(k, v) { if (backing.has(k)) return false; backing.set(k, structuredClone(v)); return true; },
        async setIfNewer(k, val, _ttl, expectedPrev) {
          if (stallFirst) { stallFirst = false; return new Promise(() => {}); }
          const cur = backing.get(k);
          if (!cur || !expectedPrev || cur.lastSeq !== expectedPrev.lastSeq || cur.canary !== expectedPrev.canary) return false;
          backing.set(k, structuredClone(val));
          return true;
        },
      };
      const mwA = createProxySnareMiddleware({ mode: "strict", secret: "pass29-timeout-secret-A-32bytes!", protectedPaths: ["/api"], store: storeA, storeTimeoutMs: 40 });
      const sA = mwA.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      backing.set(`ps:sess:${sA.sessionId}`, structuredClone(mwA.engine.exportSessionRecord(sA.sessionId)));

      const r1 = await wait29(runSignedMw(mwA, mwA.engine, sA, { seq: 1, canary: sA.canary, nonce: "p29_tmA_nonce_01" }), 1000, "Pass-29 #8A: stalled commit hung");
      assert.equal(r1.status, 503, `Expected 503 JSON response (got ${JSON.stringify(r1)})`);
      assert.equal(r1.hdrs["retry-after"], "1");
      assert.equal(JSON.parse(r1.body).error, "SESSION_COMMIT_WRITE_TIMEOUT");
      assert.equal(r1.nextErr, null);
      assert.equal(r1.dispatched, false);

      // Next commit MUST NOT hang behind the never-settling promise; after reconciling durable state (still at seq=0), seq=1 commits!
      const r2 = await wait29(runSignedMw(mwA, mwA.engine, sA, { seq: 1, canary: sA.canary, nonce: "p29_tmA_nonce_02" }), 1000, "Pass-29 #8A: follow-up commit wedged behind hung promise");
      assert.equal(r2.nextErr, null, `Follow-up commit after timeout must succeed without error (got ${r2.nextErr})`);
      assert.equal(r2.dispatched, true, "Follow-up commit must dispatch after reconciling durable state");
      assert.equal(backing.get(`ps:sess:${sA.sessionId}`).lastSeq, 1);
    }

    // Subcase B: Write commits to backing store BEFORE timing out (response lost) -> req 1 gets 503 timeout, and stale predecessor retry reconciles and is rejected (never treats unknown write as failed)!
    {
      const backing = new Map();
      let stallFirst = true;
      const storeB = {
        supportsAbortSignal: true,
        async get(k) { return backing.has(k) ? structuredClone(backing.get(k)) : undefined; },
        async set(k, v) { backing.set(k, structuredClone(v)); },
        async setIfNotExists(k, v) { if (backing.has(k)) return false; backing.set(k, structuredClone(v)); return true; },
        async setIfNewer(k, val, _ttl, expectedPrev) {
          const cur = backing.get(k);
          if (!cur || !expectedPrev || cur.lastSeq !== expectedPrev.lastSeq || cur.canary !== expectedPrev.canary) return false;
          backing.set(k, structuredClone(val));
          if (stallFirst) { stallFirst = false; return new Promise(() => {}); }
          return true;
        },
      };
      const mwB = createProxySnareMiddleware({ mode: "strict", secret: "pass29-timeout-secret-B-32bytes!", protectedPaths: ["/api"], store: storeB, storeTimeoutMs: 40 });
      const sB = mwB.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      backing.set(`ps:sess:${sB.sessionId}`, structuredClone(mwB.engine.exportSessionRecord(sB.sessionId)));

      const r1 = await wait29(runSignedMw(mwB, mwB.engine, sB, { seq: 1, canary: sB.canary, nonce: "p29_tmB_nonce_01" }), 1000, "Pass-29 #8B: stalled write hung");
      assert.equal(r1.status, 503);
      assert.equal(r1.hdrs["retry-after"], "1");
      assert.equal(JSON.parse(r1.body).error, "SESSION_COMMIT_WRITE_TIMEOUT");
      assert.equal(r1.nextErr, null);
      const persistedHead = backing.get(`ps:sess:${sB.sessionId}`);
      assert.equal(persistedHead.lastSeq, 1, "Backing store actually persisted seq=1 before response was lost");

      // Retrying stale canary0 MUST reconcile to persisted seq=1 and reject (403) rather than overwriting!
      const rStale = await wait29(runSignedMw(mwB, mwB.engine, sB, { seq: 1, canary: sB.canary, nonce: "p29_tmB_nonce_02" }), 1000, "Pass-29 #8B: stale retry hung");
      assert.equal(rStale.status, 403, `Pass-29 #8B: Reconciled stale retry MUST be rejected with 403 (got ${JSON.stringify(rStale)})`);
      assert.equal(rStale.dispatched, false);
      assert.equal(backing.get(`ps:sess:${sB.sessionId}`).canary, persistedHead.canary, "Committed canary MUST remain intact");
    }
  });

  await t.test("50.5 (#9) Missing session head on conditional commit recommends X-PS-Rehandshake while live conflict stays stale_predecessor", async () => {
    const backing = new Map();
    const store9 = {
      supportsAbortSignal: true,
      async get(k) { return backing.has(k) ? structuredClone(backing.get(k)) : undefined; },
      async set(k, v) { backing.set(k, structuredClone(v)); },
      async setIfNotExists(k, v) { if (backing.has(k)) return false; backing.set(k, structuredClone(v)); return true; },
      async setIfNewer(k, val, _ttl, expectedPrev) {
        const cur = backing.get(k);
        if (!cur || !expectedPrev || cur.lastSeq !== expectedPrev.lastSeq || cur.canary !== expectedPrev.canary) return false;
        backing.set(k, structuredClone(val));
        return true;
      },
    };
    const mw9 = createProxySnareMiddleware({ mode: "strict", secret: "pass29-missing-head-secret-32by!", protectedPaths: ["/api"], store: store9 });

    // (a) Evicted session head in external store -> 403 WITH X-PS-Rehandshake: 1
    const sEvicted = mw9.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    // Session is warm in mw9 local cache, but absent from backing store (simulating store eviction!)
    const rEvict = await runSignedMw(mw9, mw9.engine, sEvicted, { seq: 1, canary: sEvicted.canary, nonce: "p29_miss_head_01" });
    assert.equal(rEvict.status, 403, `Evicted head MUST reject with 403 (got ${JSON.stringify(rEvict)})`);
    assert.equal(rEvict.hdrs["x-ps-rehandshake"], "1", `Pass-29 #9: Evicted head MUST emit X-PS-Rehandshake: 1 (got ${JSON.stringify(rEvict.hdrs)})`);

    // (b) Live newer record conflict -> 403 WITHOUT X-PS-Rehandshake (stale_predecessor)
    const sLive = mw9.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    const newerSnap = { ...structuredClone(mw9.engine.exportSessionRecord(sLive.sessionId)), lastSeq: 1, canary: "c".repeat(32) };
    backing.set(`ps:sess:${sLive.sessionId}`, newerSnap);
    const rConflict = await runSignedMw(mw9, mw9.engine, sLive, { seq: 1, canary: sLive.canary, nonce: "p29_live_conf_01" });
    assert.equal(rConflict.status, 403, `Live predecessor conflict MUST reject with 403 (got ${JSON.stringify(rConflict)})`);
    assert.equal(rConflict.hdrs["x-ps-rehandshake"] || "", "", `Pass-29 #9: Live stale_predecessor conflict MUST NOT emit X-PS-Rehandshake (got ${JSON.stringify(rConflict.hdrs)})`);
  });

  await t.test("50.6 (#10) Warm worker emits X-PS-Rehandshake on prior-canary retry after final 64th journal step", async () => {
    const backing = new Map();
    const store10 = {
      supportsAbortSignal: true,
      async get(k) { return backing.has(k) ? structuredClone(backing.get(k)) : undefined; },
      async set(k, v) { backing.set(k, structuredClone(v)); },
      async setIfNotExists(k, v) { if (backing.has(k)) return false; backing.set(k, structuredClone(v)); return true; },
    };
    const mwWarm = createProxySnareMiddleware({ mode: "strict", secret: "pass29-warm-exhaust-secret-32by!", protectedPaths: ["/api"], store: store10 });
    const s10 = mwWarm.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    // Seed session at step 63 in both durable store and warm worker cache so step 64 commits the final journal edge
    const snap63 = { ...structuredClone(mwWarm.engine.exportSessionRecord(s10.sessionId)), lastSeq: 63, journalSteps: 63, journalExhausted: false };
    backing.set(`ps:sess:${s10.sessionId}`, snap63);
    mwWarm.engine.importSessionRecord(snap63);

    // Step 64 commits cleanly with 200 OK (dispatched=true) and no rehandshake block on the committing request itself
    const r64 = await runSignedMw(mwWarm, mwWarm.engine, s10, { seq: 64, canary: snap63.canary, nonce: "p29_warm_step64a" });
    assert.equal(r64.dispatched, true, `Step 64 committing request MUST succeed (got ${JSON.stringify(r64)})`);
    assert.equal(r64.nextErr, null);
    assert.ok(r64.hdrs["x-ps-next-canary"], "Step 64 must return rotated canary");

    // Client lost step-64 response and retries with step-63 canary on the SAME warm worker -> 403 WITH X-PS-Rehandshake: 1!
    const rRetry = await runSignedMw(mwWarm, mwWarm.engine, s10, { seq: 64, canary: snap63.canary, nonce: "p29_warm_step64b" });
    assert.equal(rRetry.status, 403, `Prior-canary retry after step 64 MUST reject with 403 (got ${JSON.stringify(rRetry)})`);
    assert.equal(rRetry.dispatched, false);
    assert.equal(rRetry.hdrs["x-ps-rehandshake"], "1", `Pass-29 #10: Warm worker MUST send X-PS-Rehandshake: 1 on prior-canary retry after journal exhaustion (got ${JSON.stringify(rRetry.hdrs)})`);
  });

  await t.test("50.7 (#11) Locally-rejected valid proof uses dedicated burn reserve and returns retryable 503 if reserve saturates", async () => {
    const backing = new Map();
    const gates = [];
    const enteredKeys = [];
    const store11 = {
      supportsAbortSignal: true,
      async get(k) { return backing.has(k) ? structuredClone(backing.get(k)) : undefined; },
      async set(k, v) { backing.set(k, structuredClone(v)); },
      async setIfNotExists(k, v) {
        if (k.startsWith("ps:nonce:")) {
          enteredKeys.push(k);
          let rel;
          const p = new Promise((r) => { rel = r; });
          gates.push(() => { if (backing.has(k)) rel(false); else { backing.set(k, v); rel(true); } });
          return p;
        }
        if (backing.has(k)) return false;
        backing.set(k, structuredClone(v));
        return true;
      },
      async setIfNewer(k, val, _ttl, expectedPrev) {
        const cur = backing.get(k);
        if (!cur || !expectedPrev || cur.lastSeq !== expectedPrev.lastSeq || cur.canary !== expectedPrev.canary) return false;
        backing.set(k, structuredClone(val));
        return true;
      },
    };
    const detections = [];
    const mw11 = createProxySnareMiddleware({
      mode: "strict",
      secret: "pass29-burn-reserve-secret-32by!",
      protectedPaths: ["/api"],
      store: store11,
      maxPendingSharedNonces: 2, // reserve = 1 -> total burn cap = 3
      onDetect: (ev) => detections.push(ev),
    });
    const s11 = mw11.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    backing.set(`ps:sess:${s11.sessionId}`, structuredClone(mw11.engine.exportSessionRecord(s11.sessionId)));

    // 1) Fill both normal slots (pendingSharedNonces.size === 2)
    const pNorm1 = runSignedMw(mw11, mw11.engine, s11, { seq: 1, canary: s11.canary, nonce: "p29_norm_slot_01" });
    const pNorm2 = runSignedMw(mw11, mw11.engine, s11, { seq: 2, canary: s11.canary, nonce: "p29_norm_slot_02" });
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(gates.length, 2, `Expected 2 in-flight normal nonce claims (got ${gates.length})`);

    // 2) Send 1st locally-rejected valid proof (ce=1 in strict mode -> blocked=true & _nonceBurned=true):
    //    MUST enter the dedicated burn reserve slot (#3) instead of failing!
    const pBurn1 = runSignedMw(mw11, mw11.engine, s11, { seq: 3, canary: s11.canary, nonce: "p29_burn_resv_01", ctxStr: "ce=1;cdp=0;ug=0;ga=0;ik=0" });
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(gates.length, 3, `Pass-29 #11: Locally-rejected valid proof MUST use dedicated burn reserve when normal slots are full (got ${gates.length})`);
    assert.ok(enteredKeys.some((k) => k.endsWith(":p29_burn_resv_01")), "Burn reserve request must hit durable store");

    // 3) Now reserve is ALSO full (3/3): 2nd locally-rejected valid proof MUST emit onDetect once and respond with retryable 503 SHARED_NONCE_BURN_SATURATED + Retry-After (NEVER a normal 403)!
    const detBefore = detections.length;
    const rBurnSat = await wait29(
      runSignedMw(mw11, mw11.engine, s11, { seq: 4, canary: s11.canary, nonce: "p29_burn_over_02", ctxStr: "ce=1;cdp=0;ug=0;ga=0;ik=0" }),
      1000,
      "Pass-29 #11: Saturated burn request hung"
    );
    assert.equal(rBurnSat.status, 503, `Pass-29 #11 / Pass-32 #9: Saturated burn MUST send retryable 503 (got status=${rBurnSat.status})`);
    assert.equal(rBurnSat.hdrs["retry-after"], "1");
    assert.equal(JSON.parse(rBurnSat.body).error, "SHARED_NONCE_BURN_SATURATED");
    assert.equal(rBurnSat.nextErr, null);
    assert.equal(rBurnSat.dispatched, false);
    assert.equal(detections.length - detBefore, 1, `Pass-29 #11: Saturated burn MUST emit onDetect exactly once (got ${detections.length - detBefore})`);

    // Release all gated claims and confirm pBurn1 completes its durable burn + 403 cleanly
    while (gates.length) gates.shift()();
    const [, , rBurn1] = await Promise.all([pNorm1, pNorm2, pBurn1]);
    assert.equal(rBurn1.status, 403, `Burn-reserve request must finish with 403 once durable burn confirms (got ${JSON.stringify(rBurn1)})`);
    assert.equal(backing.get(`ps:nonce:${s11.sessionId}:p29_burn_resv_01`), 1, "Burn-reserve nonce must be durably persisted in shared store");
  });
});

test("51. Pass-30 audit regressions (bounded head maintenance slot release, request-side & reclamation journal deadlines, bounded pending nonce claims with unknown outcome retention, get/set-only timed-out write fencing, warm-worker journal exhaustion enforcement, empty onclick initial scan, setAttributeNS null-namespace verification, XHR completion byte counts, streaming non-retried final 403, XHR abort during /boot releases reqChain and cancels stalled initPromise)", async (t) => {
  const wait30 = (p, ms, msg) => new Promise((res, rej) => {
    const tmr = setTimeout(() => rej(new Error(msg)), ms);
    p.then((v) => { clearTimeout(tmr); res(v); }, (e) => { clearTimeout(tmr); rej(e); });
  });

  const makeSignedReq30 = (eng, sess, { seq, canary, nonce, path = "/api/p30", method = "POST", body = "{}", ctxStr = "ce=0;cdp=0;ug=1;ga=10;ik=0" }) => {
    const ts = Date.now();
    const bodyBuf = Buffer.from(body, "utf8");
    const bodyHash = crypto.createHash("sha256").update(bodyBuf).digest("hex");
    const canonical = `PS2|${method}|${path}|${bodyHash}|${seq}|${ts}|${nonce}|${canary}|${ctxStr}`;
    const proof = crypto.createHmac("sha256", Buffer.from(sess.keyB64, "base64")).update(canonical).digest("hex");
    return {
      method,
      url: path,
      headers: {
        "user-agent": CHROME_UA,
        "content-type": "application/json",
        "accept-language": "en-US,en;q=0.9",
        "sec-fetch-site": "same-origin",
        "sec-fetch-mode": "cors",
        "sec-fetch-dest": "empty",
        origin: "https://app.example",
        "x-ps-session": sess.sessionId,
        "x-ps-seq": String(seq),
        "x-ps-ts": String(ts),
        "x-ps-nonce": nonce,
        "x-ps-canary": canary,
        "x-ps-ctx": ctxStr,
        "x-ps-proof": proof,
      },
      rawBody: bodyBuf,
      socket: { remoteAddress: "127.0.0.1" },
    };
  };

  const runMw30 = async (mw, req, { passNext = true } = {}) => {
    let status = 0;
    const hdrs = Object.create(null);
    let body = "";
    let dispatched = false;
    let dispatchCount = 0;
    let nextErr = null;
    const res = {
      statusCode: 0,
      setHeader(k, v) { hdrs[String(k).toLowerCase()] = String(v); },
      getHeader(k) { return hdrs[String(k).toLowerCase()]; },
      writeHead(code, h = {}) { status = code; this.statusCode = code; for (const [k, v] of Object.entries(h)) hdrs[k.toLowerCase()] = String(v); },
      end(chunk) { if (chunk) body += String(chunk); },
    };
    const nextFn = passNext
      ? (err) => {
          if (err) {
            nextErr = err;
          } else {
            dispatched = true;
            dispatchCount += 1;
          }
        }
      : undefined;
    try {
      await Promise.resolve(mw(req, res, nextFn));
    } catch (err) {
      nextErr = err;
    }
    return { status, hdrs, body, dispatched, dispatchCount, nextErr };
  };

  await t.test("51.1 (#4 & #6) Bounded head maintenance releases stalled slots and request/reclamation journal walks enforce deadlines fail-closed", async () => {
    const backing = new Map();
    let stallEdgeKey = null;
    let stallEdgeReadCount = 0;
    let stallHeadSet = false;
    let releaseStalledHeadSet = null;
    let markStalledHeadEntered = null;
    const stalledHeadEntered = new Promise((r) => { markStalledHeadEntered = r; });
    const store = {
      supportsAbortSignal: true,
      async get(k) {
        if (stallEdgeKey && k === stallEdgeKey) {
          stallEdgeReadCount += 1;
          return new Promise(() => {});
        }
        return backing.has(k) ? structuredClone(backing.get(k)) : null;
      },
      async set(k, v) {
        if (stallHeadSet && k.startsWith("ps:sess:") && !k.includes(":next:")) {
          return new Promise((r) => {
            releaseStalledHeadSet = () => { backing.set(k, structuredClone(v)); r(); };
            if (markStalledHeadEntered) {
              const notify = markStalledHeadEntered;
              markStalledHeadEntered = null;
              notify();
            }
          });
        }
        backing.set(k, structuredClone(v));
      },
      async setIfNotExists(k, v) {
        if (backing.has(k)) return false;
        backing.set(k, structuredClone(v));
        return true;
      },
    };
    const mw = createProxySnareMiddleware({
      mode: "strict",
      secret: "pass30-deadlines-secret-32bytes!",
      protectedPaths: ["/api"],
      store,
      storeTimeoutMs: 40,
      maxSessions: 1,
      handshakePowBits: 0,
      requireGuardIntegrity: false,
    });
    const s1 = mw.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    const rec1 = mw.engine.exportSessionRecord(s1.sessionId);
    backing.set(`ps:sess:${s1.sessionId}`, structuredClone(rec1));

    // (a) Stall head checkpoint write; request commits via edge journal, maintenance times out and releases slot,
    //     then a later lookup schedules repair once the store recovers!
    stallHeadSet = true;
    const r1 = await wait30(
      runMw30(mw, makeSignedReq30(mw.engine, rec1, { seq: 1, canary: s1.canary, nonce: "p30_maint_n00001" })),
      1000,
      "Pass-30 #4: Edge commit stalled on head maintenance"
    );
    assert.equal(r1.dispatched, true, `Expected edge commit success (got ${JSON.stringify(r1)})`);
    const nextCanary1 = r1.hdrs["x-ps-next-canary"];
    assert.ok(nextCanary1);
    // Require the seq=1 checkpoint write to enter its stalled gate before releasing after seq=2!
    await wait30(stalledHeadEntered, 1000, "Pass-31 #4: Stalled seq=1 checkpoint write never entered gate");
    assert.equal(typeof releaseStalledHeadSet, "function");
    // Wait for background head-maintenance timeout (40ms) to release the stalled slot
    await new Promise((r) => setTimeout(r, 70));
    stallHeadSet = false;
    // Later lookup walks the uncheckpointed edge and schedules repair, checkpointing the head to seq=2!
    const r2 = await wait30(
      runMw30(mw, makeSignedReq30(mw.engine, rec1, { seq: 2, canary: nextCanary1, nonce: "p30_maint_n00002" })),
      1000,
      "Pass-30 #4: Follow-up request after recovery stalled"
    );
    assert.equal(r2.dispatched, true);
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(backing.get(`ps:sess:${s1.sessionId}`).lastSeq, 2, "Pass-30 #4: Recovered head maintenance must checkpoint head to latest seq=2");
    // Now release the earlier timed-out seq=1 write -> reconciliation MUST repair the head back to seq=2!
    releaseStalledHeadSet();
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(backing.get(`ps:sess:${s1.sessionId}`).lastSeq, 2, "Pass-30 #4: Late timed-out checkpoint write MUST NOT leave head behind seq=2");

    // (b) Request-side journal read deadline: stalled edge get fails closed with SESSION_STORE_TIMEOUT instead of hanging!
    const curHead = backing.get(`ps:sess:${s1.sessionId}`);
    stallEdgeKey = `ps:sess:${s1.sessionId}:next:${curHead.lastSeq}:${curHead.canary}`;
    const rStallLookup = await wait30(
      runMw30(mw, makeSignedReq30(mw.engine, rec1, { seq: 3, canary: curHead.canary, nonce: "p30_lookup_n0003" })),
      1000,
      "Pass-30 #6: Request-side journal lookup hung without deadline"
    );
    assert.equal(rStallLookup.dispatched, false);
    assert.equal(rStallLookup.status, 503);
    assert.equal(rStallLookup.hdrs["retry-after"], "1");
    assert.equal(JSON.parse(rStallLookup.body).error, "SESSION_STORE_TIMEOUT");
    assert.equal(rStallLookup.nextErr, null);

    // (c) Handshake reclamation at capacity (maxSessions: 1) bounds journal walk with deadline and stays fail-closed (503, does NOT reclaim live session)!
    const ecdh = crypto.createECDH("prime256v1");
    ecdh.generateKeys();
    const bootChal = mw.engine.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
    const hsBody = JSON.stringify({ clientPubB64: ecdh.getPublicKey().toString("base64"), bootToken: bootChal.bootToken, powNonce: "0" });
    const hsReq = {
      method: "POST",
      url: "/__proxysnare/handshake",
      headers: {
        host: "app.example",
        "user-agent": CHROME_UA,
        "content-type": "application/json",
        "accept-language": "en-US,en;q=0.9",
        "sec-fetch-site": "same-origin",
        "sec-fetch-mode": "cors",
        "sec-fetch-dest": "empty",
        origin: "https://app.example",
      },
      rawBody: Buffer.from(hsBody, "utf8"),
      socket: { remoteAddress: "127.0.0.1" },
    };
    stallEdgeReadCount = 0;
    const rReclaim = await wait30(runMw30(mw, hsReq), 1000, "Pass-30 #6: Handshake reclamation hung on stalled journal edge");
    assert.ok(stallEdgeReadCount >= 1, `Pass-33 #4: Handshake reclamation MUST reach and read stallEdgeKey (reads=${stallEdgeReadCount})`);
    assert.equal(rReclaim.status, 503, `Pass-30 #6: Timed-out reclamation MUST fail closed with 503 SESSION_CAPACITY_EXCEEDED (got ${rReclaim.status}: ${rReclaim.body})`);
    assert.equal(JSON.parse(rReclaim.body).error, "SESSION_CAPACITY_EXCEEDED", `Pass-33 #4: Expected exact SESSION_CAPACITY_EXCEEDED error (got ${rReclaim.body})`);
    assert.ok(mw.engine.exportSessionRecord(s1.sessionId), "Pass-30 #6: Timed-out reclamation MUST NOT evict/reclaim live session");
    stallEdgeKey = null;
  });

  await t.test("51.2 (#7 & Pass-31 #8) Timed-out shared nonce claim holds adapter concurrency slot until settlement, releases once settled, and retains unknown outcome on replay", async () => {
    const backing = new Map();
    let stallKey = null;
    let releaseStalledNonce = null;
    let setIfNotExistsCalls = 0;
    const store = {
      reset() { return false; },
      async get(k) { return backing.has(k) ? structuredClone(backing.get(k)) : null; },
      async set(k, v) { backing.set(k, structuredClone(v)); },
      async setIfNotExists(k, v) {
        setIfNotExistsCalls += 1;
        if (stallKey && k === stallKey) {
          return new Promise((r) => { releaseStalledNonce = (ok = false) => { if (ok) backing.set(k, structuredClone(v)); r(ok); }; });
        }
        if (backing.has(k)) return false;
        backing.set(k, structuredClone(v));
        return true;
      },
      async compareAndSet(k, expected, nextVal) {
        const cur = backing.has(k) ? backing.get(k) : null;
        if (expected === null ? cur !== null : (!cur || cur.canary !== expected.canary || cur.lastSeq !== expected.lastSeq)) return false;
        backing.set(k, structuredClone(nextVal));
        return true;
      },
    };
    const mw = createProxySnareMiddleware({
      mode: "strict",
      secret: "pass30-nonce-tmo-secret-32bytes!",
      protectedPaths: ["/api"],
      store,
      storeTimeoutMs: 40,
      maxPendingSharedNonces: 1,
    });
    const s = mw.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    const rec = mw.engine.exportSessionRecord(s.sessionId);
    backing.set(`ps:sess:${s.sessionId}`, structuredClone(rec));

    // 1) Stall nonce claim -> times out with 503 SHARED_NONCE_CLAIM_TIMEOUT while underlying adapter op is STILL in flight!
    stallKey = `ps:nonce:${s.sessionId}:p30_stalled_n001`;
    const rTmo = await wait30(
      runMw30(mw, makeSignedReq30(mw.engine, rec, { seq: 1, canary: s.canary, nonce: "p30_stalled_n001" })),
      1000,
      "Pass-30 #7: Stalled nonce claim hung forever"
    );
    assert.equal(rTmo.dispatched, false);
    assert.equal(rTmo.status, 503);
    assert.equal(rTmo.hdrs["retry-after"], "1");
    assert.equal(JSON.parse(rTmo.body).error, "SHARED_NONCE_CLAIM_TIMEOUT");
    assert.equal(rTmo.nextErr, null);
    assert.equal(typeof releaseStalledNonce, "function");

    // 2) While stalled adapter op has NOT settled yet, maxPendingSharedNonces=1 MUST stay occupied (retryable 503, no unbounded extra adapter writes)!
    const callsBeforeSat = setIfNotExistsCalls;
    const rSat = await wait30(
      runMw30(mw, makeSignedReq30(mw.engine, rec, { seq: 1, canary: s.canary, nonce: "p30_sat_n000002" })),
      1000,
      "Pass-31 #8: Saturated request hung"
    );
    assert.equal(rSat.dispatched, false);
    assert.equal(rSat.status, 503, `Pass-32 #7: Saturated fresh request MUST return retryable 503 (got ${JSON.stringify(rSat)})`);
    assert.equal(rSat.hdrs["retry-after"], "1");
    assert.equal(JSON.parse(rSat.body).error, "SHARED_NONCE_STORE_SATURATED");
    assert.equal(setIfNotExistsCalls, callsBeforeSat, "Pass-31 #8: Adapter MUST NOT receive new writes beyond maxPendingSharedNonces while timed-out op is still active");

    // 2b) Pass-32 #2: Same-nonce replay WHILE original stalled promise is STILL pending MUST NOT dispatch OR start another adapter write!
    const rPendingReplay = await wait30(
      runMw30(mw, makeSignedReq30(mw.engine, rec, { seq: 1, canary: s.canary, nonce: "p30_stalled_n001" })),
      1000,
      "Pass-32 #2: Same-nonce replay while original promise pending hung"
    );
    assert.equal(rPendingReplay.dispatched, false, "Pass-32 #2: Same-nonce replay while original adapter promise is pending MUST NOT dispatch");
    assert.equal(rPendingReplay.status, 503, `Pass-32 #2: Same-nonce replay awaiting stalled in-flight claim MUST fail closed (got ${JSON.stringify(rPendingReplay)})`);
    assert.equal(setIfNotExistsCalls, callsBeforeSat, "Pass-32 #2: Same-nonce replay while original promise is still pending MUST NOT start another adapter write");

    // 3) Underlying adapter op settles -> slot frees immediately -> next fresh request succeeds!
    stallKey = null;
    releaseStalledNonce(true);
    await new Promise((r) => setTimeout(r, 15));
    const rNext = await wait30(
      runMw30(mw, makeSignedReq30(mw.engine, rec, { seq: 1, canary: s.canary, nonce: "p30_fresh_n00002" })),
      1000,
      "Pass-30 #7: Follow-up request failed after settled op released slot"
    );
    assert.equal(rNext.dispatched, true, `Pass-30 #7: Follow-up request MUST succeed after underlying op settles and releases slot (got ${JSON.stringify(rNext)})`);

    // 4) Confirmed-claim control: Replaying the now-confirmed nonce MUST fail closed with 403!
    const rReplay = await wait30(
      runMw30(mw, makeSignedReq30(mw.engine, rec, { seq: 2, canary: rNext.hdrs["x-ps-next-canary"], nonce: "p30_stalled_n001" })),
      1000,
      "Pass-30 #7: Replay check stalled"
    );
    assert.equal(rReplay.dispatched, false);
    assert.equal(rReplay.status, 403, `Pass-30 #7: Replaying timed-out nonce MUST fail closed with 403 (got ${rReplay.status})`);
  });

  await t.test("51.3 (#8) Get/set-only singleWorkerStore fences later writes until a timed-out write definitively settles", async () => {
    const backing = new Map();
    let stallFirstSet = true;
    let releaseFirstSet = null;
    let setCalls = 0;
    const store = {
      supportsAbortSignal: true,
      async get(k) { return backing.has(k) ? structuredClone(backing.get(k)) : null; },
      async set(k, v) {
        if (k.startsWith("ps:sess:")) {
          setCalls += 1;
          if (stallFirstSet && setCalls === 1) {
            return new Promise((r) => {
              releaseFirstSet = () => { backing.set(k, structuredClone(v)); r(); };
            });
          }
        }
        backing.set(k, structuredClone(v));
      },
    };
    const mw = createProxySnareMiddleware({
      mode: "strict",
      secret: "pass30-fence-secret-32bytes!!!!!",
      protectedPaths: ["/api"],
      store,
      singleWorkerStore: true,
      storeTimeoutMs: 40,
    });
    const s = mw.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    const rec = mw.engine.exportSessionRecord(s.sessionId);
    backing.set(`ps:sess:${s.sessionId}`, structuredClone(rec));

    // Request A's unconditional set() stalls and times out cleanly
    const rA = await wait30(
      runMw30(mw, makeSignedReq30(mw.engine, rec, { seq: 1, canary: s.canary, nonce: "p30_fence_n00001" })),
      1000,
      "Pass-30 #8: Request A hung"
    );
    assert.equal(rA.dispatched, false);
    assert.equal(rA.status, 503);
    assert.equal(rA.hdrs["retry-after"], "1");
    assert.equal(JSON.parse(rA.body).error, "SESSION_COMMIT_WRITE_TIMEOUT");
    assert.equal(rA.nextErr, null);
    assert.equal(setCalls, 1);

    // Request B arrives while A's write is STILL unsettled -> MUST stay fenced (503 SESSION_COMMIT_WRITE_FENCED) and NOT call set()!
    const rB = await wait30(
      runMw30(mw, makeSignedReq30(mw.engine, rec, { seq: 1, canary: s.canary, nonce: "p30_fence_n00002" })),
      1000,
      "Pass-30 #8: Request B hung instead of failing fenced"
    );
    assert.equal(rB.dispatched, false);
    assert.equal(rB.status, 503);
    assert.equal(rB.hdrs["retry-after"], "1");
    assert.equal(JSON.parse(rB.body).error, "SESSION_COMMIT_WRITE_FENCED", `Expected SESSION_COMMIT_WRITE_FENCED (got ${rB.body})`);
    assert.equal(rB.nextErr, null);
    assert.equal(setCalls, 1, "Pass-30 #8: Fenced Request B MUST NOT issue a racing unconditional set() while Request A's write is unsettled");

    // Now Request A's write finally settles -> store holds A's seq=1 record -> Request C using A's durable canary succeeds cleanly!
    releaseFirstSet();
    await new Promise((r) => setTimeout(r, 20));
    const settledA = backing.get(`ps:sess:${s.sessionId}`);
    assert.equal(settledA.lastSeq, 1);
    const rC = await wait30(
      runMw30(mw, makeSignedReq30(mw.engine, rec, { seq: 2, canary: settledA.canary, nonce: "p30_fence_n00003" })),
      1000,
      "Pass-30 #8: Request C after fence release hung"
    );
    assert.equal(rC.dispatched, true, `Pass-30 #8: Request C MUST succeed once Request A's write settles (got ${JSON.stringify(rC)})`);
    assert.equal(backing.get(`ps:sess:${s.sessionId}`).lastSeq, 2);
  });

  await t.test("51.4 (#9) Warm worker enforces journal exhaustion even without a detector transition, while monitor stays non-blocking and 64th step keeps its ack", async () => {
    const backing = new Map();
    const store = {
      supportsAbortSignal: true,
      async get(k) { return backing.has(k) ? structuredClone(backing.get(k)) : null; },
      async set(k, v) { backing.set(k, structuredClone(v)); },
      async setIfNotExists(k, v) { if (backing.has(k)) return false; backing.set(k, structuredClone(v)); return true; },
    };
    const mwWarm = createProxySnareMiddleware({
      mode: "strict",
      threshold: 10,
      secret: "pass30-warm-exhaust-secret-32by!",
      protectedPaths: ["/api"],
      store,
    });
    const s = mwWarm.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
    const rec = mwWarm.engine.exportSessionRecord(s.sessionId);
    // Advance durable head to step 63 (one step below limit)
    const step63 = { ...rec, lastSeq: 63, canary: "c".repeat(32), journalSteps: 63 };
    backing.set(`ps:sess:${s.sessionId}`, structuredClone(step63));
    mwWarm.engine.importSessionRecord(structuredClone(step63));

    // 64th transition itself: MUST succeed, preserve X-PS-Next-Canary & X-PS-Canary-Ack, AND emit X-PS-Rehandshake: 1!
    const r64 = await runMw30(mwWarm, makeSignedReq30(mwWarm.engine, rec, { seq: 64, canary: step63.canary, nonce: "p30_exh_n0000064" }));
    assert.equal(r64.dispatched, true, `64th step must succeed (got ${JSON.stringify(r64)})`);
    assert.ok(r64.hdrs["x-ps-next-canary"], "64th step must preserve next canary");
    assert.equal(r64.hdrs["x-ps-canary-ack"], `${s.sessionId.slice(0, 8)}:64`, "64th step must preserve canary ack");
    assert.equal(r64.hdrs["x-ps-rehandshake"], "1", "64th step must recommend rehandshake");

    // 65th request on the SAME warm worker with an OLD canary (score 8 < threshold 10 -> no detector transition proposed!):
    // MUST STILL BLOCK (403) with X-PS-Rehandshake: 1!
    const r65OldCanary = await runMw30(mwWarm, makeSignedReq30(mwWarm.engine, rec, { seq: 65, canary: step63.canary, nonce: "p30_exh_n0000065" }));
    assert.equal(r65OldCanary.dispatched, false, `Pass-30 #9: Warm worker MUST block exhausted session even without detector transition (got ${JSON.stringify(r65OldCanary)})`);
    assert.equal(r65OldCanary.status, 403);
    assert.equal(r65OldCanary.hdrs["x-ps-rehandshake"], "1");

    // Monitor mode on exhausted session MUST stay non-blocking while recommending re-handshake
    const mwMon = createProxySnareMiddleware({
      mode: "monitor",
      threshold: 10,
      secret: "pass30-warm-exhaust-secret-32by!",
      protectedPaths: ["/api"],
      store,
    });
    const rMon = await runMw30(mwMon, makeSignedReq30(mwMon.engine, rec, { seq: 66, canary: r64.hdrs["x-ps-next-canary"], nonce: "p30_exh_n0000066" }));
    assert.equal(rMon.dispatched, true, "Pass-30 #9: Monitor mode must remain non-blocking on exhausted session");
    assert.equal(rMon.hdrs["x-ps-rehandshake"], "1");
  });

  const makeBrowserVm30 = ({ initBtnAttrs = { onclick: "runApp()" }, bootMode = "ok", xhrMode = "ok", verifyApiProof = false } = {}) => {
    const eng = createProxySnareEngine({ mode: "strict", secret: "pass30-vm-guard-secret-32bytes!!", protectedPaths: ["/api"], handshakePowBits: 0, requireBootToken: true });
    const src = buildBrowserGuardScript({
      mode: "strict", protectedRules: ["/api"], basePath: "/__proxysnare",
      serverVerifyPubB64: eng.serverVerifyPubB64, allowDevTools: true, blockCdpActive: false, blockConsoleEval: true, requireGuardIntegrity: false, requireBootToken: true,
    });
    const seenCtx = new Map();
    const issuedSessions = [];
    const verifiedApiCalls = [];
    const innerXhrs = [];
    let bootCalls = 0;
    let bootAborted = false;
    const ctx = vm.createContext({
      window: null, self: null, globalThis: null,
      console: { log() {}, warn() {}, error() {}, debug() {} },
      setTimeout, clearTimeout, queueMicrotask,
      URL, URLSearchParams, TextEncoder, TextDecoder, Headers, Request, Response, DOMException, AbortController,
      crypto: crypto.webcrypto,
      SubtleCrypto: Object.getPrototypeOf(crypto.webcrypto.subtle).constructor,
      CryptoKey: globalThis.CryptoKey,
      location: { origin: "https://app.example", href: "https://app.example/home", pathname: "/home", protocol: "https:" },
      navigator: { userAgent: CHROME_UA, webdriver: false },
      performance: {
        now: () => 1000,
        getEntriesByType: (tp) => (tp === "navigation"
          ? [{ loadEventStart: 50, loadEventEnd: 80 }]
          : tp === "resource"
            ? [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 120 }]
            : []),
      },
      __innerXhrs: innerXhrs,
      __initBtnAttrs: initBtnAttrs,
      __xhrMode30: xhrMode,
    });
    ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
    const bootJs = `
      const _nr = new Set();
      globalThis._nr = _nr;
      const origTs = Function.prototype.toString;
      const domOk = new Set(["Event","ProgressEvent","EventTarget","Node","Document","Element","HTMLElement","HTMLIFrameElement","MutationObserver","MutationRecord","PerformanceObserver","XMLHttpRequest","AbortController","fetch","observe","takeRecords","disconnect","appendChild","insertBefore","removeChild","getAttribute","setAttribute","setAttributeNS","getAttributeNames","getElementsByTagName","querySelector","querySelectorAll","createElement","contains","remove","addEventListener","removeEventListener","dispatchEvent","open","send","abort","setRequestHeader","overrideMimeType","getResponseHeader","getAllResponseHeaders","get attributes","get children","get childElementCount","get readyState","get status","get contentWindow","get documentElement","get origin","get pathname","get stack","get headers","get redirected","get url","get type","get target","get addedNodes","get removedNodes","get attributeName","get oldValue","now","getEntriesByType","debug","encode","decode","toString","TextEncoder","TextDecoder","Headers","Request","Response","URL","URLSearchParams","set","get","has","delete","append","clone","json","text","arrayBuffer","generateKey","exportKey","importKey","deriveBits","deriveKey","verify","sign","digest","getRandomValues","setTimeout","clearTimeout"]);
      Function.prototype.toString = function toString() {
        if (typeof this === "function" && (_nr.has(this) || domOk.has(this.name))) return "function " + (this.name || "") + "() { [native code] }";
        return origTs.call(this);
      };
      const _mos = [];
      globalThis._mos30 = _mos;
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
      class MutationRecord {
        constructor(init) { this._i = init; }
        get type() { return this._i.type; }
        get target() { return this._i.target; }
        get addedNodes() { return this._i.addedNodes; }
        get removedNodes() { return this._i.removedNodes; }
        get attributeName() { return this._i.attributeName; }
        get oldValue() { return this._i.oldValue; }
      }
      class MutationObserver {
        constructor(cb) { this._cb = cb; this._q = []; this._on = false; _mos.push(this); }
        observe() { this._on = true; }
        takeRecords() { const q = this._q.slice(); this._q.length = 0; return q; }
        disconnect() { this._on = false; }
      }
      const emitMo = (rec) => { for (const m of _mos) if (m._on) m._q.push(new MutationRecord(rec)); };
      class PerformanceObserver { constructor() {} observe() {} takeRecords() { return []; } disconnect() {} }
      class Node extends EventTarget {
        constructor() { super(); this.nodeType = 1; this.children = []; this.parentNode = null; }
        appendChild(c) { c.parentNode = this; this.children.push(c); emitMo({ type: "childList", target: this, addedNodes: [c], removedNodes: [], attributeName: null, oldValue: null }); return c; }
        insertBefore(c) { return this.appendChild(c); }
        removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) this.children.splice(i, 1); c.parentNode = null; return c; }
        contains(n) { let cur = n; while (cur) { if (cur === this) return true; cur = cur.parentNode; } return false; }
      }
      class Element extends Node {
        constructor(tag, attrs = {}) { super(); this.tagName = String(tag).toUpperCase(); this.nodeName = this.tagName; this._a = { ...attrs }; }
        get attributes() { return Object.entries(this._a).map(([name, value]) => ({ name, value })); }
        get childElementCount() { return this.children.length; }
        getAttribute(k) { return Object.prototype.hasOwnProperty.call(this._a, k) ? this._a[k] : null; }
        setAttribute(k, v) {
          const prev = Object.prototype.hasOwnProperty.call(this._a, k) ? this._a[k] : null;
          this._a[k] = String(v);
          emitMo({ type: "attributes", target: this, addedNodes: [], removedNodes: [], attributeName: String(k), oldValue: prev });
        }
        setAttributeNS(ns, k, v) {
          const prev = Object.prototype.hasOwnProperty.call(this._a, k) ? this._a[k] : null;
          this._a[k] = String(v);
          emitMo({ type: "attributes", target: this, addedNodes: [], removedNodes: [], attributeName: String(k), oldValue: prev });
        }
        getAttributeNames() { return Object.keys(this._a); }
        getElementsByTagName() { return []; }
        querySelector() { return null; }
        querySelectorAll() { return []; }
        remove() { if (this.parentNode) this.parentNode.removeChild(this); }
      }
      class HTMLElement extends Element {}
      class HTMLIFrameElement extends HTMLElement { constructor() { super("IFRAME"); } get contentWindow() { return globalThis.__ifr30; } }
      class Document extends Node {
        constructor() {
          super(); this.nodeType = 9; this.readyState = "complete"; this.baseURI = "https://app.example/home";
          this.location = globalThis.location;
          this.documentElement = new Element("HTML"); this.documentElement.parentNode = this;
          this.head = new Element("HEAD"); this.body = new Element("BODY");
          this.documentElement.children.push(this.head, this.body);
          this.head.parentNode = this.documentElement; this.body.parentNode = this.documentElement;
          this._initBtn = new Element("BUTTON", globalThis.__initBtnAttrs || {});
          this.body.children.push(this._initBtn); this._initBtn.parentNode = this.body;
        }
        createElement(t) { return String(t).toLowerCase() === "iframe" ? new HTMLIFrameElement() : new Element(t); }
        querySelector(sel) { return sel.includes("[onclick]") && Object.prototype.hasOwnProperty.call(this._initBtn._a, "onclick") ? this._initBtn : null; }
        querySelectorAll(sel) {
          const out = [];
          const walk = (n) => { if (n.nodeType === 1) out.push(n); for (const c of n.children || []) walk(c); };
          walk(this.documentElement);
          if (sel === "*") return out;
          if (sel.includes("[onclick]")) return out.filter((e) => Object.prototype.hasOwnProperty.call(e._a, "onclick"));
          return [];
        }
        get scripts() { return [{ src: "https://app.example/app.js", getAttribute: (k) => (k === "src" ? "https://app.example/app.js" : null) }]; }
      }
      class XMLHttpRequest extends EventTarget {
        constructor() { super(); this._rs = 0; this._st = 0; this.statusText = ""; this.responseType = ""; this.response = ""; this.responseText = ""; this.responseURL = ""; this.timeout = 0; this.withCredentials = false; this.upload = new EventTarget(); this._rh = {}; globalThis.__innerXhrs.push(this); }
        get readyState() { return this._rs; }
        get status() { return this._st; }
        open(m, u) { this._m = m; this._u = u; this.responseURL = u; this._rs = 1; this.dispatchEvent(new Event("readystatechange")); }
        setRequestHeader() {}
        abort() { this._aborted = true; if (this._rs !== 1) this._rs = 0; }
        getResponseHeader(k) { return this._rh[String(k).toLowerCase()] || null; }
        getAllResponseHeaders() { return Object.entries(this._rh).map(([k, v]) => k + ": " + v).join("\\r\\n"); }
        send() {
          const mode = globalThis.__xhrMode30;
          if (mode === "counters-100") {
            queueMicrotask(() => {
              this._st = 200; this.statusText = "OK"; this._rh = { "content-type": "text/plain", "x-ps-next-canary": "b".repeat(32) };
              this._rs = 2; this.dispatchEvent(new Event("readystatechange"));
              this.response = this.responseText = "x".repeat(100);
              this._rs = 3; this.dispatchEvent(new Event("readystatechange"));
              this.dispatchEvent(new ProgressEvent("progress", { loaded: 100, total: 100, lengthComputable: true }));
              this._rs = 4; this.dispatchEvent(new Event("readystatechange"));
              this.dispatchEvent(new ProgressEvent("load", { loaded: 100, total: 100, lengthComputable: true }));
              this.dispatchEvent(new ProgressEvent("loadend", { loaded: 100, total: 100, lengthComputable: true }));
            });
          } else if (mode === "stream-403") {
            queueMicrotask(() => {
              this._st = 403; this.statusText = "Forbidden"; this._rh = { "content-type": "text/plain", "x-app-denied": "yes" };
              this._rs = 2; this.dispatchEvent(new Event("readystatechange"));
              this.response = this.responseText = "chunk1";
              this._rs = 3; this.dispatchEvent(new Event("readystatechange"));
              this.dispatchEvent(new ProgressEvent("progress", { loaded: 6, total: 12, lengthComputable: true }));
              this.response = this.responseText = "chunk1chunk2";
              this._rs = 4; this.dispatchEvent(new Event("readystatechange"));
              this.dispatchEvent(new ProgressEvent("load", { loaded: 12, total: 12, lengthComputable: true }));
              this.dispatchEvent(new ProgressEvent("loadend", { loaded: 12, total: 12, lengthComputable: true }));
            });
          }
        }
      }
      globalThis.Event = Event; globalThis.ProgressEvent = ProgressEvent; globalThis.EventTarget = EventTarget;
      globalThis.Node = Node; globalThis.Document = Document; globalThis.Element = Element; globalThis.HTMLElement = HTMLElement;
      globalThis.HTMLIFrameElement = HTMLIFrameElement; globalThis.MutationObserver = MutationObserver; globalThis.MutationRecord = MutationRecord;
      globalThis.PerformanceObserver = PerformanceObserver; globalThis.XMLHttpRequest = XMLHttpRequest; globalThis.document = new Document();
      globalThis.addEventListener = () => {}; globalThis.removeEventListener = () => {};
    `;
    const ifr30 = vm.runInContext(`(() => { const o = Function.prototype.toString; Function.prototype.toString = function toString() { if (typeof this === "function" && globalThis.__ok(this)) return "function " + (this.name || "") + "() { [native code] }"; return o.call(this); }; return globalThis; })();`, vm.createContext({
      console: ctx.console, TextEncoder, Headers, Response, setTimeout, clearTimeout,
      __ok: (fn) => Boolean(ctx._nr && ctx._nr.has(fn)) || new Set(["Event","ProgressEvent","EventTarget","Node","Document","Element","HTMLElement","HTMLIFrameElement","MutationObserver","MutationRecord","PerformanceObserver","XMLHttpRequest","fetch","observe","takeRecords","disconnect","appendChild","insertBefore","removeChild","getAttribute","setAttribute","setAttributeNS","getAttributeNames","getElementsByTagName","querySelector","querySelectorAll","createElement","contains","remove","addEventListener","removeEventListener","dispatchEvent","open","send","abort","setRequestHeader","overrideMimeType","getResponseHeader","getAllResponseHeaders","get attributes","get children","get childElementCount","get readyState","get status","get contentWindow","get documentElement","get origin","get pathname","get stack","get headers","get redirected","get url","get type","get target","get addedNodes","get removedNodes","get attributeName","get oldValue","now","getEntriesByType","debug","encode","decode","toString","TextEncoder","TextDecoder","Headers","Request","Response","URL","URLSearchParams","set","get","has","delete","append","clone","json","text","arrayBuffer","generateKey","exportKey","importKey","deriveBits","deriveKey","verify","sign","digest","getRandomValues","setTimeout","clearTimeout"]).has(fn.name),
    }));
    ctx.__ifr30 = ifr30;
    vm.runInContext(bootJs, ctx, { filename: "https://app.example/home" });
    ifr30.Event = ctx.Event; ifr30.EventTarget = ctx.EventTarget; ifr30.MutationObserver = ctx.MutationObserver; ifr30.MutationRecord = ctx.MutationRecord; ifr30.PerformanceObserver = ctx.PerformanceObserver;
    ctx.__hostFetch30 = async (input, init) => {
      const u = typeof input === "string" ? input : input.url;
      if (u.endsWith("/__proxysnare/boot")) {
        bootCalls += 1;
        if (bootMode === "hang-first" && bootCalls === 1) {
          return new Promise((_res, rej) => {
            if (init && init.signal) {
              const onAb = () => { bootAborted = true; rej(new DOMException("Aborted", "AbortError")); };
              if (init.signal.aborted) onAb();
              else init.signal.addEventListener("abort", onAb, { once: true });
            }
          });
        }
        return new Response(JSON.stringify(eng.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
      }
      if (u.endsWith("/__proxysnare/handshake")) {
        const p = JSON.parse(String((init && init.body) || "{}"));
        const hsBind = crypto.createHash("sha256").update(`${p.guardHash || ""}|${p.cdpActive ? "1" : "0"}|${p.browserProof?.d || ""}`).digest("hex");
        const sess = eng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: p.clientPubB64, bootToken: p.bootToken, hsBind });
        issuedSessions.push(sess.sessionId);
        return new Response(JSON.stringify(sess), { status: 200, headers: { "content-type": "application/json" } });
      }
      const reqUrlObj = new URL(u, "https://app.example");
      const reqHdrs = new Headers(init && init.headers);
      seenCtx.set(reqUrlObj.pathname, reqHdrs.get("X-PS-Ctx") || "");
      if (verifyApiProof) {
        const hdrMap = {
          host: "app.example",
          origin: "https://app.example",
          "user-agent": CHROME_UA,
          "accept-language": "en-US,en;q=0.9",
          "sec-fetch-site": "same-origin",
          "sec-fetch-mode": "cors",
          "sec-fetch-dest": "empty",
        };
        reqHdrs.forEach((v, k) => { hdrMap[k.toLowerCase()] = v; });
        const rawB = init && init.body ? Buffer.from(init.body instanceof Uint8Array ? init.body : String(init.body)) : Buffer.alloc(0);
        const v = eng.inspectRequest({
          method: String((init && init.method) || "GET").toUpperCase(),
          url: reqUrlObj.pathname + reqUrlObj.search,
          headers: hdrMap,
          body: rawB,
        });
        verifiedApiCalls.push({ pathname: reqUrlObj.pathname, sessionId: reqHdrs.get("x-ps-session"), hasProof: Boolean(reqHdrs.get("x-ps-proof")), verdict: v });
        if (!reqHdrs.get("x-ps-proof") || v.blocked) {
          return new Response(JSON.stringify({ ok: false, error: "INVALID_PROOF", reasons: v.reasons }), { status: 403, headers: { "content-type": "application/json" } });
        }
        return new Response("ok", { status: 200, headers: { "x-ps-next-canary": v.nextCanary || "b".repeat(32) } });
      }
      return new Response("ok", { status: 200, headers: { "x-ps-next-canary": "b".repeat(32) } });
    };
    vm.runInContext(`globalThis.fetch = function fetch(i, o) { return globalThis.__hostFetch30(i, o); }; _nr.add(globalThis.fetch);`, ctx);
    vm.runInContext(src, ctx, { filename: "https://app.example/__proxysnare/guard.js" });
    return { ctx, eng, seenCtx, issuedSessions, verifiedApiCalls, innerXhrs, getBootCalls: () => bootCalls, wasBootAborted: () => bootAborted };
  };

  await t.test("51.5 (#10 & #11) Empty onclick does not enable initial inline exception, and verified setAttributeNS(null, 'onclick', ...) preserves ce=0 while unverified latches ce=1", async () => {
    // (#10) Empty onclick="" MUST NOT attach MutationObserver / enable document-frame exception
    const vmEmpty = makeBrowserVm30({ initBtnAttrs: { onclick: "" } });
    assert.equal(vmEmpty.ctx._mos30.length, 0, "Pass-30 #10: Empty onclick='' MUST NOT set hasInitialInlineScripts or attach MutationObserver");
    await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/empty-onclick", { method: "POST", body: "{}" }); } return onclick(); });`, vmEmpty.ctx, { filename: "https://app.example/home" });
    assert.ok((vmEmpty.seenCtx.get("/api/empty-onclick") || "").includes("ce=1"), `Pass-30 #10: Document-frame fetch without nonempty initial inline code MUST flag ce=1 (got ${vmEmpty.seenCtx.get("/api/empty-onclick")})`);

    // (#11) Verified app script updating onclick via setAttributeNS(null, ...) MUST NOT invalidate document-only provenance!
    const vmNsApp = makeBrowserVm30({ initBtnAttrs: { onclick: "runApp()" } });
    assert.equal(vmNsApp.ctx._mos30.length, 1);
    await vm.runInContext(`Promise.resolve().then(() => { document._initBtn.setAttributeNS(null, "onclick", "updatedApp()"); });`, vmNsApp.ctx, { filename: "https://app.example/app.js" });
    await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/after-app-setns", { method: "POST", body: "{}" }); } return onclick(); });`, vmNsApp.ctx, { filename: "https://app.example/home" });
    assert.ok((vmNsApp.seenCtx.get("/api/after-app-setns") || "").includes("ce=0"), `Pass-30 #11: Verified app setAttributeNS(null, 'onclick', ...) MUST preserve ce=0 (got ${vmNsApp.seenCtx.get("/api/after-app-setns")})`);

    // (#11) Unverified console caller updating onclick via setAttributeNS(null, ...) MUST still latch ce=1!
    const vmNsCon = makeBrowserVm30({ initBtnAttrs: { onclick: "runApp()" } });
    await vm.runInContext(`Promise.resolve().then(() => { document._initBtn.setAttributeNS(null, "onclick", "pwn()"); });`, vmNsCon.ctx, { filename: "<anonymous>" });
    await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/after-con-setns", { method: "POST", body: "{}" }); } return onclick(); });`, vmNsCon.ctx, { filename: "https://app.example/home" });
    assert.ok((vmNsCon.seenCtx.get("/api/after-con-setns") || "").includes("ce=1"), `Pass-30 #11: Unverified setAttributeNS(null, 'onclick', ...) MUST still latch ce=1 (got ${vmNsCon.seenCtx.get("/api/after-con-setns")})`);
  });

  await t.test("51.6 (#12 & #13) Protected XHR preserves native load/loadend byte counts and streams non-retried final 403 responses", async () => {
    // (#12) Byte counters forwarded on synthetic load & loadend
    const vmCnt = makeBrowserVm30({ xhrMode: "counters-100" });
    const x1 = new vmCnt.ctx.XMLHttpRequest();
    let loadEv = null;
    let loadEndEv = null;
    const done1 = new Promise((r) => {
      x1.addEventListener("load", (ev) => { loadEv = { loaded: ev.loaded, total: ev.total, lengthComputable: ev.lengthComputable }; });
      x1.addEventListener("loadend", (ev) => { loadEndEv = { loaded: ev.loaded, total: ev.total, lengthComputable: ev.lengthComputable }; r(); });
    });
    x1.open("GET", "/api/bytes100", true);
    x1.send();
    await wait30(done1, 2000, "Pass-30 #12: XHR counters test stalled");
    assert.deepEqual(loadEv, { loaded: 100, total: 100, lengthComputable: true }, `Pass-30 #12: load event MUST preserve native byte counts (got ${JSON.stringify(loadEv)})`);
    assert.deepEqual(loadEndEv, { loaded: 100, total: 100, lengthComputable: true }, `Pass-30 #12: loadend event MUST preserve native byte counts (got ${JSON.stringify(loadEndEv)})`);

    // (#13) Non-retried final 403 streams readyState 2, readyState 3, and progress before DONE!
    const vm403 = makeBrowserVm30({ xhrMode: "stream-403" });
    const x2 = new vm403.ctx.XMLHttpRequest();
    const trace = [];
    let hdrAtRs2 = null;
    const done2 = new Promise((r) => {
      x2.addEventListener("readystatechange", () => {
        trace.push(`rs:${x2.readyState}`);
        if (x2.readyState === 2) hdrAtRs2 = x2.getResponseHeader("x-app-denied");
      });
      x2.addEventListener("progress", (ev) => trace.push(`prog:${ev.loaded}/${ev.total}`));
      x2.addEventListener("loadend", () => r());
    });
    x2.open("GET", "/api/app-403", true);
    x2.send();
    await wait30(done2, 2000, "Pass-30 #13: Streaming 403 test stalled");
    assert.equal(hdrAtRs2, "yes", "Pass-30 #13: Non-retried 403 MUST expose headers at HEADERS_RECEIVED (rs=2)");
    const iRs2 = trace.indexOf("rs:2");
    const iRs3 = trace.indexOf("rs:3");
    const iProg = trace.indexOf("prog:6/12");
    const iRs4 = trace.indexOf("rs:4");
    assert.ok(
      iRs2 >= 0 && iRs3 > iRs2 && iProg > iRs3 && iRs4 > iProg,
      `Pass-30 #13 / Pass-31 #2: Non-retried 403 MUST stream rs:2 -> rs:3 -> prog:6/12 strictly before rs:4 (got ${JSON.stringify(trace)})`
    );
  });

  await t.test("51.7 (#14 & Pass-32 #1) Aborting protected XHR during stalled /boot releases reqChain and cancels initPromise so subsequent fetch succeeds with valid proof", async () => {
    const vmHang = makeBrowserVm30({ bootMode: "hang-first", verifyApiProof: true });
    // Negative control: unsigned direct call to mock API MUST be rejected with 403
    const unsignedCheck = await vmHang.ctx.__hostFetch30("https://app.example/api/after-xhr-boot-abort", { method: "POST", body: "{}" });
    assert.equal(unsignedCheck.status, 403, "Pass-32 #1: Mock API must reject unsigned requests");

    const x1 = new vmHang.ctx.XMLHttpRequest();
    const evs = [];
    x1.addEventListener("abort", () => evs.push("abort"));
    x1.addEventListener("loadend", () => evs.push("loadend"));
    x1.open("GET", "/api/aborted-during-boot", true);
    x1.send();
    // Wait until /boot #1 has been dispatched and is stalled
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(vmHang.getBootCalls(), 1, "Expected first /boot call to be in flight");

    // Invoke a second protected fetch from a verified app microtask while /boot #1 is stalled,
    // wait until fetch HAS been invoked and confirmed pending behind XHR #1, and THEN abort XHR #1!
    let nextFetchInvoked = false;
    let nextFetchSettled = false;
    vmHang.ctx.__onFetchQueued30 = () => { nextFetchInvoked = true; };
    const nextFetchP = vm.runInContext(
      `Promise.resolve().then(() => { globalThis.__onFetchQueued30(); return window.fetch("/api/after-xhr-boot-abort", { method: "POST", body: "{}" }); })`,
      vmHang.ctx,
      { filename: "https://app.example/app.js" }
    );
    nextFetchP.then(() => { nextFetchSettled = true; }, () => { nextFetchSettled = true; });
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(nextFetchInvoked, true, "Pass-33 #2: Follow-up fetch MUST have been invoked before aborting XHR #1");
    assert.equal(nextFetchSettled, false, "Pass-33 #2: Follow-up fetch MUST be queued and pending while XHR #1 /boot is stalled");
    assert.equal(vmHang.getBootCalls(), 1, "Pass-33 #2: Follow-up fetch MUST wait behind XHR #1 before abort");
    // Now abort XHR #1 while follow-up fetch is already queued behind it!
    x1.abort();
    assert.deepEqual(evs, ["abort", "loadend"]);

    // Subsequent fetch MUST NOT hang — stalled /boot was cancelled, second handshake minted a valid session, and API validated X-PS-Proof!
    const nextResp = await wait30(nextFetchP, 2000, "Pass-30 #14: Subsequent fetch hung on aborted XHR's reqChain/initPromise");
    assert.equal(nextResp.status, 200, "Pass-32 #1: Follow-up fetch MUST pass full X-PS-Proof verification");
    assert.equal(vmHang.wasBootAborted(), true, "Pass-30 #14: Stalled /boot owned by aborted XHR MUST be aborted");
    assert.equal(vmHang.getBootCalls(), 2, "Pass-30 #14: Next request must start a fresh /boot handshake");
    assert.equal(vmHang.issuedSessions.length, 1, "Pass-32 #1: Exactly one session from the second handshake must be issued");
    const lastApi = vmHang.verifiedApiCalls[vmHang.verifiedApiCalls.length - 1];
    assert.equal(lastApi.hasProof, true, "Pass-32 #1: Follow-up fetch MUST include X-PS-Proof");
    assert.equal(lastApi.sessionId, vmHang.issuedSessions[0], "Pass-32 #1: Follow-up fetch MUST be signed under the second handshake's session");
    assert.equal(lastApi.verdict.blocked, false, "Pass-32 #1: Follow-up fetch proof MUST verify cleanly against engine");
  });

  await t.test("51.8 (Pass-31 #5, #6, #7) Second head checkpoint reconciles late writes, direct middleware handler preserves 503 store timeouts, and expired plain-write fences retire", async () => {
    // (#5) Second unconditional head checkpoint write (repair write) stalls, times out, and settles late after seq=3 -> reconciles forward to seq=3!
    {
      const backing = new Map();
      let setCount = 0;
      let releaseSecondSet = null;
      let markSecondEntered = null;
      const secondEntered = new Promise((r) => { markSecondEntered = r; });
      const store5 = {
        supportsAbortSignal: true,
        async get(k) { return backing.has(k) ? structuredClone(backing.get(k)) : null; },
        async set(k, v) {
          if (k.startsWith("ps:sess:") && !k.includes(":next:")) {
            setCount += 1;
            if (setCount === 1) {
              // First head write succeeds, and before resolveLatestStoredSession runs, another worker has already appended edge seq=2!
              backing.set(k, structuredClone(v));
              const edge2 = { ...structuredClone(v), lastSeq: 2, canary: "e".repeat(32), journalSteps: 2 };
              backing.set(`ps:sess:${v.sessionId}:next:1:${v.canary}`, edge2);
              return;
            }
            if (setCount === 2) {
              // Second head write (repair to seq=2) stalls!
              return new Promise((r) => {
                releaseSecondSet = () => { backing.set(k, structuredClone(v)); r(); };
                if (markSecondEntered) { const f = markSecondEntered; markSecondEntered = null; f(); }
              });
            }
          }
          backing.set(k, structuredClone(v));
        },
        async setIfNotExists(k, v) { if (backing.has(k)) return false; backing.set(k, structuredClone(v)); return true; },
      };
      const mw5 = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass31-second-write-reconcile32!",
        protectedPaths: ["/api"],
        store: store5,
        storeTimeoutMs: 40,
      });
      const s5 = mw5.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const rec5 = mw5.engine.exportSessionRecord(s5.sessionId);
      backing.set(`ps:sess:${s5.sessionId}`, structuredClone(rec5));
      const r1 = await wait30(
        runMw30(mw5, makeSignedReq30(mw5.engine, rec5, { seq: 1, canary: s5.canary, nonce: "p31_sec_n000001" })),
        1000,
        "Pass-31 #5: First request stalled"
      );
      assert.equal(r1.dispatched, true);
      await wait30(secondEntered, 1000, "Pass-31 #5: Second checkpoint write never entered gate");
      await new Promise((r) => setTimeout(r, 70)); // let second checkpoint write time out
      // Another worker advances journal edge seq=2 -> seq=3 and checkpoints head to seq=3
      const edge3 = { ...structuredClone(rec5), lastSeq: 3, canary: "f".repeat(32), journalSteps: 3 };
      backing.set(`ps:sess:${s5.sessionId}:next:2:${"e".repeat(32)}`, edge3);
      backing.set(`ps:sess:${s5.sessionId}`, structuredClone(edge3));
      // Now the timed-out second checkpoint write (seq=2) settles late and temporarily overwrites head back to 2 -> late handler MUST reconcile head forward to seq=3!
      releaseSecondSet();
      await new Promise((r) => setTimeout(r, 60));
      assert.equal(backing.get(`ps:sess:${s5.sessionId}`).lastSeq, 3, "Pass-31 #5: Late second checkpoint write MUST reconcile forward to seq=3");
    }

    // (#6) Direct middleware handler without `next` returns 503 (with Retry-After) on store timeout instead of 500 INTERNAL_ERROR!
    {
      const stallStore = {
        supportsAbortSignal: true,
        async get() { return new Promise(() => {}); },
        async set() {},
        async setIfNotExists() { return true; },
      };
      const mw6 = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass31-direct-503-secret-32byte!",
        protectedPaths: ["/api"],
        store: stallStore,
        storeTimeoutMs: 35,
      });
      const s6 = mw6.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const rec6 = mw6.engine.exportSessionRecord(s6.sessionId);
      const rDirect = await wait30(
        runMw30(mw6, makeSignedReq30(mw6.engine, rec6, { seq: 1, canary: s6.canary, nonce: "p31_503_n000001" }), { passNext: false }),
        1000,
        "Pass-31 #6: Direct middleware handler hung on store timeout"
      );
      assert.equal(rDirect.status, 503, `Pass-31 #6: Direct middleware handler MUST return 503 on store timeout (got ${rDirect.status}: ${rDirect.body})`);
      assert.equal(rDirect.hdrs["retry-after"], "1");
      assert.ok(rDirect.body.includes("SESSION_STORE_TIMEOUT"));
    }

    // (#7) Expired plain-write fence retires even if the stalled adapter set() never settles!
    {
      const backing = new Map();
      let setCalls = 0;
      const store7 = {
        supportsAbortSignal: true,
        async get(k) { return backing.has(k) ? structuredClone(backing.get(k)) : null; },
        async set(k, v) {
          if (k.startsWith("ps:sess:")) {
            setCalls += 1;
            if (setCalls === 1) return new Promise(() => {}); // never settles!
          }
          backing.set(k, structuredClone(v));
        },
      };
      const mw7 = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass31-fence-ttl-secret-32bytes!",
        protectedPaths: ["/api"],
        store: store7,
        singleWorkerStore: true,
        storeTimeoutMs: 35,
        sessionTtlMs: 90,
      });
      const s7 = mw7.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const rec7 = mw7.engine.exportSessionRecord(s7.sessionId);
      backing.set(`ps:sess:${s7.sessionId}`, structuredClone(rec7));
      const rA = await wait30(
        runMw30(mw7, makeSignedReq30(mw7.engine, rec7, { seq: 1, canary: s7.canary, nonce: "p31_fexp_n00001" })),
        1000,
        "Pass-31 #7: First request hung"
      );
      assert.equal(rA.status, 503);
      assert.equal(rA.hdrs["retry-after"], "1");
      assert.equal(JSON.parse(rA.body).error, "SESSION_COMMIT_WRITE_TIMEOUT");
      assert.equal(rA.nextErr, null);
      // Wait past sessionTtlMs (90ms) -> expired fence retires cleanly even though first write never settled!
      await new Promise((r) => setTimeout(r, 110));
      // Re-seed a fresh session using the same sid (simulating reuse / post-expiry check) -> must NOT stay fenced!
      const renewed = { ...structuredClone(rec7), exp: Date.now() + 60_000 };
      backing.set(`ps:sess:${s7.sessionId}`, structuredClone(renewed));
      mw7.engine.importSessionRecord(structuredClone(renewed));
      const rAfterExp = await wait30(
        runMw30(mw7, makeSignedReq30(mw7.engine, renewed, { seq: 1, canary: renewed.canary, nonce: "p31_fexp_n00002" })),
        1000,
        "Pass-31 #7: Post-expiry request hung"
      );
      assert.equal(rAfterExp.dispatched, true, `Pass-31 #7: Expired fence MUST retire so post-expiry traffic is not wedged (got ${JSON.stringify(rAfterExp)})`);
    }
  });
});

test("52. Pass-32 audit regressions (open shadow-root inline handler discovery, falsy abort reasons & redirect-retry abort propagation, single XHR loadstart across retries, VeilBreak proof polling stops on last-caller abort, nonce-claim capacity recovery via cancellation/reset + 503 saturation, observed expired-deadline store rejections, Express 503 retryable JSON response, bounded boot-token claim deadline)", async (t) => {
  const wait32 = (p, ms, label) => new Promise((resolve, reject) => {
    const tId = setTimeout(() => reject(new Error(label)), ms);
    Promise.resolve(p).then((v) => { clearTimeout(tId); resolve(v); }, (e) => { clearTimeout(tId); reject(e); });
  });
  const makeSignedReq32 = (eng, rec, { seq, canary, nonce, path = "/api/p32", method = "POST", body = "{}" }) => {
    const ts = Date.now();
    const ctxStr = "ce=0;cdp=0;ug=1;ga=10;ik=0";
    const bodyBuf = Buffer.from(body, "utf8");
    const bodyHash = crypto.createHash("sha256").update(bodyBuf).digest("hex");
    const canonical = `PS2|${method}|${path}|${bodyHash}|${seq}|${ts}|${nonce}|${canary}|${ctxStr}`;
    const proof = crypto.createHmac("sha256", Buffer.from(rec.keyB64, "base64")).update(canonical).digest("hex");
    return {
      method,
      url: path,
      headers: {
        host: "app.example",
        origin: "https://app.example",
        "user-agent": CHROME_UA,
        "accept-language": "en-US,en;q=0.9",
        "sec-fetch-site": "same-origin",
        "sec-fetch-mode": "cors",
        "sec-fetch-dest": "empty",
        "content-type": "application/json",
        "x-ps-session": rec.sessionId,
        "x-ps-seq": String(seq),
        "x-ps-ts": String(ts),
        "x-ps-nonce": nonce,
        "x-ps-canary": canary,
        "x-ps-ctx": ctxStr,
        "x-ps-proof": proof,
      },
      rawBody: bodyBuf,
      socket: { remoteAddress: "127.0.0.1" },
    };
  };
  const runMw32 = async (mw, req) => {
    let status = 0;
    const hdrs = Object.create(null);
    let body = "";
    let dispatched = false;
    let nextErr = null;
    const res = {
      headersSent: false,
      setHeader(k, v) { hdrs[String(k).toLowerCase()] = String(v); },
      getHeader(k) { return hdrs[String(k).toLowerCase()]; },
      writeHead(code, extra) {
        status = code;
        res.headersSent = true;
        if (extra && typeof extra === "object") {
          for (const [k, v] of Object.entries(extra)) hdrs[String(k).toLowerCase()] = String(v);
        }
      },
      end(chunk) {
        if (chunk) body += Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk);
        res.headersSent = true;
      },
    };
    await mw(req, res, (err) => { if (err) nextErr = err; else dispatched = true; });
    return { status, hdrs, body, dispatched, nextErr };
  };

  await t.test("52.1 (#7, #8, #9, #10) Express 503 retryable JSON response, unexpected error next(err), bounded boot-token claim, observed expired-deadline rejections, and nonce capacity recovery via cancellation/reset", async () => {
    // (#9) Unexpected non-retryable error MUST still reach Express next(err), while retryable 503 sends JSON + Retry-After directly!
    {
      let modeCrash = true;
      const store9 = {
        supportsAbortSignal: true,
        async get() {
          if (modeCrash) throw new Error("UNEXPECTED_DB_CRASH");
          return new Promise(() => {});
        },
        async set() {},
        async setIfNotExists() { return true; },
      };
      const mw9 = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass32-express-503-secret-32byt!",
        protectedPaths: ["/api"],
        store: store9,
        storeTimeoutMs: 35,
      });
      const s9 = mw9.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const rec9 = mw9.engine.exportSessionRecord(s9.sessionId);
      const rCrash = await runMw32(mw9, makeSignedReq32(mw9.engine, rec9, { seq: 1, canary: s9.canary, nonce: "p32_err_n000001" }));
      assert.ok(rCrash.nextErr && /UNEXPECTED_DB_CRASH/.test(rCrash.nextErr.message), "Pass-32 #9: Unexpected errors MUST still delegate to Express next(err)");
      assert.equal(rCrash.status, 0);

      modeCrash = false;
      const r503 = await wait32(
        runMw32(mw9, makeSignedReq32(mw9.engine, rec9, { seq: 1, canary: s9.canary, nonce: "p32_err_n000002" })),
        1000,
        "Pass-32 #9: Express 503 timeout hung"
      );
      assert.equal(r503.status, 503, "Pass-32 #9: Retryable store timeout MUST respond directly with 503 even in Express");
      assert.equal(r503.hdrs["retry-after"], "1");
      assert.equal(JSON.parse(r503.body).error, "SESSION_STORE_TIMEOUT");
      assert.equal(r503.nextErr, null);
    }

    // (#10) Stalled compareAndSet on boot-token claim times out with 503 BOOT_TOKEN_CLAIM_TIMEOUT and stays fail-closed (consumed boot token cannot be replayed!)
    {
      const backing10 = new Map();
      let stallCas = true;
      const store10 = {
        supportsAbortSignal: true,
        async get(k) { return backing10.has(k) ? structuredClone(backing10.get(k)) : null; },
        async set(k, v) { backing10.set(k, structuredClone(v)); },
        async compareAndSet(k, expected, nextVal) {
          if (k.startsWith("ps:bt:") && stallCas) return new Promise(() => {});
          const cur = backing10.has(k) ? backing10.get(k) : null;
          if (expected === null ? cur !== null : cur !== expected) return false;
          backing10.set(k, structuredClone(nextVal));
          return true;
        },
      };
      const mw10 = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass32-boot-cas-secret-32bytes!!",
        protectedPaths: ["/api"],
        store: store10,
        storeTimeoutMs: 35,
        handshakePowBits: 0,
        requireGuardIntegrity: false,
      });
      const ecdh = crypto.createECDH("prime256v1");
      ecdh.generateKeys();
      const bootChal = mw10.engine.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const mkHsReq = (bt) => ({
        method: "POST",
        url: "/__proxysnare/handshake",
        headers: {
          host: "app.example",
          origin: "https://app.example",
          "user-agent": CHROME_UA,
          "accept-language": "en-US,en;q=0.9",
          "sec-fetch-site": "same-origin",
          "sec-fetch-mode": "cors",
          "sec-fetch-dest": "empty",
          "content-type": "application/json",
        },
        rawBody: Buffer.from(JSON.stringify({ clientPubB64: ecdh.getPublicKey().toString("base64"), bootToken: bt, powNonce: "0" }), "utf8"),
        socket: { remoteAddress: "127.0.0.1" },
      });
      const rBootTmo = await wait32(runMw32(mw10, mkHsReq(bootChal.bootToken)), 1000, "Pass-32 #10: Stalled boot-token compareAndSet hung handshake");
      assert.equal(rBootTmo.status, 503, `Pass-32 #10: Stalled boot-token claim MUST return 503 (got ${rBootTmo.status}: ${rBootTmo.body})`);
      assert.equal(rBootTmo.hdrs["retry-after"], "1");
      assert.equal(JSON.parse(rBootTmo.body).error, "BOOT_TOKEN_CLAIM_TIMEOUT");

      // Replaying the consumed boot token even after adapter recovers MUST stay fail-closed (403)!
      stallCas = false;
      const rReplayBoot = await runMw32(mw10, mkHsReq(bootChal.bootToken));
      assert.equal(rReplayBoot.status, 403, `Pass-32 #10: Consumed boot token after indeterminate claim MUST NOT be retriable (got ${rReplayBoot.status})`);

      // Fresh boot token succeeds cleanly (200)
      const freshBoot = mw10.engine.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const rFreshHs = await runMw32(mw10, mkHsReq(freshBoot.bootToken));
      assert.equal(rFreshHs.status, 200, `Pass-32 #10: Fresh boot token must complete handshake cleanly (got ${rFreshHs.status}: ${rFreshHs.body})`);
    }

    // (#8) Store get() consuming remaining deadline before returning rejected promise MUST NOT trigger unhandledRejection!
    {
      const unhandled = [];
      const onUnh = (reason) => unhandled.push(reason);
      process.on("unhandledRejection", onUnh);
      try {
        const backing8 = new Map();
        let slowGetOnce = true;
        const store8 = {
          supportsAbortSignal: true,
          get(k) {
            if (slowGetOnce && k.includes(":next:")) {
              slowGetOnce = false;
              const end = Date.now() + 55;
              while (Date.now() < end) {} // synchronously consume entire 30ms deadline before returning rejected promise!
              return Promise.reject(new Error("LATE_EDGE_GET_REJECT"));
            }
            return Promise.resolve(backing8.has(k) ? structuredClone(backing8.get(k)) : null);
          },
          async set(k, v) { backing8.set(k, structuredClone(v)); },
          async setIfNotExists(k, v) { if (backing8.has(k)) return false; backing8.set(k, structuredClone(v)); return true; },
        };
        const mw8 = createProxySnareMiddleware({
          mode: "strict",
          secret: "pass32-expired-rej-secret-32byt!",
          protectedPaths: ["/api"],
          store: store8,
          storeTimeoutMs: 30,
        });
        const s8 = mw8.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
        const rec8 = mw8.engine.exportSessionRecord(s8.sessionId);
        backing8.set(`ps:sess:${s8.sessionId}`, structuredClone(rec8));
        const r8 = await runMw32(mw8, makeSignedReq32(mw8.engine, rec8, { seq: 1, canary: s8.canary, nonce: "p32_unh_n000001" }));
        assert.equal(r8.status, 503);
        await new Promise((r) => setTimeout(r, 30));
        assert.equal(unhandled.length, 0, `Pass-32 #8: Expired-deadline store rejection MUST be observed with zero unhandledRejection (got ${unhandled.length})`);
      } finally {
        process.off("unhandledRejection", onUnh);
      }
    }

    // (#7) Capacity recovers after stall via AbortSignal cancellation OR bounded adapter reset()!
    {
      // Subcase A: Adapter honors AbortSignal cancellation -> slot recovers immediately on timeout!
      const backingA = new Map();
      let stallOnceA = true;
      const storeCancel = {
        supportsAbortSignal: true,
        async get(k) { return backingA.has(k) ? structuredClone(backingA.get(k)) : null; },
        async set(k, v) { backingA.set(k, structuredClone(v)); },
        setIfNotExists(k, v, _ttl, opts) {
          if (stallOnceA && k.startsWith("ps:nonce:")) {
            stallOnceA = false;
            return new Promise((_res, rej) => {
              if (opts && opts.signal) {
                opts.signal.addEventListener("abort", () => rej(new Error("ADAPTER_CANCELLED")), { once: true });
              }
            });
          }
          if (backingA.has(k)) return Promise.resolve(false);
          backingA.set(k, structuredClone(v));
          return Promise.resolve(true);
        },
        async compareAndSet(k, expected, nextVal) {
          const cur = backingA.has(k) ? backingA.get(k) : null;
          if (expected === null ? cur !== null : (!cur || cur.canary !== expected.canary || cur.lastSeq !== expected.lastSeq)) return false;
          backingA.set(k, structuredClone(nextVal));
          return true;
        },
      };
      const mwA = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass32-cancel-recov-secret-32by!",
        protectedPaths: ["/api"],
        store: storeCancel,
        storeTimeoutMs: 35,
        maxPendingSharedNonces: 1,
      });
      const sA = mwA.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const recA = mwA.engine.exportSessionRecord(sA.sessionId);
      backingA.set(`ps:sess:${sA.sessionId}`, structuredClone(recA));
      const rA1 = await runMw32(mwA, makeSignedReq32(mwA.engine, recA, { seq: 1, canary: sA.canary, nonce: "p32_can_n000001" }));
      assert.equal(rA1.status, 503);
      await new Promise((r) => setTimeout(r, 15));
      const rA2 = await runMw32(mwA, makeSignedReq32(mwA.engine, recA, { seq: 1, canary: sA.canary, nonce: "p32_can_n000002" }));
      assert.equal(rA2.dispatched, true, `Pass-32 #7: Cancellation-aware adapter MUST release slot and allow follow-up request (got ${JSON.stringify(rA2)})`);

      // Subcase B: Never-settling adapter with bounded reset() recovers capacity ONLY after reset() resolves!
      const backingB = new Map();
      let stallOnceB = true;
      let resetCalls = 0;
      const storeReset = {
        async get(k) { return backingB.has(k) ? structuredClone(backingB.get(k)) : null; },
        async set(k, v) { backingB.set(k, structuredClone(v)); },
        setIfNotExists(k, v) {
          if (stallOnceB && k.startsWith("ps:nonce:")) {
            stallOnceB = false;
            return new Promise(() => {}); // ignores AbortSignal and never settles!
          }
          if (backingB.has(k)) return Promise.resolve(false);
          backingB.set(k, structuredClone(v));
          return Promise.resolve(true);
        },
        async compareAndSet(k, expected, nextVal) {
          const cur = backingB.has(k) ? backingB.get(k) : null;
          if (expected === null ? cur !== null : (!cur || cur.canary !== expected.canary || cur.lastSeq !== expected.lastSeq)) return false;
          backingB.set(k, structuredClone(nextVal));
          return true;
        },
        async reset() {
          resetCalls += 1;
        },
      };
      const mwB = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass32-reset-recov-secret-32byt!",
        protectedPaths: ["/api"],
        store: storeReset,
        storeTimeoutMs: 35,
        maxPendingSharedNonces: 1,
      });
      const sB = mwB.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const recB = mwB.engine.exportSessionRecord(sB.sessionId);
      backingB.set(`ps:sess:${sB.sessionId}`, structuredClone(recB));
      const rB1 = await runMw32(mwB, makeSignedReq32(mwB.engine, recB, { seq: 1, canary: sB.canary, nonce: "p32_rst_n000001" }));
      assert.equal(rB1.status, 503);
      await new Promise((r) => setTimeout(r, 20));
      assert.ok(resetCalls >= 1, "Pass-32 #7: Bounded adapter reset() must run after stalled op timeout");
      const rB2 = await runMw32(mwB, makeSignedReq32(mwB.engine, recB, { seq: 1, canary: sB.canary, nonce: "p32_rst_n000002" }));
      assert.equal(rB2.dispatched, true, `Pass-32 #7: Follow-up request MUST recover after bounded reset() succeeds (got ${JSON.stringify(rB2)})`);
    }
  });

  await t.test("52.2 (#3, #4, #5, #6, #11) Shadow-root inline handler discovery, falsy abort reasons + redirect-retry abort propagation, single XHR loadstart across retries, and VeilBreak proof polling abort", async () => {
    const mkGuardVm32 = ({ shadowOnlyInline = false, requireVb = false, fetchBehavior = "ok", xhrRehsOnce = false } = {}) => {
      const eng = createProxySnareEngine({ mode: "strict", secret: "pass32-browser-guard-secret-32b!", protectedPaths: ["/api"], handshakePowBits: 0, requireBootToken: true });
      const src = buildBrowserGuardScript({
        mode: "strict",
        protectedRules: ["/api"],
        basePath: "/__proxysnare",
        serverVerifyPubB64: eng.serverVerifyPubB64,
        allowDevTools: true,
        blockCdpActive: false,
        blockConsoleEval: true,
        requireGuardIntegrity: false,
        requireBootToken: true,
        requireVeilBreak: requireVb,
      });
      const seenCtx = new Map();
      let hsCalls = 0;
      let bootCalls = 0;
      let pollTimerCount = 0;
      let onPollTimer = null;
      const vmSetTimeout = function setTimeout(fn, delay, ...rest) {
        if (delay === 25) {
          pollTimerCount += 1;
          if (onPollTimer) onPollTimer(pollTimerCount);
        }
        const t = globalThis.setTimeout(fn, delay, ...rest);
        if (Number(delay) > 250 && t && typeof t.unref === "function") t.unref();
        return t;
      };
      const vmNowBase = Date.now();
      const ctx = vm.createContext({
        window: null, self: null, globalThis: null,
        console: { log() {}, warn() {}, error() {}, debug() {} },
        setTimeout: vmSetTimeout, clearTimeout, queueMicrotask,
        URL, URLSearchParams, TextEncoder, TextDecoder, Headers, Request, Response, DOMException, AbortController,
        crypto: crypto.webcrypto,
        SubtleCrypto: Object.getPrototypeOf(crypto.webcrypto.subtle).constructor,
        CryptoKey: globalThis.CryptoKey,
        location: { origin: "https://app.example", href: "https://app.example/home", pathname: "/home", protocol: "https:" },
        navigator: { userAgent: CHROME_UA, webdriver: false },
        performance: {
          now: () => 1000 + (Date.now() - vmNowBase),
          getEntriesByType: (tp) => (tp === "navigation"
            ? [{ loadEventStart: 50, loadEventEnd: 80 }]
            : tp === "resource"
              ? [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 120 }]
              : []),
        },
        __shadowOnly32: shadowOnlyInline,
        __xhrRehsOnce32: xhrRehsOnce,
      });
      ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
      const bootJs = `
        const _nr = new Set(); globalThis._nr = _nr;
        const origTs = Function.prototype.toString;
        const domOk = new Set(["Event","ProgressEvent","EventTarget","Node","Document","Element","HTMLElement","HTMLIFrameElement","ShadowRoot","MutationObserver","MutationRecord","PerformanceObserver","XMLHttpRequest","AbortController","fetch","observe","takeRecords","disconnect","appendChild","insertBefore","removeChild","getAttribute","setAttribute","setAttributeNS","getAttributeNames","getElementsByTagName","querySelector","querySelectorAll","createElement","contains","remove","addEventListener","removeEventListener","dispatchEvent","open","send","abort","setRequestHeader","overrideMimeType","getResponseHeader","getAllResponseHeaders","get attributes","get children","get childElementCount","get shadowRoot","get readyState","get status","get contentWindow","get documentElement","get origin","get pathname","get stack","get headers","get redirected","get url","get type","get target","get addedNodes","get removedNodes","get attributeName","get oldValue","now","getEntriesByType","debug","encode","decode","toString","TextEncoder","TextDecoder","Headers","Request","Response","URL","URLSearchParams","set","get","has","delete","append","clone","json","text","arrayBuffer","generateKey","exportKey","importKey","deriveBits","deriveKey","verify","sign","digest","getRandomValues","setTimeout","clearTimeout"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nr.has(this) || domOk.has(this.name))) return "function " + (this.name || "") + "() { [native code] }";
          return origTs.call(this);
        };
        const _mos = []; globalThis._mos32 = _mos;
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
        class MutationObserver { constructor(cb) { this._cb = cb; this._q = []; this._on = false; this._roots = []; _mos.push(this); } observe(r) { this._on = true; this._roots.push(r); } takeRecords() { return this._q.splice(0); } disconnect() { this._on = false; } }
        class PerformanceObserver { constructor() {} observe() {} takeRecords() { return []; } disconnect() {} }
        class Node extends EventTarget {
          constructor() { super(); this.nodeType = 1; this.children = []; this.childNodes = this.children; this.parentNode = null; }
          appendChild(c) { c.parentNode = this; this.children.push(c); return c; }
          insertBefore(c) { return this.appendChild(c); }
          removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) this.children.splice(i, 1); c.parentNode = null; return c; }
          contains(n) { let cur = n; while (cur) { if (cur === this) return true; cur = cur.parentNode; } return false; }
        }
        class ShadowRoot extends Node {
          constructor(host) { super(); this.nodeType = 11; this.host = host; }
          querySelectorAll(sel) {
            const out = [];
            const walk = (n) => { if (n.nodeType === 1) out.push(n); for (const c of n.children || []) walk(c); };
            for (const c of this.children) walk(c);
            if (sel === "*") return out;
            if (sel.includes("[onclick]")) return out.filter((e) => Object.prototype.hasOwnProperty.call(e._a, "onclick"));
            return [];
          }
        }
        class Element extends Node {
          constructor(tag, attrs = {}) { super(); this.tagName = String(tag).toUpperCase(); this.nodeName = this.tagName; this._a = { ...attrs }; this._sr = null; }
          get shadowRoot() { return this._sr; }
          get attributes() { return Object.entries(this._a).map(([name, value]) => ({ name, value })); }
          get childElementCount() { return this.children.length; }
          getAttribute(k) { return Object.prototype.hasOwnProperty.call(this._a, k) ? this._a[k] : null; }
          setAttribute(k, v) { this._a[k] = String(v); }
          setAttributeNS(_ns, k, v) { this._a[k] = String(v); }
          getAttributeNames() { return Object.keys(this._a); }
          getElementsByTagName() { return []; }
          querySelector() { return null; }
          querySelectorAll() { return []; }
          remove() { if (this.parentNode) this.parentNode.removeChild(this); }
        }
        class HTMLElement extends Element {}
        class HTMLIFrameElement extends HTMLElement { constructor() { super("IFRAME"); } get contentWindow() { return globalThis.__ifr32; } }
        class Document extends Node {
          constructor() {
            super(); this.nodeType = 9; this.readyState = "complete"; this.baseURI = "https://app.example/home";
            this.location = globalThis.location;
            this.documentElement = new Element("HTML"); this.documentElement.parentNode = this;
            this.head = new Element("HEAD"); this.body = new Element("BODY");
            this.documentElement.children.push(this.head, this.body);
            this.head.parentNode = this.documentElement; this.body.parentNode = this.documentElement;
            if (globalThis.__shadowOnly32) {
              const host = new Element("X-CARD");
              const sr = new ShadowRoot(host);
              const sBtn = new Element("BUTTON", { onclick: "runShadow()" });
              sr.appendChild(sBtn);
              host._sr = sr;
              this.body.appendChild(host);
            }
          }
          createElement(t) { return String(t).toLowerCase() === "iframe" ? new HTMLIFrameElement() : new Element(t); }
          querySelector() { return null; }
          querySelectorAll(sel) {
            const out = [];
            const walk = (n) => { if (n.nodeType === 1) out.push(n); for (const c of n.children || []) walk(c); };
            walk(this.documentElement);
            if (sel === "*") return out;
            if (sel.includes("[onclick]")) return out.filter((e) => Object.prototype.hasOwnProperty.call(e._a, "onclick"));
            return [];
          }
          get scripts() { return [{ src: "https://app.example/app.js", getAttribute: (k) => (k === "src" ? "https://app.example/app.js" : null) }]; }
        }
        let xhrAttemptN = 0;
        class XMLHttpRequest extends EventTarget {
          constructor() { super(); this._rs = 0; this._st = 0; this.statusText = ""; this.responseType = ""; this.response = ""; this.responseText = ""; this.responseURL = ""; this.timeout = 0; this.withCredentials = false; this.upload = new EventTarget(); this._rh = {}; }
          get readyState() { return this._rs; }
          get status() { return this._st; }
          open(m, u) { this._m = m; this._u = u; this.responseURL = u; this._rs = 1; this.dispatchEvent(new Event("readystatechange")); }
          setRequestHeader() {}
          abort() { this._aborted = true; if (this._rs !== 1) this._rs = 0; }
          getResponseHeader(k) { return this._rh[String(k).toLowerCase()] || null; }
          getAllResponseHeaders() { return Object.entries(this._rh).map(([k, v]) => k + ": " + v).join("\\r\\n"); }
          send() {
            xhrAttemptN += 1;
            const doRehs = Boolean(globalThis.__xhrRehsOnce32 && xhrAttemptN === 1);
            queueMicrotask(() => {
              this.dispatchEvent(new ProgressEvent("loadstart", { loaded: 0, total: 0 }));
              if (doRehs) {
                this._st = 403; this.statusText = "Forbidden";
                this._rh = { "content-type": "application/json", "x-ps-rehandshake": "1" };
                this._rs = 2; this.dispatchEvent(new Event("readystatechange"));
                this.response = this.responseText = JSON.stringify({ error: "REPEATER_OR_PROXY_BLOCKED" });
                this._rs = 4; this.dispatchEvent(new Event("readystatechange"));
                this.dispatchEvent(new ProgressEvent("load", { loaded: 10, total: 10 }));
                this.dispatchEvent(new ProgressEvent("loadend", { loaded: 10, total: 10 }));
              } else {
                this._st = 200; this.statusText = "OK";
                this._rh = { "content-type": "text/plain", "x-ps-next-canary": "c".repeat(32) };
                this._rs = 2; this.dispatchEvent(new Event("readystatechange"));
                this.response = this.responseText = "ok";
                this._rs = 4; this.dispatchEvent(new Event("readystatechange"));
                this.dispatchEvent(new ProgressEvent("load", { loaded: 2, total: 2 }));
                this.dispatchEvent(new ProgressEvent("loadend", { loaded: 2, total: 2 }));
              }
            });
          }
        }
        class VmResponse {
          constructor(body = "", init = {}) {
            this._body = String(body ?? "");
            this._status = Number(init.status ?? 200);
            this._headers = new Headers(init.headers || {});
            this._redirected = Boolean(init.redirected);
            this._url = String(init.url || "");
            this._type = String(init.type || "basic");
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
        globalThis.Response = VmResponse;
        globalThis.Event = Event; globalThis.ProgressEvent = ProgressEvent; globalThis.EventTarget = EventTarget;
        globalThis.Node = Node; globalThis.Document = Document; globalThis.Element = Element; globalThis.HTMLElement = HTMLElement;
        globalThis.HTMLIFrameElement = HTMLIFrameElement; globalThis.ShadowRoot = ShadowRoot; globalThis.MutationObserver = MutationObserver;
        globalThis.MutationRecord = MutationRecord; globalThis.PerformanceObserver = PerformanceObserver; globalThis.XMLHttpRequest = XMLHttpRequest;
        globalThis.document = new Document(); globalThis.addEventListener = () => {}; globalThis.removeEventListener = () => {};
      `;
      const ifr32 = vm.runInContext(`(() => { const o = Function.prototype.toString; Function.prototype.toString = function toString() { if (typeof this === "function" && globalThis.__ok(this)) return "function " + (this.name || "") + "() { [native code] }"; return o.call(this); }; return globalThis; })();`, vm.createContext({
        console: ctx.console, TextEncoder, Headers, Response, setTimeout, clearTimeout,
        __ok: (fn) => Boolean(ctx._nr && ctx._nr.has(fn)) || new Set(["Event","ProgressEvent","EventTarget","Node","Document","Element","HTMLElement","HTMLIFrameElement","ShadowRoot","MutationObserver","MutationRecord","PerformanceObserver","XMLHttpRequest","fetch","observe","takeRecords","disconnect","appendChild","insertBefore","removeChild","getAttribute","setAttribute","setAttributeNS","getAttributeNames","getElementsByTagName","querySelector","querySelectorAll","createElement","contains","remove","addEventListener","removeEventListener","dispatchEvent","open","send","abort","setRequestHeader","overrideMimeType","getResponseHeader","getAllResponseHeaders","get attributes","get children","get childElementCount","get shadowRoot","get readyState","get status","get contentWindow","get documentElement","get origin","get pathname","get stack","get headers","get redirected","get url","get type","get target","get addedNodes","get removedNodes","get attributeName","get oldValue","now","getEntriesByType","debug","encode","decode","toString","TextEncoder","TextDecoder","Headers","Request","Response","VmResponse","URL","URLSearchParams","set","get","has","delete","append","clone","json","text","arrayBuffer","generateKey","exportKey","importKey","deriveBits","deriveKey","verify","sign","digest","getRandomValues","setTimeout","clearTimeout"]).has(fn.name),
      }));
      ctx.__ifr32 = ifr32;
      vm.runInContext(bootJs, ctx, { filename: "https://app.example/home" });
      ifr32.Event = ctx.Event; ifr32.EventTarget = ctx.EventTarget; ifr32.MutationObserver = ctx.MutationObserver; ifr32.MutationRecord = ctx.MutationRecord; ifr32.PerformanceObserver = ctx.PerformanceObserver; ifr32.Response = ctx.Response;

      let redirectAborter = null;
      ctx.__hostFetch32 = async (input, init) => {
        const u = typeof input === "string" ? input : input.url;
        if (u.endsWith("/__proxysnare/boot")) {
          bootCalls += 1;
          if (fetchBehavior === "stall-boot-for-abort" && bootCalls === 1) {
            return new Promise((_res, rej) => {
              if (init && init.signal) {
                const onAb = () => rej(init.signal.reason !== undefined ? init.signal.reason : new DOMException("Aborted", "AbortError"));
                if (init.signal.aborted) onAb();
                else init.signal.addEventListener("abort", onAb, { once: true });
              }
            });
          }
          if (fetchBehavior === "redirect-abort" && bootCalls === 2) {
            if (redirectAborter) redirectAborter();
            return new Promise((_res, rej) => {
              if (init && init.signal) {
                const onAb = () => rej(init.signal.reason !== undefined ? init.signal.reason : new DOMException("Aborted", "AbortError"));
                if (init.signal.aborted) onAb();
                else init.signal.addEventListener("abort", onAb, { once: true });
              }
            });
          }
          return new ctx.Response(JSON.stringify(eng.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
        }
        if (u.endsWith("/__proxysnare/handshake")) {
          hsCalls += 1;
          const p = JSON.parse(String((init && init.body) || "{}"));
          const hsBind = crypto.createHash("sha256").update(`${p.guardHash || ""}|${p.cdpActive ? "1" : "0"}|${p.browserProof?.d || ""}`).digest("hex");
          return new ctx.Response(JSON.stringify(eng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: p.clientPubB64, bootToken: p.bootToken, hsBind })), { status: 200, headers: { "content-type": "application/json" } });
        }
        if (fetchBehavior === "redirect-abort" && u.includes("/api/redir-src")) {
          return new ctx.Response(JSON.stringify({ error: "REPEATER_OR_PROXY_BLOCKED" }), {
            status: 403,
            headers: { "content-type": "application/json" },
            redirected: true,
            url: "https://app.example/api/redir-dst",
          });
        }
        seenCtx.set(new URL(u, "https://app.example").pathname, new Headers(init && init.headers).get("X-PS-Ctx") || "");
        return new ctx.Response("ok", { status: 200, headers: { "x-ps-next-canary": "b".repeat(32) } });
      };
      vm.runInContext(`globalThis.fetch = function fetch(i, o) { return globalThis.__hostFetch32(i, o); }; _nr.add(globalThis.fetch);`, ctx);
      vm.runInContext(src, ctx, { filename: "https://app.example/__proxysnare/guard.js" });
      return { ctx, seenCtx, getHsCalls: () => hsCalls, getPollTimerCount: () => pollTimerCount, setOnPollTimer: (fn) => { onPollTimer = fn; }, setRedirectAborter: (fn) => { redirectAborter = fn; } };
    };

    // (#3) Page whose ONLY inline handler lives inside an open shadow root MUST set hasInitialInlineScripts + attach observer -> ce=0!
    {
      const vmSr = mkGuardVm32({ shadowOnlyInline: true });
      assert.ok(vmSr.ctx._mos32.length >= 1, "Pass-32 #3: Open shadow root inline handler MUST attach MutationObserver");
      await vm.runInContext(`Promise.resolve().then(() => { function onclick() { return window.fetch("/api/shadow-handler", { method: "POST", body: "{}" }); } return onclick(); });`, vmSr.ctx, { filename: "https://app.example/home" });
      assert.ok((vmSr.seenCtx.get("/api/shadow-handler") || "").includes("ce=0"), `Pass-32 #3: Shadow-root inline handler call MUST stay ce=0 (got ${vmSr.seenCtx.get("/api/shadow-handler")})`);
    }

    // (#4) Falsy abort reason `controller.abort(false)` MUST reject with `false`, NOT AbortError!
    {
      const vmAb = mkGuardVm32({ fetchBehavior: "stall-boot-for-abort" });
      const ac = new vmAb.ctx.AbortController();
      const fp = vmAb.ctx.fetch("/api/falsy-abort", { signal: ac.signal });
      await new Promise((r) => setTimeout(r, 20));
      ac.abort(false);
      let caught = Symbol("unset");
      try { await wait32(fp, 2000, "Pass-32 #4: Falsy abort(false) stalled"); } catch (e) { caught = e; }
      assert.strictEqual(caught, false, `Pass-32 #4: controller.abort(false) MUST reject with exact falsy reason false (got ${String(caught)})`);
    }

    // (#11) Aborting during a protected redirect retry's forced handshake MUST reject with the abort reason, NOT return original 403!
    {
      const vmRedir = mkGuardVm32({ fetchBehavior: "redirect-abort" });
      const ac = new vmRedir.ctx.AbortController();
      vmRedir.setRedirectAborter(() => ac.abort(false));
      let caught = Symbol("unset");
      let gotResp = null;
      try { gotResp = await wait32(vmRedir.ctx.fetch("/api/redir-src", { signal: ac.signal }), 2000, "Pass-32 #11: Aborted protected redirect retry stalled"); } catch (e) { caught = e; }
      assert.equal(gotResp, null, "Pass-32 #11: Aborted protected redirect retry MUST NOT resolve with original 403");
      assert.strictEqual(caught, false, `Pass-32 #11: Aborted protected redirect retry MUST propagate exact abort reason (got ${String(caught)})`);
    }

    // (#5) Protected XHR with 403 X-PS-Rehandshake: 1 retry emits loadstart ONCE per send(), and resets on next open()!
    {
      const vmXhr = mkGuardVm32({ xhrRehsOnce: true });
      const x = new vmXhr.ctx.XMLHttpRequest();
      let loadstartCount = 0;
      x.addEventListener("loadstart", () => { loadstartCount += 1; });
      const done1 = new Promise((r) => { x.addEventListener("loadend", () => r(), { once: true }); });
      x.open("GET", "/api/rehs-once", true);
      x.send();
      await wait32(done1, 2000, "Pass-32 #5: XHR rehandshake retry stalled");
      assert.equal(x.status, 200);
      assert.equal(loadstartCount, 1, `Pass-32 #5: XHR retry MUST emit loadstart exactly once per send() (got ${loadstartCount})`);

      const done2 = new Promise((r) => { x.addEventListener("loadend", () => r(), { once: true }); });
      x.open("GET", "/api/rehs-second", true);
      x.send();
      await wait32(done2, 2000, "Pass-32 #5: Second XHR send stalled");
      assert.equal(loadstartCount, 2, `Pass-32 #5: Subsequent open()+send() MUST emit its own loadstart (got ${loadstartCount})`);
    }

    // (#6 & Pass-33 #1) Aborting the last caller while collectVeilBreakProof is polling stops polling immediately (observed poll timer count stops advancing + no /handshake)!
    {
      const vmVb = mkGuardVm32({ requireVb: true });
      let notifyFirstPoll = null;
      const firstPollSeen = new Promise((r) => { notifyFirstPoll = r; });
      vmVb.setOnPollTimer((n) => {
        if (n >= 1 && notifyFirstPoll) {
          const fn = notifyFirstPoll;
          notifyFirstPoll = null;
          fn();
        }
      });
      const ac = new vmVb.ctx.AbortController();
      const t0 = Date.now();
      const fp = vmVb.ctx.fetch("/api/vb-poll-abort", { signal: ac.signal });
      try {
        await wait32(firstPollSeen, 1000, "Pass-33 #1: Expected VeilBreak proof polling to start before abort");
        assert.ok(vmVb.getPollTimerCount() >= 1, "Pass-33 #1: Must observe at least one VeilBreak 25ms poll before abort");
        ac.abort(new DOMException("caller-cancelled", "AbortError"));
        await assert.rejects(() => fp, (e) => e && e.name === "AbortError");
        const pollsAfterReject = vmVb.getPollTimerCount();
        // Wait across multiple 25ms poll intervals to prove polling actually stopped!
        await new Promise((r) => setTimeout(r, 90));
        assert.equal(vmVb.getPollTimerCount(), pollsAfterReject, `Pass-33 #1: Aborted VeilBreak polling MUST stop scheduling further polls (atReject=${pollsAfterReject}, after90ms=${vmVb.getPollTimerCount()})`);
        assert.equal(vmVb.getHsCalls(), 0, "Pass-32 #6: Aborted VeilBreak proof polling MUST NOT proceed to post-proof work or /handshake");
        assert.ok(Date.now() - t0 < 1000, "Pass-32 #6: Aborted proof polling must settle promptly without waiting 4s");
      } finally {
        if (!ac.signal.aborted) ac.abort(new DOMException("cleanup", "AbortError"));
        fp.catch(() => {});
      }
    }
  });
});

test("53. Pass-33 audit regressions (bounded expired-edge delete, enqueue-time per-session commit deadline, shared CAS commit deadline, bounded handshake session persistence + slot release on failure, plain-store nonce capacity held until settle & no post-deadline set, XHR HEADERS_RECEIVED responseType propagation, detached init cancellation + clockOffsetMs ownership, Range.insertNode verified provenance)", async (t) => {
  const wait33 = (p, ms, label) => new Promise((resolve, reject) => {
    const tId = setTimeout(() => reject(new Error(label)), ms);
    Promise.resolve(p).then((v) => { clearTimeout(tId); resolve(v); }, (e) => { clearTimeout(tId); reject(e); });
  });
  const makeSignedReq33 = (eng, rec, { seq, canary, nonce, path = "/api/p33", method = "POST", body = "{}" }) => {
    const ts = Date.now();
    const ctxStr = "ce=0;cdp=0;ug=1;ga=10;ik=0";
    const bodyBuf = Buffer.from(body, "utf8");
    const bodyHash = crypto.createHash("sha256").update(bodyBuf).digest("hex");
    const canonical = `PS2|${method}|${path}|${bodyHash}|${seq}|${ts}|${nonce}|${canary}|${ctxStr}`;
    const proof = crypto.createHmac("sha256", Buffer.from(rec.keyB64, "base64")).update(canonical).digest("hex");
    return {
      method,
      url: path,
      headers: {
        host: "app.example",
        origin: "https://app.example",
        "user-agent": CHROME_UA,
        "accept-language": "en-US,en;q=0.9",
        "sec-fetch-site": "same-origin",
        "sec-fetch-mode": "cors",
        "sec-fetch-dest": "empty",
        "content-type": "application/json",
        "x-ps-session": rec.sessionId,
        "x-ps-seq": String(seq),
        "x-ps-ts": String(ts),
        "x-ps-nonce": nonce,
        "x-ps-canary": canary,
        "x-ps-ctx": ctxStr,
        "x-ps-proof": proof,
      },
      rawBody: bodyBuf,
      socket: { remoteAddress: "127.0.0.1" },
    };
  };
  const runMw33 = async (mw, req) => {
    let status = 0;
    const hdrs = Object.create(null);
    let body = "";
    let dispatched = false;
    let nextErr = null;
    const res = {
      headersSent: false,
      setHeader(k, v) { hdrs[String(k).toLowerCase()] = String(v); },
      getHeader(k) { return hdrs[String(k).toLowerCase()]; },
      writeHead(code, extra) {
        status = code;
        res.headersSent = true;
        if (extra && typeof extra === "object") {
          for (const [k, v] of Object.entries(extra)) hdrs[String(k).toLowerCase()] = String(v);
        }
      },
      end(chunk) {
        if (chunk) body += Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk);
        res.headersSent = true;
      },
    };
    await mw(req, res, (err) => { if (err) nextErr = err; else dispatched = true; });
    return { status, hdrs, body, dispatched, nextErr };
  };

  await t.test("53.1 (#5, #6, #7, #8, #9) Server store deadlines, queue cancellation, CAS budget, handshake slot release, and plain-store nonce capacity", async () => {
    // (#5) Stalled expired-edge delete is bounded so commit returns rehandshake 403 (NOT 503 timeout) and never acknowledges edge!
    {
      const backing = new Map();
      let delCalled = false;
      const store5 = {
        supportsAbortSignal: true,
        async get(k) { return backing.has(k) ? structuredClone(backing.get(k)) : null; },
        async set(k, v) { backing.set(k, structuredClone(v)); },
        async setIfNotExists(k, v) {
          if (backing.has(k)) return false;
          if (k.includes(":next:")) {
            // Delay just past session TTL so edge claim confirms right after expiry
            await new Promise((r) => setTimeout(r, 70));
          }
          backing.set(k, structuredClone(v));
          return true;
        },
        async delete() {
          delCalled = true;
          return new Promise(() => {}); // deliberately stalled cleanup delete!
        },
      };
      const mw5 = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass33-exp-edge-del-secret-32by!",
        protectedPaths: ["/api"],
        store: store5,
        storeTimeoutMs: 120,
        sessionTtlMs: 55,
      });
      const s5 = mw5.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const rec5 = mw5.engine.exportSessionRecord(s5.sessionId);
      backing.set(`ps:sess:${s5.sessionId}`, structuredClone(rec5));
      const r5 = await wait33(
        runMw33(mw5, makeSignedReq33(mw5.engine, rec5, { seq: 1, canary: s5.canary, nonce: "p33_expdel_n0001" })),
        1000,
        "Pass-33 #5: Stalled expired-edge delete hung commit"
      );
      assert.equal(delCalled, true, "Pass-33 #5: Optional expired-edge delete should have been attempted");
      assert.equal(r5.status, 403, `Pass-33 #5: Expired edge with stalled delete MUST still return 403 rehandshake, not 503 (got ${r5.status}: ${r5.body})`);
      assert.equal(r5.hdrs["x-ps-rehandshake"], "1");
      assert.equal(r5.hdrs["x-ps-next-canary"], undefined, "Pass-33 #5: Expired edge MUST NOT acknowledge canary");
    }

    // (#6) Per-session commit queue deadline starts on enqueue; expired queued entries return 503 without starting store ops!
    {
      const backing = new Map();
      const releaseCommitGets = [];
      let sessGetCount = 0;
      let commitReadCount = 0;
      let casCalls6 = 0;
      const N6 = 6;
      const store6 = {
        supportsAbortSignal: true,
        async get(k) {
          if (k.startsWith("ps:sess:")) {
            sessGetCount += 1;
            // First N6 reads are the pre-commit lookups; every subsequent read is a commit-queue read that stalls!
            if (sessGetCount > N6) {
              commitReadCount += 1;
              return new Promise((r) => {
                releaseCommitGets.push(() => r(backing.has(k) ? structuredClone(backing.get(k)) : null));
              });
            }
          }
          return backing.has(k) ? structuredClone(backing.get(k)) : null;
        },
        async set(k, v) { backing.set(k, structuredClone(v)); },
        async setIfNotExists(k, v) { if (backing.has(k)) return false; backing.set(k, structuredClone(v)); return true; },
        async compareAndSet(k, expected, nextVal) {
          casCalls6 += 1;
          const cur = backing.has(k) ? backing.get(k) : null;
          if (expected === null ? cur !== null : (!cur || cur.canary !== expected.canary)) return false;
          backing.set(k, structuredClone(nextVal));
          return true;
        },
      };
      const mw6 = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass33-queue-dl-secret-32bytes!!",
        protectedPaths: ["/api"],
        store: store6,
        storeTimeoutMs: 45,
      });
      const s6 = mw6.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const rec6 = mw6.engine.exportSessionRecord(s6.sessionId);
      backing.set(`ps:sess:${s6.sessionId}`, structuredClone(rec6));
      const t0 = Date.now();
      const reqs6 = [];
      for (let i = 1; i <= N6; i++) {
        reqs6.push(runMw33(mw6, makeSignedReq33(mw6.engine, rec6, { seq: 1, canary: s6.canary, nonce: `p33_qdl_n00000${i}` })));
      }
      const res6 = await wait33(Promise.all(reqs6), 1000, "Pass-33 #6: Queued commits timed out sequentially");
      const elapsed = Date.now() - t0;
      for (let i = 0; i < N6; i++) {
        assert.equal(res6[i].status, 503, `Pass-33 #6: request ${i} MUST return 503 (got ${res6[i].status})`);
        assert.equal(JSON.parse(res6[i].body).error, "SESSION_COMMIT_TIMEOUT");
      }
      assert.ok(elapsed < 260, `Pass-33 #6: Queued requests MUST share enqueue deadline rather than stacking timeouts (elapsed=${elapsed}ms)`);
      assert.ok(commitReadCount > 0 && commitReadCount < N6, `Pass-33 #6: Expired queued entries MUST be skipped without starting commit reads (started=${commitReadCount}/${N6})`);
      const readsBeforeRelease = commitReadCount;
      while (releaseCommitGets.length) releaseCommitGets.pop()();
      await new Promise((r) => setTimeout(r, 40));
      assert.equal(commitReadCount, readsBeforeRelease, "Pass-33 #6: Late settlement MUST NOT start skipped queued commit reads");
      assert.equal(casCalls6, 0, "Pass-33 #6: Expired queued entries MUST NOT start CAS writes");
    }

    // (#7 & Pass-34 #6) CAS retry loop shares one commit deadline, MUST start at least one CAS attempt, and NEVER starts another CAS write after deadline expires!
    {
      const backing = new Map();
      let casAttempts = 0;
      let getSessCalls = 0;
      let markFirstCas = null;
      const firstCasStarted = new Promise((r) => { markFirstCas = r; });
      const store7 = {
        supportsAbortSignal: true,
        async get(k) {
          if (k.startsWith("ps:sess:")) {
            getSessCalls += 1;
            // First 2 reads (pre-commit lookup + first commit read) return promptly so CAS #1 always runs;
            // subsequent reads delay 45ms so the retry loop crosses the shared 120ms commit deadline.
            if (getSessCalls > 2) await new Promise((r) => setTimeout(r, 45));
          }
          return backing.has(k) ? structuredClone(backing.get(k)) : null;
        },
        async set(k, v) { backing.set(k, structuredClone(v)); },
        async setIfNotExists(k, v) { if (backing.has(k)) return false; backing.set(k, structuredClone(v)); return true; },
        async compareAndSet(k) {
          if (k.startsWith("ps:sess:")) {
            casAttempts += 1;
            if (markFirstCas) {
              const fn = markFirstCas;
              markFirstCas = null;
              fn();
            }
            await new Promise((r) => setTimeout(r, 45));
            return false; // transient CAS conflict while predecessor still matches!
          }
          return true;
        },
      };
      const mw7 = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass33-cas-dl-secret-32bytes!!!!",
        protectedPaths: ["/api"],
        store: store7,
        storeTimeoutMs: 60,
      });
      const s7 = mw7.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const rec7 = mw7.engine.exportSessionRecord(s7.sessionId);
      backing.set(`ps:sess:${s7.sessionId}`, structuredClone(rec7));
      const req7P = runMw33(mw7, makeSignedReq33(mw7.engine, rec7, { seq: 1, canary: s7.canary, nonce: "p33_casdl_n0001" }));
      await wait33(firstCasStarted, 1000, "Pass-34 #6: First CAS attempt never started");
      assert.ok(casAttempts >= 1, "Pass-34 #6: Must observe at least one CAS attempt before verifying post-deadline stop");
      const r7 = await wait33(req7P, 1000, "Pass-33 #7: CAS retry loop hung");
      assert.equal(r7.status, 503);
      const attemptsAtResp = casAttempts;
      assert.ok(attemptsAtResp >= 1, `Pass-34 #6: Expected >= 1 CAS attempt before response (got ${attemptsAtResp})`);
      await new Promise((r) => setTimeout(r, 140));
      assert.equal(casAttempts, attemptsAtResp, `Pass-33 #7: CAS loop MUST stop retrying once commit deadline expires (atResp=${attemptsAtResp}, later=${casAttempts})`);
    }

    // (#8) Initial handshake persistence enforces deadline and releases local maxSessions:1 slot on timeout/rejection!
    {
      const backing = new Map();
      let mode8 = "stall";
      const store8 = {
        supportsAbortSignal: true,
        async get(k) { return backing.has(k) ? structuredClone(backing.get(k)) : null; },
        async set(k, v) {
          if (k.startsWith("ps:sess:")) {
            if (mode8 === "stall") return new Promise(() => {});
            if (mode8 === "reject") throw new Error("DB_WRITE_FAILED");
          }
          backing.set(k, structuredClone(v));
        },
        async setIfNotExists(k, v) { if (backing.has(k)) return false; backing.set(k, structuredClone(v)); return true; },
      };
      const mw8 = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass33-hs-persist-secret-32byte!",
        protectedPaths: ["/api"],
        store: store8,
        storeTimeoutMs: 40,
        maxSessions: 1,
        handshakePowBits: 0,
        requireGuardIntegrity: false,
      });
      const mkHsReq = () => {
        const ecdh = crypto.createECDH("prime256v1");
        ecdh.generateKeys();
        const b = mw8.engine.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
        return {
          method: "POST",
          url: "/__proxysnare/handshake",
          headers: {
            host: "app.example", origin: "https://app.example", "user-agent": CHROME_UA,
            "content-type": "application/json", "accept-language": "en-US,en;q=0.9",
            "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "sec-fetch-dest": "empty",
          },
          rawBody: Buffer.from(JSON.stringify({ clientPubB64: ecdh.getPublicKey().toString("base64"), bootToken: b.bootToken, powNonce: "0" })),
          socket: { remoteAddress: "127.0.0.1" },
        };
      };
      // (a) Stalled extStore.set times out with 503 and releases local slot!
      const rStall = await wait33(runMw33(mw8, mkHsReq()), 1000, "Pass-33 #8: Stalled handshake persistence hung");
      assert.equal(rStall.status, 503);
      assert.equal(JSON.parse(rStall.body).error, "SESSION_STORE_TIMEOUT");
      // (b) Rejected extStore.set delegates unexpected error AND releases local slot!
      mode8 = "reject";
      const rRej = await wait33(runMw33(mw8, mkHsReq()), 1000, "Pass-33 #8: Rejected handshake persistence hung");
      assert.ok(rRej.nextErr && /DB_WRITE_FAILED/.test(rRej.nextErr.message));
      // (c) Healthy extStore.set succeeds immediately (slot was NOT leaked!)
      mode8 = "ok";
      const rOk = await wait33(runMw33(mw8, mkHsReq()), 1000, "Pass-33 #8: Recovery handshake hung");
      assert.equal(rOk.status, 200, `Pass-33 #8: Released maxSessions:1 slot MUST allow next handshake to succeed (got ${rOk.status}: ${rOk.body})`);
    }

    // (#9) Plain singleWorkerStore nonce writes keep capacity slot until adapter settles, and late get never starts set!
    {
      const backing = new Map();
      let releaseStalledSet = null;
      let releaseStalledGet = null;
      let nonceSetCalls = 0;
      let mode9 = "stall-set";
      const store9 = {
        reset() { return false; },
        async get(k) {
          if (k.startsWith("ps:nonce:") && mode9 === "stall-get") {
            return new Promise((r) => { releaseStalledGet = () => r(null); });
          }
          return backing.has(k) ? structuredClone(backing.get(k)) : null;
        },
        async set(k, v) {
          if (k.startsWith("ps:nonce:")) {
            nonceSetCalls += 1;
            if (mode9 === "stall-set") {
              return new Promise((r) => { releaseStalledSet = () => { backing.set(k, structuredClone(v)); r(); }; });
            }
          }
          backing.set(k, structuredClone(v));
        },
      };
      const mw9 = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass33-plain-nonce-cap-secret32!",
        protectedPaths: ["/api"],
        store: store9,
        singleWorkerStore: true,
        storeTimeoutMs: 35,
        maxPendingSharedNonces: 1,
      });
      const s9 = mw9.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const rec9 = mw9.engine.exportSessionRecord(s9.sessionId);
      backing.set(`ps:sess:${s9.sessionId}`, structuredClone(rec9));

      // (a) Stalled nonce set ignoring abort MUST hold the single capacity slot until set settles!
      const r1 = await wait33(runMw33(mw9, makeSignedReq33(mw9.engine, rec9, { seq: 1, canary: s9.canary, nonce: "p33_pnc_n000001" })), 1000, "r1 hung");
      assert.equal(r1.status, 503);
      assert.equal(JSON.parse(r1.body).error, "SHARED_NONCE_CLAIM_TIMEOUT");
      const r2 = await wait33(runMw33(mw9, makeSignedReq33(mw9.engine, rec9, { seq: 1, canary: s9.canary, nonce: "p33_pnc_n000002" })), 1000, "r2 hung");
      assert.equal(r2.status, 503);
      assert.equal(JSON.parse(r2.body).error, "SHARED_NONCE_STORE_SATURATED", `Pass-33 #9: Stalled plain-store set MUST hold capacity until settlement (got ${r2.body})`);
      assert.equal(nonceSetCalls, 1, "Pass-33 #9: Saturated store MUST NOT start a second nonce set");
      releaseStalledSet();
      await new Promise((r) => setTimeout(r, 20));

      // (b) Stalled nonce get settling AFTER deadline MUST NOT start extStore.set!
      mode9 = "stall-get";
      const setsBeforeGet = nonceSetCalls;
      const r3 = await wait33(runMw33(mw9, makeSignedReq33(mw9.engine, rec9, { seq: 1, canary: s9.canary, nonce: "p33_pnc_n000003" })), 1000, "r3 hung");
      assert.equal(r3.status, 503);
      assert.equal(JSON.parse(r3.body).error, "SHARED_NONCE_CLAIM_TIMEOUT");
      releaseStalledGet();
      await new Promise((r) => setTimeout(r, 30));
      assert.equal(nonceSetCalls, setsBeforeGet, "Pass-33 #9: Late-completing nonce get after deadline MUST NOT start extStore.set");
    }
  });

  await t.test("53.2 (#10, #11, #12) XHR HEADERS_RECEIVED responseType propagation, detached init clockOffsetMs isolation without AbortController, and Range.insertNode verified provenance", async () => {
    const buildVm33 = ({ noAbortController = false, xhr403Json = false, bootControl = null, hsControl = null, nowFn = null } = {}) => {
      const eng = createProxySnareEngine({ mode: "strict", secret: "pass33-guard-vm-secret-32bytes!!", protectedPaths: ["/api"], requireGuardIntegrity: false });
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
      const ctx = vm.createContext({
        window: null, self: null, globalThis: null,
        console: { log() {}, warn() {}, error() {}, debug() {} },
        setTimeout, clearTimeout, queueMicrotask,
        URL, URLSearchParams, TextEncoder, TextDecoder, Headers, Request, Response, DOMException,
        ...(noAbortController ? {} : { AbortController }),
        crypto: crypto.webcrypto,
        SubtleCrypto: Object.getPrototypeOf(crypto.webcrypto.subtle).constructor,
        CryptoKey: globalThis.CryptoKey,
        location: { origin: "https://app.example", href: "https://app.example/home", pathname: "/home", protocol: "https:" },
        navigator: { userAgent: CHROME_UA, webdriver: false },
        performance: {
          now: () => 1000,
          getEntriesByType: (tp) => (tp === "navigation"
            ? [{ loadEventStart: 50, loadEventEnd: 80 }]
            : tp === "resource"
              ? [{ name: "https://app.example/app.js", initiatorType: "script", responseStatus: 200, decodedBodySize: 120 }]
              : []),
        },
        __xhr403Json33: xhr403Json,
      });
      ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
      const bootJs = `
        const _nr = new Set(); globalThis._nr = _nr;
        const origTs = Function.prototype.toString;
        const domOk = new Set(["Event","ProgressEvent","EventTarget","Node","Document","Element","HTMLElement","HTMLIFrameElement","ShadowRoot","Range","MutationObserver","MutationRecord","PerformanceObserver","XMLHttpRequest","AbortController","fetch","observe","takeRecords","disconnect","appendChild","insertBefore","removeChild","insertNode","getAttribute","setAttribute","setAttributeNS","getAttributeNames","getElementsByTagName","querySelector","querySelectorAll","createElement","contains","remove","addEventListener","removeEventListener","dispatchEvent","open","send","abort","setRequestHeader","overrideMimeType","getResponseHeader","getAllResponseHeaders","get attributes","get children","get childElementCount","get shadowRoot","get readyState","get status","get contentWindow","get documentElement","get origin","get pathname","get stack","get headers","get redirected","get url","get type","get target","get addedNodes","get removedNodes","get attributeName","get oldValue","now","getEntriesByType","debug","encode","decode","toString","TextEncoder","TextDecoder","Headers","Request","Response","VmResponse","URL","URLSearchParams","set","get","has","delete","append","clone","json","text","arrayBuffer","generateKey","exportKey","importKey","deriveBits","deriveKey","verify","sign","digest","getRandomValues","setTimeout","clearTimeout"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nr.has(this) || domOk.has(this.name))) return "function " + (this.name || "") + "() { [native code] }";
          return origTs.call(this);
        };
        const _mos = []; globalThis._mos33 = _mos;
        const emitChildMut = (parent, addedNodes) => {
          const rec = new MutationRecord({ type: "childList", target: parent, addedNodes, removedNodes: [] });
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
        class MutationObserver { constructor(cb) { this._cb = cb; this._q = []; this._on = false; this._roots = []; _mos.push(this); } observe(r) { this._on = true; this._roots.push(r); } takeRecords() { return this._q.splice(0); } disconnect() { this._on = false; } }
        class PerformanceObserver { constructor() {} observe() {} takeRecords() { return []; } disconnect() {} }
        class Node extends EventTarget {
          constructor(nt = 1) { super(); this.nodeType = nt; this.children = []; this.childNodes = this.children; this.parentNode = null; }
          appendChild(c) { c.parentNode = this; this.children.push(c); return c; }
          insertBefore(c) { return this.appendChild(c); }
          removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) this.children.splice(i, 1); c.parentNode = null; return c; }
          contains(n) { let cur = n; while (cur) { if (cur === this) return true; cur = cur.parentNode; } return false; }
        }
        class Element extends Node {
          constructor(tag) { super(1); this.tagName = String(tag || "DIV").toUpperCase(); this._a = new Map(); this.style = {}; this.textContent = ""; }
          get attributes() { return Array.from(this._a.entries()).map(([name, value]) => ({ name, value })); }
          getAttribute(n) { return this._a.has(String(n).toLowerCase()) ? this._a.get(String(n).toLowerCase()) : null; }
          setAttribute(n, v) { this._a.set(String(n).toLowerCase(), String(v)); }
          getAttributeNames() { return Array.from(this._a.keys()); }
          querySelectorAll(sel) {
            const out = [];
            const walk = (n) => {
              if (!n || !n.children) return;
              for (const c of n.children) {
                if (sel === "*" || c.tagName === sel.toUpperCase()) out.push(c);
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
        class HTMLIFrameElement extends HTMLElement { constructor() { super("iframe"); } get contentWindow() { return globalThis.__ifr33; } }
        class ShadowRoot extends Node { constructor(host) { super(11); this.host = host; } }
        class Range {
          constructor(sc) { this.startContainer = sc; }
          insertNode(nd) {
            const isText = this.startContainer && this.startContainer.nodeType === 3;
            const parent = isText ? this.startContainer.parentNode : this.startContainer;
            if (!parent) return;
            if (isText) {
              const tail = new Node(3);
              tail.parentNode = parent;
              parent.children.push(tail);
              emitChildMut(parent, [tail]);
              nd.parentNode = parent;
              parent.children.splice(parent.children.length - 1, 0, nd);
              emitChildMut(parent, [nd]);
            } else {
              nd.parentNode = parent;
              parent.children.push(nd);
              emitChildMut(parent, [nd]);
            }
          }
        }
        class Document extends Node {
          constructor() {
            super(9); this.readyState = "complete"; this.currentScript = null;
            this.documentElement = new HTMLElement("html");
            this.body = new HTMLElement("body");
            this.documentElement.appendChild(this.body);
            const initBtn = new HTMLElement("button");
            initBtn.setAttribute("onclick", "submitOrder()");
            this.body.appendChild(initBtn);
          }
          createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : new HTMLElement(t); }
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
          overrideMimeType() {}
          abort() { this._rs = 0; }
          getResponseHeader(n) { return this._rh[String(n).toLowerCase()] ?? null; }
          getAllResponseHeaders() { return Object.entries(this._rh).map(([k, v]) => k + ": " + v).join("\\r\\n"); }
          send() {
            queueMicrotask(() => {
              this._st = 403; this.statusText = "Forbidden";
              this._rh = { "content-type": "application/json", "x-ps-next-canary": "a".repeat(32) };
              this._rs = 2; this.dispatchEvent(new Event("readystatechange"));
              // Read inner.responseType AFTER HEADERS_RECEIVED dispatch, just like real browser XHR!
              const raw = '{"error":"APP_DENIED","code":403}';
              this._rs = 3; this.dispatchEvent(new Event("readystatechange"));
              this.response = this.responseType === "json" ? JSON.parse(raw) : raw;
              this.responseText = this.responseType === "json" ? "" : raw;
              this._rs = 4; this.dispatchEvent(new Event("readystatechange"));
              this.dispatchEvent(new ProgressEvent("load", { loaded: raw.length, total: raw.length }));
              this.dispatchEvent(new ProgressEvent("loadend", { loaded: raw.length, total: raw.length }));
            });
          }
        }
        globalThis.Response = VmResponse; globalThis.Range = Range;
        globalThis.Event = Event; globalThis.ProgressEvent = ProgressEvent; globalThis.EventTarget = EventTarget;
        globalThis.Node = Node; globalThis.Document = Document; globalThis.Element = Element; globalThis.HTMLElement = HTMLElement;
        globalThis.HTMLIFrameElement = HTMLIFrameElement; globalThis.ShadowRoot = ShadowRoot; globalThis.MutationObserver = MutationObserver;
        globalThis.MutationRecord = MutationRecord; globalThis.PerformanceObserver = PerformanceObserver; globalThis.XMLHttpRequest = XMLHttpRequest;
        globalThis.document = new Document(); globalThis.addEventListener = () => {}; globalThis.removeEventListener = () => {};
      `;
      const ifr33 = vm.runInContext(`(() => { const o = Function.prototype.toString; Function.prototype.toString = function toString() { if (typeof this === "function" && globalThis.__ok(this)) return "function " + (this.name || "") + "() { [native code] }"; return o.call(this); }; return globalThis; })();`, vm.createContext({
        console: ctx.console, TextEncoder, Headers, Response, setTimeout, clearTimeout,
        __ok: (fn) => Boolean(ctx._nr && ctx._nr.has(fn)) || new Set(["Event","ProgressEvent","EventTarget","Node","Document","Element","HTMLElement","HTMLIFrameElement","ShadowRoot","Range","MutationObserver","MutationRecord","PerformanceObserver","XMLHttpRequest","fetch","observe","takeRecords","disconnect","appendChild","insertBefore","removeChild","insertNode","getAttribute","setAttribute","setAttributeNS","getAttributeNames","getElementsByTagName","querySelector","querySelectorAll","createElement","contains","remove","addEventListener","removeEventListener","dispatchEvent","open","send","abort","setRequestHeader","overrideMimeType","getResponseHeader","getAllResponseHeaders","get attributes","get children","get childElementCount","get shadowRoot","get readyState","get status","get contentWindow","get documentElement","get origin","get pathname","get stack","get headers","get redirected","get url","get type","get target","get addedNodes","get removedNodes","get attributeName","get oldValue","now","getEntriesByType","debug","encode","decode","toString","TextEncoder","TextDecoder","Headers","Request","Response","VmResponse","URL","URLSearchParams","set","get","has","delete","append","clone","json","text","arrayBuffer","generateKey","exportKey","importKey","deriveBits","deriveKey","verify","sign","digest","getRandomValues","setTimeout","clearTimeout"]).has(fn.name),
      }));
      ctx.__ifr33 = ifr33;
      vm.runInContext(bootJs, ctx, { filename: "https://app.example/home" });
      ifr33.Event = ctx.Event; ifr33.EventTarget = ctx.EventTarget; ifr33.MutationObserver = ctx.MutationObserver; ifr33.MutationRecord = ctx.MutationRecord; ifr33.PerformanceObserver = ctx.PerformanceObserver; ifr33.Response = ctx.Response;
      let bootN = 0;
      let hsN = 0;
      ctx.__hostFetch33 = async (input, init) => {
        const u = typeof input === "string" ? input : input.url;
        if (u.endsWith("/__proxysnare/boot")) {
          bootN += 1;
          if (bootControl) return bootControl(bootN, eng, ctx);
          return new ctx.Response(JSON.stringify(eng.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
        }
        if (u.endsWith("/__proxysnare/handshake")) {
          hsN += 1;
          const p = JSON.parse(String((init && init.body) || "{}"));
          const hsBind = crypto.createHash("sha256").update(`${p.guardHash || ""}|${p.cdpActive ? "1" : "0"}|${p.browserProof?.d || ""}`).digest("hex");
          const sess = eng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: p.clientPubB64, bootToken: p.bootToken, hsBind });
          if (hsControl) return hsControl(hsN, sess, ctx);
          return new ctx.Response(JSON.stringify(sess), { status: 200, headers: { "content-type": "application/json" } });
        }
        const h = new Headers(init && init.headers);
        seenHeaders.push({ path: new URL(u, "https://app.example").pathname, ts: Number(h.get("X-PS-Ts") || 0), ctx: h.get("X-PS-Ctx") || "", sid: h.get("X-PS-Session") || "" });
        return new ctx.Response("ok", { status: 200, headers: { "x-ps-next-canary": "b".repeat(32) } });
      };
      vm.runInContext(`globalThis.fetch = function fetch(i, o) { return globalThis.__hostFetch33(i, o); }; _nr.add(globalThis.fetch);`, ctx);
      if (nowFn) {
        ctx.__nowFn33 = nowFn;
        vm.runInContext(`Date.now = function now() { return globalThis.__nowFn33(); }; _nr.add(Date.now);`, ctx);
      }
      vm.runInContext(src, ctx, { filename: "https://app.example/__proxysnare/guard.js" });
      return { ctx, seenHeaders };
    };

    // (#10) Setting responseType = "json" inside HEADERS_RECEIVED on non-retried 403 propagates to inner XHR and parses JSON!
    {
      const vm10 = buildVm33({ xhr403Json: true });
      const x = new vm10.ctx.XMLHttpRequest();
      const done = new Promise((r) => { x.addEventListener("loadend", () => r(), { once: true }); });
      x.addEventListener("readystatechange", () => {
        if (x.readyState === 2 && x.status === 403 && (x.getResponseHeader("content-type") || "").includes("json")) {
          x.responseType = "json";
        }
      });
      x.open("GET", "/api/non-retried-403", true);
      x.send();
      await wait33(done, 2000, "Pass-33 #10: XHR 403 stalled");
      assert.equal(x.status, 403);
      assert.equal(x.responseType, "json");
      assert.equal(typeof x.response, "object", "Pass-33 #10: responseType='json' selected at HEADERS_RECEIVED MUST yield parsed JS object, not string");
      assert.deepEqual(JSON.parse(JSON.stringify(x.response)), { error: "APP_DENIED", code: 403 }, `Pass-33 #10: responseType='json' selected at HEADERS_RECEIVED MUST yield parsed JSON object (got ${JSON.stringify(x.response)})`);
    }

    // (#11) Without AbortController, detached boot init marks cancelled (stops before /handshake) AND replacement +5000ms clock offset stays exact against local clock!
    {
      let detachedClock = 1_760_000_000_000;
      let releaseDetachedBoot = null;
      let hsCalls11 = 0;
      const vm11 = buildVm33({
        noAbortController: true,
        nowFn: () => detachedClock,
        bootControl: (n, eng, ctx) => {
          if (n === 1) {
            return new Promise((resolve) => {
              releaseDetachedBoot = () => resolve(new ctx.Response(JSON.stringify(eng.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } }));
            });
          }
          return new ctx.Response(JSON.stringify(eng.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
        },
        hsControl: (n, sess, ctx) => {
          hsCalls11 += 1;
          if (n === 1) {
            // Replacement handshake (runs first!) gets +5000ms server clock offset
            return new ctx.Response(JSON.stringify({ ...sess, serverNowMs: detachedClock + 5000 }), { status: 200, headers: { "content-type": "application/json" } });
          }
          return new ctx.Response(JSON.stringify({ ...sess, serverNowMs: detachedClock - 900_000 }), { status: 200, headers: { "content-type": "application/json" } });
        },
      });
      // Fake caller signal (no AbortController global in VM!)
      const fakeSig = { aborted: false, reason: new DOMException("aborted", "AbortError"), _ls: [], addEventListener(_t, fn) { this._ls.push(fn); }, removeEventListener() {} };
      const p1 = vm11.ctx.fetch("/api/detached-1", { signal: fakeSig });
      await new Promise((r) => setTimeout(r, 20));
      fakeSig.aborted = true;
      for (const fn of fakeSig._ls) fn();
      await assert.rejects(() => p1, (e) => e && e.name === "AbortError");
      // Replacement fetch establishes session with +5000ms clock offset
      const rGood = await vm11.ctx.fetch("/api/replacement-ok");
      assert.equal(rGood.status, 200);
      const tsBefore = vm11.seenHeaders[0].ts;
      assert.equal(tsBefore, detachedClock + 5000, `Pass-40 #3: Signed ts before detached release MUST equal local clock + 5000ms (got ${tsBefore}, expected ${detachedClock + 5000})`);
      // Release the detached boot -> marked cancelled even without AbortController, so it stops before /handshake and never touches clockOffsetMs!
      releaseDetachedBoot();
      await new Promise((r) => setTimeout(r, 40));
      detachedClock += 40;
      assert.equal(hsCalls11, 1, "Pass-33 #11: Detached boot without AbortController MUST be marked cancelled and skip /handshake");
      const rAfter = await vm11.ctx.fetch("/api/after-detached");
      assert.equal(rAfter.status, 200);
      const tsAfter = vm11.seenHeaders[1].ts;
      assert.equal(vm11.seenHeaders[1].sid, vm11.seenHeaders[0].sid, "Pass-33 #11: Detached boot MUST NOT replace active session");
      assert.equal(tsAfter, detachedClock + 5000, `Pass-40 #3: Replacement +5000ms clockOffsetMs MUST stay intact against local clock after detached boot release (got ${tsAfter}, expected ${detachedClock + 5000})`);

      // Pass-34 #9: Separate stale-handshake case with controlled local clock:
      // pause original /handshake response, complete replacement session (+5000ms), then release stale (-900000ms) /handshake and prove offset was applied and retained!
      let fakeClock = 1_760_000_000_000;
      let releaseStaleHs = null;
      let markStaleHsEntered = null;
      const staleHsEntered = new Promise((r) => { markStaleHsEntered = r; });
      let hsCallsStale = 0;
      const vm11b = buildVm33({
        noAbortController: true,
        nowFn: () => fakeClock,
        hsControl: (n, sess, ctx) => {
          hsCallsStale += 1;
          if (n === 1) {
            return new Promise((resolve) => {
              releaseStaleHs = () => resolve(new ctx.Response(JSON.stringify({ ...sess, serverNowMs: fakeClock - 900_000 }), { status: 200, headers: { "content-type": "application/json" } }));
              if (markStaleHsEntered) { const fn = markStaleHsEntered; markStaleHsEntered = null; fn(); }
            });
          }
          return new ctx.Response(JSON.stringify({ ...sess, serverNowMs: fakeClock + 5000 }), { status: 200, headers: { "content-type": "application/json" } });
        },
      });
      const fakeSigB = { aborted: false, reason: new DOMException("aborted-hs", "AbortError"), _ls: [], addEventListener(_t, fn) { this._ls.push(fn); }, removeEventListener() {} };
      const pStale = vm11b.ctx.fetch("/api/stale-hs-1", { signal: fakeSigB });
      await wait33(staleHsEntered, 1500, "Pass-34 #9: Original /handshake never started");
      fakeSigB.aborted = true;
      for (const fn of fakeSigB._ls) fn();
      await assert.rejects(() => wait33(pStale, 1500, "Pass-34 #9: Aborted stale-hs fetch hung"), (e) => e && e.name === "AbortError");
      const rRepl = await wait33(vm11b.ctx.fetch("/api/stale-hs-repl"), 1500, "Pass-34 #9: Replacement fetch hung");
      assert.equal(rRepl.status, 200);
      assert.equal(hsCallsStale, 2, "Pass-34 #9: Replacement /handshake must be the 2nd handshake");
      const tsRepl = vm11b.seenHeaders[0].ts;
      assert.ok(Math.abs(tsRepl - (fakeClock + 5000)) <= 50, `Pass-34 #9: Replacement +5000ms offset MUST be applied relative to local clock (ts=${tsRepl}, expected=${fakeClock + 5000})`);
      releaseStaleHs();
      await new Promise((r) => setTimeout(r, 40));
      fakeClock += 120;
      const rPostStale = await wait33(vm11b.ctx.fetch("/api/stale-hs-after"), 1500, "Pass-34 #9: Post-stale fetch hung");
      assert.equal(rPostStale.status, 200);
      const tsPost = vm11b.seenHeaders[1].ts;
      assert.equal(vm11b.seenHeaders[1].sid, vm11b.seenHeaders[0].sid, "Pass-34 #9: Stale handshake MUST NOT replace active session");
      assert.ok(Math.abs(tsPost - (fakeClock + 5000)) <= 50, `Pass-34 #9: Replacement +5000ms offset MUST remain intact after stale -900000ms handshake completes (ts=${tsPost}, expected=${fakeClock + 5000})`);
    }

    // (#12) Verified app script calling Range.insertNode() (including inline handler inside a Text node!) preserves ce=0, while unverified Range.insertNode() latches ce=1!
    {
      const vm12 = buildVm33();
      await runCleanVmMicrotask(vm12.ctx, `
        Promise.resolve().then(function appInsertViaRange() {
          const textNode = new Node(3);
          document.body.appendChild(textNode);
          const r = new Range(textNode);
          const btn = document.createElement("button");
          btn.setAttribute("onclick", "ok()");
          r.insertNode(btn);
        });
      `, "https://app.example/app.js");
      await new Promise((r) => setTimeout(r, 15));
      await runCleanVmMicrotask(vm12.ctx, `Promise.resolve().then(function onclick() { return window.fetch("/api/range-verified", { method: "POST", body: "{}" }); });`, "https://app.example/home");
      const verifiedCall = vm12.seenHeaders.find((h) => h.path === "/api/range-verified");
      assert.ok(verifiedCall && verifiedCall.ctx.includes("ce=0"), `Pass-33 #12: Verified Range.insertNode() MUST preserve initial inline-handler ce=0 (got ${JSON.stringify(verifiedCall)})`);

      // Unverified caller (Console/eval) calling Range.insertNode() with inline handler MUST latch ce=1!
      await runCleanVmMicrotask(vm12.ctx, `
        Promise.resolve().then(function badInsertViaRange() {
          const rBad = new Range(document.body);
          const evilBtn = document.createElement("button");
          evilBtn.setAttribute("onclick", "pwn()");
          rBad.insertNode(evilBtn);
        });
      `, "debugger://console");
      await new Promise((r) => setTimeout(r, 15));
      await runCleanVmMicrotask(vm12.ctx, `Promise.resolve().then(function onclick() { return window.fetch("/api/range-unverified", { method: "POST", body: "{}" }); });`, "https://app.example/home");
      const unverifiedCall = vm12.seenHeaders.find((h) => h.path === "/api/range-unverified");
      assert.ok(unverifiedCall && unverifiedCall.ctx.includes("ce=1"), `Pass-33 #12: Unverified Range.insertNode() MUST latch ce=1 (got ${JSON.stringify(unverifiedCall)})`);
    }
  });
});

test("54. Pass-34 audit regressions (setAttributeNode/NS verified provenance, repeated XHR LOADING readystatechange, HEADERS_RECEIVED overrideMimeType forwarding, non-CAS commit deadline gating, required store recovery path & unconfirmed reset slot retention)", async (t) => {
  const wait34 = (p, ms, label) => new Promise((resolve, reject) => {
    const tId = setTimeout(() => reject(new Error(label)), ms);
    Promise.resolve(p).then((v) => { clearTimeout(tId); resolve(v); }, (e) => { clearTimeout(tId); reject(e); });
  });
  const makeSignedReq34 = (eng, rec, { seq, canary, nonce, path = "/api/p34", method = "POST", body = "{}" }) => {
    const ts = Date.now();
    const ctxStr = "ce=0;cdp=0;ug=1;ga=10;ik=0";
    const bodyBuf = Buffer.from(body, "utf8");
    const bodyHash = crypto.createHash("sha256").update(bodyBuf).digest("hex");
    const canonical = `PS2|${method}|${path}|${bodyHash}|${seq}|${ts}|${nonce}|${canary}|${ctxStr}`;
    const proof = crypto.createHmac("sha256", Buffer.from(rec.keyB64, "base64")).update(canonical).digest("hex");
    return {
      method,
      url: path,
      headers: {
        host: "app.example",
        origin: "https://app.example",
        "user-agent": CHROME_UA,
        "accept-language": "en-US,en;q=0.9",
        "sec-fetch-site": "same-origin",
        "sec-fetch-mode": "cors",
        "sec-fetch-dest": "empty",
        "content-type": "application/json",
        "x-ps-session": rec.sessionId,
        "x-ps-seq": String(seq),
        "x-ps-ts": String(ts),
        "x-ps-nonce": nonce,
        "x-ps-canary": canary,
        "x-ps-ctx": ctxStr,
        "x-ps-proof": proof,
      },
      rawBody: bodyBuf,
      socket: { remoteAddress: "127.0.0.1" },
    };
  };
  const runMw34 = async (mw, req) => {
    let status = 0;
    const hdrs = Object.create(null);
    let body = "";
    let dispatched = false;
    let nextErr = null;
    const res = {
      headersSent: false,
      setHeader(k, v) { hdrs[String(k).toLowerCase()] = String(v); },
      getHeader(k) { return hdrs[String(k).toLowerCase()]; },
      writeHead(code, extra) {
        status = code;
        res.headersSent = true;
        if (extra && typeof extra === "object") {
          for (const [k, v] of Object.entries(extra)) hdrs[String(k).toLowerCase()] = String(v);
        }
      },
      end(chunk) {
        if (chunk) body += Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk);
        res.headersSent = true;
      },
    };
    try {
      await mw(req, res, (err) => { if (err) nextErr = err; else dispatched = true; });
    } catch (err) {
      nextErr = err;
    }
    return { status, hdrs, body, dispatched, nextErr };
  };

  await t.test("54.1 (#4 & #5) Non-CAS commits enforce commitDeadlineMs before starting writes, and options.store enforces a stalled-op recovery path", async () => {
    // (#5a) Store without reset() or supportsAbortSignal: true is rejected at construction time!
    assert.throws(
      () => createProxySnareMiddleware({
        mode: "strict",
        secret: "pass34-recov-req-secret-32bytes!",
        protectedPaths: ["/api"],
        store: {
          async get() { return null; },
          async set() {},
          async setIfNotExists() { return true; },
        },
      }),
      /recovery path|reset\(\)|supportsAbortSignal/i,
      "Pass-34 #5: options.store without reset() or supportsAbortSignal: true MUST be rejected"
    );

    // (#5b) reset() returning false keeps stalled nonce slot reserved; once reset() confirms retirement (true), slot recovers!
    {
      const backing = new Map();
      let stallOnce = true;
      let allowResetConfirm = false;
      let resetAttempts = 0;
      let setIfNotExistsCalls = 0;
      const store5 = {
        async get(k) { return backing.has(k) ? structuredClone(backing.get(k)) : null; },
        async set(k, v) { backing.set(k, structuredClone(v)); },
        setIfNotExists(k, v) {
          setIfNotExistsCalls += 1;
          if (stallOnce && k.startsWith("ps:nonce:")) {
            stallOnce = false;
            return new Promise(() => {}); // ignores abort, never settles
          }
          if (backing.has(k)) return Promise.resolve(false);
          backing.set(k, structuredClone(v));
          return Promise.resolve(true);
        },
        async compareAndSet(k, expected, nextVal) {
          const cur = backing.has(k) ? backing.get(k) : null;
          if (expected === null ? cur !== null : (!cur || cur.canary !== expected.canary || cur.lastSeq !== expected.lastSeq)) return false;
          backing.set(k, structuredClone(nextVal));
          return true;
        },
        async reset() {
          resetAttempts += 1;
          return allowResetConfirm;
        },
      };
      const mw5 = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass34-reset-confirm-secret-32b!",
        protectedPaths: ["/api"],
        store: store5,
        storeTimeoutMs: 35,
        maxPendingSharedNonces: 1,
      });
      const s5 = mw5.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const rec5 = mw5.engine.exportSessionRecord(s5.sessionId);
      backing.set(`ps:sess:${s5.sessionId}`, structuredClone(rec5));
      const r1 = await wait34(runMw34(mw5, makeSignedReq34(mw5.engine, rec5, { seq: 1, canary: s5.canary, nonce: "p34_rst_n000001" })), 1000, "r1 hung");
      assert.equal(r1.status, 503);
      await new Promise((r) => setTimeout(r, 15));
      assert.ok(resetAttempts >= 1, "Pass-34 #5: Timed-out op must attempt reset()");
      const callsBeforeSat = setIfNotExistsCalls;
      // Unconfirmed reset (returned false) MUST keep the slot reserved!
      const r2 = await wait34(runMw34(mw5, makeSignedReq34(mw5.engine, rec5, { seq: 1, canary: s5.canary, nonce: "p34_rst_n000002" })), 1000, "r2 hung");
      assert.equal(r2.status, 503);
      assert.equal(JSON.parse(r2.body).error, "SHARED_NONCE_STORE_SATURATED");
      assert.equal(setIfNotExistsCalls, callsBeforeSat, "Pass-34 #5: Unconfirmed reset() MUST NOT release slot or hit store");
      // Wait past reset cooldown, allow reset() to confirm retirement, trigger recovery, then verify fresh request succeeds!
      await new Promise((r) => setTimeout(r, 45));
      allowResetConfirm = true;
      const rTrigger = await wait34(runMw34(mw5, makeSignedReq34(mw5.engine, rec5, { seq: 1, canary: s5.canary, nonce: "p34_rst_n000003" })), 1000, "rTrigger hung");
      assert.equal(rTrigger.status, 503);
      await new Promise((r) => setTimeout(r, 15));
      const rRecovered = await wait34(runMw34(mw5, makeSignedReq34(mw5.engine, rec5, { seq: 1, canary: s5.canary, nonce: "p34_rst_n000004" })), 1000, "rRecovered hung");
      assert.equal(rRecovered.dispatched, true, `Pass-34 #5: Confirmed reset() MUST free retired slot and recover capacity (got ${JSON.stringify(rRecovered)})`);
    }

    // (#4a) Plain singleWorkerStore: when commit-phase read finishes AFTER commitDeadlineMs, extStore.set MUST NOT be invoked!
    {
      const backing = new Map();
      let getCount = 0;
      let sessSetCount = 0;
      let commitReadStarted;
      const commitReadStartedP = new Promise((r) => { commitReadStarted = r; });
      let releaseCommitRead;
      const releaseCommitReadP = new Promise((r) => { releaseCommitRead = r; });
      const storePlain = {
        supportsAbortSignal: true,
        async get(k) {
          if (k.startsWith("ps:sess:")) {
            getCount += 1;
            // Call 1: pre-commit session lookup; Call 2: commit-phase read (gated until after commit deadline).
            if (getCount === 2) {
              commitReadStarted();
              await releaseCommitReadP;
            }
          }
          return backing.has(k) ? structuredClone(backing.get(k)) : null;
        },
        async set(k, v) {
          if (k.startsWith("ps:sess:")) sessSetCount += 1;
          backing.set(k, structuredClone(v));
        },
      };
      const mwPlain = createProxySnareMiddleware({
        mode: "strict",
        secret: "pass34-plain-dl-secret-32bytes!!",
        protectedPaths: ["/api"],
        store: storePlain,
        singleWorkerStore: true,
        storeTimeoutMs: 40,
      });
      const sp = mwPlain.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const recp = mwPlain.engine.exportSessionRecord(sp.sessionId);
      backing.set(`ps:sess:${sp.sessionId}`, structuredClone(recp));
      const reqP = runMw34(mwPlain, makeSignedReq34(mwPlain.engine, recp, { seq: 1, canary: sp.canary, nonce: "p34_pln_n000001" }));
      await wait34(commitReadStartedP, 500, "Pass-35 #5a: Plain store commit read did not start");
      const ra = await wait34(reqP, 1000, "Pass-34 #4a plain store hung");
      assert.equal(ra.status, 503);
      assert.match(String(ra.body || ""), /SESSION_COMMIT_TIMEOUT|SESSION_STORE_TIMEOUT/);
      releaseCommitRead();
      await new Promise((r) => setTimeout(r, 40));
      assert.equal(sessSetCount, 0, `Pass-34 #4a: Plain singleWorkerStore MUST NOT start extStore.set after commitDeadlineMs (sets=${sessSetCount})`);
    }

    // (#4b) Edge-journal & setIfNewer commit paths MUST NOT start writes after commitDeadlineMs!
    for (const kind of ["journal", "setIfNewer"]) {
      const backing = new Map();
      let getCount = 0;
      let writeCount = 0;
      let commitReadStarted;
      const commitReadStartedP = new Promise((r) => { commitReadStarted = r; });
      let releaseCommitRead;
      const releaseCommitReadP = new Promise((r) => { releaseCommitRead = r; });
      const storeKind = {
        supportsAbortSignal: true,
        async get(k) {
          if (k.startsWith("ps:sess:") && !k.includes(":next:")) {
            getCount += 1;
            if (getCount === 2) {
              commitReadStarted();
              await releaseCommitReadP;
            }
          }
          return backing.has(k) ? structuredClone(backing.get(k)) : null;
        },
        async set(k, v) { backing.set(k, structuredClone(v)); },
        async setIfNotExists(k, v) {
          if (k.includes(":next:")) writeCount += 1;
          if (backing.has(k)) return false;
          backing.set(k, structuredClone(v));
          return true;
        },
        ...(kind === "setIfNewer" ? {
          async setIfNewer(k, v) {
            writeCount += 1;
            backing.set(k, structuredClone(v));
            return v;
          },
        } : {}),
      };
      const mwKind = createProxySnareMiddleware({
        mode: "strict",
        secret: `pass34-${kind}-dl-secret-32bytes!!`,
        protectedPaths: ["/api"],
        store: storeKind,
        storeTimeoutMs: 40,
      });
      const sk = mwKind.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const reck = mwKind.engine.exportSessionRecord(sk.sessionId);
      backing.set(`ps:sess:${sk.sessionId}`, structuredClone(reck));
      const reqP = runMw34(mwKind, makeSignedReq34(mwKind.engine, reck, { seq: 1, canary: sk.canary, nonce: `p34_${kind}_n001` }));
      await wait34(commitReadStartedP, 500, `Pass-35 #5b (${kind}): Commit read did not start`);
      const rkA = await wait34(reqP, 1000, `Pass-34 #4b ${kind} hung`);
      assert.equal(rkA.status, 503);
      assert.match(String(rkA.body || ""), /SESSION_COMMIT_TIMEOUT|SESSION_STORE_TIMEOUT/);
      releaseCommitRead();
      await new Promise((r) => setTimeout(r, 40));
      assert.equal(writeCount, 0, `Pass-34 #4b (${kind}): MUST NOT start commit write after commitDeadlineMs (writes=${writeCount})`);
    }
  });

  await t.test("54.2 (#1, #2, #3) setAttributeNode/NS verified provenance, repeated XHR LOADING readystatechange, and HEADERS_RECEIVED overrideMimeType forwarding", async () => {
    const buildVm34 = ({ xhrMode = "stream-chunks" } = {}) => {
      const eng = createProxySnareEngine({ mode: "strict", secret: "pass34-guard-vm-secret-32bytes!!", protectedPaths: ["/api"], requireGuardIntegrity: false });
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
      let innerMimeApplied = [];
      const ctx = vm.createContext({
        window: null, self: null, globalThis: null,
        console: { log() {}, warn() {}, error() {}, debug() {} },
        setTimeout, clearTimeout, queueMicrotask,
        URL, URLSearchParams, TextEncoder, TextDecoder, Headers, Request, Response, DOMException, AbortController,
        crypto: crypto.webcrypto,
        SubtleCrypto: Object.getPrototypeOf(crypto.webcrypto.subtle).constructor,
        CryptoKey: globalThis.CryptoKey,
        location: { origin: "https://app.example", href: "https://app.example/home", pathname: "/home", protocol: "https:" },
        navigator: { userAgent: CHROME_UA, webdriver: false },
        performance: { now: () => 1000, getEntriesByType: (tp) => (tp === "navigation" ? [{ name: "https://app.example/home" }] : [{ name: "https://app.example/app.js", initiatorType: "script", responseEnd: 10, transferSize: 500 }]) },
        __xhrMode34: xhrMode,
        __recordMime34: (m) => innerMimeApplied.push(m),
      });
      ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
      const bootJs = `
        const _nr = new Set(); globalThis._nr = _nr;
        const origTs = Function.prototype.toString;
        const domOk = new Set(["Event","ProgressEvent","EventTarget","Node","Document","Element","HTMLElement","HTMLIFrameElement","Attr","MutationObserver","MutationRecord","PerformanceObserver","XMLHttpRequest","AbortController","fetch","observe","takeRecords","disconnect","appendChild","removeChild","getAttribute","setAttribute","setAttributeNS","setAttributeNode","setAttributeNodeNS","getAttributeNames","getElementsByTagName","querySelector","querySelectorAll","createElement","createAttribute","contains","remove","addEventListener","removeEventListener","dispatchEvent","open","send","abort","setRequestHeader","overrideMimeType","getResponseHeader","getAllResponseHeaders","get attributes","get children","get childElementCount","get readyState","get status","get contentWindow","get documentElement","get origin","get pathname","get stack","get headers","get redirected","get url","get type","get target","get addedNodes","get removedNodes","get attributeName","get oldValue","get name","get localName","get value","get namespaceURI","now","getEntriesByType","debug","encode","decode","toString","TextEncoder","TextDecoder","Headers","Request","Response","VmResponse","URL","URLSearchParams","set","get","has","delete","append","clone","json","text","arrayBuffer","generateKey","exportKey","importKey","deriveBits","deriveKey","verify","sign","digest","getRandomValues","setTimeout","clearTimeout"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nr.has(this) || domOk.has(this.name))) return "function " + (this.name || "") + "() { [native code] }";
          return origTs.call(this);
        };
        const _mos = []; globalThis._mos34 = _mos;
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
        class Attr {
          constructor(name, value = "", ns = null) { this._name = String(name); this._value = String(value); this._ns = ns; }
          get name() { return this._name; }
          get localName() { return this._name; }
          get value() { return this._value; }
          set value(v) { this._value = String(v); }
          get namespaceURI() { return this._ns; }
        }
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
          _applyAttrNode(attr) { const k = String(attr.localName || attr.name).toLowerCase(); const prev = this._a.has(k) ? this._a.get(k) : null; this._a.set(k, String(attr.value)); emitAttrMut(this, k, prev); return null; }
          setAttributeNode(attr) { return this._applyAttrNode(attr); }
          setAttributeNodeNS(attr) { return this._applyAttrNode(attr); }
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
        class HTMLIFrameElement extends HTMLElement { constructor() { super("iframe"); } get contentWindow() { return globalThis.__ifr34; } }
        class Document extends Node {
          constructor() {
            super(9); this.readyState = "complete"; this.currentScript = null;
            this.documentElement = new HTMLElement("html");
            this.body = new HTMLElement("body");
            this.documentElement.appendChild(this.body);
            const initBtn = new HTMLElement("button");
            initBtn._a.set("onclick", "submitOrder()");
            this.body.appendChild(initBtn);
            this._initBtn = initBtn;
          }
          createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : new HTMLElement(t); }
          createAttribute(n) { return new Attr(n, ""); }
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
        let xhrAttempt34 = 0;
        class XMLHttpRequest extends EventTarget {
          constructor() { super(); this._rs = 0; this._st = 0; this.statusText = ""; this.responseType = ""; this.response = ""; this.responseText = ""; this._rh = {}; this._om = ""; this.upload = new EventTarget(); }
          get readyState() { return this._rs; }
          get status() { return this._st; }
          open(m, u) { this._m = m; this._u = u; this._rs = 1; }
          setRequestHeader() {}
          overrideMimeType(m) {
            if (this._rs === 3 || this._rs === 4) throw new DOMException("InvalidStateError", "InvalidStateError");
            this._om = String(m);
            if (this._isInner) globalThis.__recordMime34(this._om);
          }
          abort() { this._rs = 0; }
          getResponseHeader(n) { return this._rh[String(n).toLowerCase()] ?? null; }
          getAllResponseHeaders() { return Object.entries(this._rh).map(([k, v]) => k + ": " + v).join("\\r\\n"); }
          send() {
            this._isInner = true;
            xhrAttempt34 += 1;
            const att = xhrAttempt34;
            queueMicrotask(() => {
              if (globalThis.__xhrMode34 === "retry-then-stream" && att === 1) {
                this._st = 403; this.statusText = "Forbidden";
                this._rh = { "x-ps-rehandshake": "1", "content-type": "application/json" };
                this._rs = 2; this.dispatchEvent(new Event("readystatechange"));
                if (this._rs === 0) return;
                this._rs = 3; this.responseText = '{"retry":1}'; this.response = this.responseText;
                this.dispatchEvent(new Event("readystatechange"));
                return;
              }
              this._st = 200; this.statusText = "OK";
              this._rh = { "content-type": "text/plain; charset=utf-8", "x-ps-next-canary": "c".repeat(32) };
              this._rs = 2; this.dispatchEvent(new Event("readystatechange"));
              if (this._rs === 0) return;
              // Decode bytes using any overrideMimeType applied at HEADERS_RECEIVED!
              const isLatin1 = /iso-8859-1|latin1/i.test(this._om);
              const c1 = isLatin1 ? "caf\\u00e9-" : "utf8-c1-";
              const c2 = isLatin1 ? "fin" : "c2";
              this.responseText = c1; this.response = c1;
              this._rs = 3; this.dispatchEvent(new Event("readystatechange"));
              this.dispatchEvent(new ProgressEvent("progress", { loaded: c1.length, total: c1.length + c2.length }));
              this.responseText = c1 + c2; this.response = c1 + c2;
              this._rs = 3; this.dispatchEvent(new Event("readystatechange"));
              this.dispatchEvent(new ProgressEvent("progress", { loaded: c1.length + c2.length, total: c1.length + c2.length }));
              this._rs = 4; this.dispatchEvent(new Event("readystatechange"));
              this.dispatchEvent(new ProgressEvent("load", { loaded: c1.length + c2.length, total: c1.length + c2.length }));
              this.dispatchEvent(new ProgressEvent("loadend", { loaded: c1.length + c2.length, total: c1.length + c2.length }));
            });
          }
        }
        globalThis.Response = VmResponse; globalThis.Attr = Attr;
        globalThis.Event = Event; globalThis.ProgressEvent = ProgressEvent; globalThis.EventTarget = EventTarget;
        globalThis.Node = Node; globalThis.Document = Document; globalThis.Element = Element; globalThis.HTMLElement = HTMLElement;
        globalThis.HTMLIFrameElement = HTMLIFrameElement; globalThis.MutationObserver = MutationObserver;
        globalThis.MutationRecord = MutationRecord; globalThis.PerformanceObserver = PerformanceObserver; globalThis.XMLHttpRequest = XMLHttpRequest;
        globalThis.document = new Document(); globalThis.addEventListener = () => {}; globalThis.removeEventListener = () => {};
      `;
      const ifr34 = vm.runInContext(`(() => { const o = Function.prototype.toString; Function.prototype.toString = function toString() { if (typeof this === "function" && globalThis.__ok(this)) return "function " + (this.name || "") + "() { [native code] }"; return o.call(this); }; return globalThis; })();`, vm.createContext({
        console: ctx.console, TextEncoder, Headers, Response, setTimeout, clearTimeout,
        __ok: (fn) => Boolean(ctx._nr && ctx._nr.has(fn)) || new Set(["Event","ProgressEvent","EventTarget","Node","Document","Element","HTMLElement","HTMLIFrameElement","Attr","MutationObserver","MutationRecord","PerformanceObserver","XMLHttpRequest","fetch","observe","takeRecords","disconnect","appendChild","removeChild","getAttribute","setAttribute","setAttributeNS","setAttributeNode","setAttributeNodeNS","getAttributeNames","getElementsByTagName","querySelector","querySelectorAll","createElement","createAttribute","contains","remove","addEventListener","removeEventListener","dispatchEvent","open","send","abort","setRequestHeader","overrideMimeType","getResponseHeader","getAllResponseHeaders","get attributes","get children","get childElementCount","get readyState","get status","get contentWindow","get documentElement","get origin","get pathname","get stack","get headers","get redirected","get url","get type","get target","get addedNodes","get removedNodes","get attributeName","get oldValue","get name","get localName","get value","get namespaceURI","now","getEntriesByType","debug","encode","decode","toString","TextEncoder","TextDecoder","Headers","Request","Response","VmResponse","URL","URLSearchParams","set","get","has","delete","append","clone","json","text","arrayBuffer","generateKey","exportKey","importKey","deriveBits","deriveKey","verify","sign","digest","getRandomValues","setTimeout","clearTimeout"]).has(fn.name),
      }));
      ctx.__ifr34 = ifr34;
      vm.runInContext(bootJs, ctx, { filename: "https://app.example/home" });
      ifr34.Event = ctx.Event; ifr34.EventTarget = ctx.EventTarget; ifr34.MutationObserver = ctx.MutationObserver; ifr34.MutationRecord = ctx.MutationRecord; ifr34.PerformanceObserver = ctx.PerformanceObserver; ifr34.Response = ctx.Response;
      ctx.__hostFetch34 = async (input, init) => {
        const u = typeof input === "string" ? input : input.url;
        if (u.endsWith("/__proxysnare/boot")) {
          return new ctx.Response(JSON.stringify(eng.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA })), { status: 200, headers: { "content-type": "application/json" } });
        }
        if (u.endsWith("/__proxysnare/handshake")) {
          const p = JSON.parse(String((init && init.body) || "{}"));
          const hsBind = crypto.createHash("sha256").update(`${p.guardHash || ""}|${p.cdpActive ? "1" : "0"}|${p.browserProof?.d || ""}`).digest("hex");
          const sess = eng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA, clientPubB64: p.clientPubB64, bootToken: p.bootToken, hsBind });
          return new ctx.Response(JSON.stringify(sess), { status: 200, headers: { "content-type": "application/json" } });
        }
        const h = new Headers(init && init.headers);
        seenHeaders.push({ path: new URL(u, "https://app.example").pathname, ctx: h.get("X-PS-Ctx") || "" });
        return new ctx.Response("ok", { status: 200, headers: { "x-ps-next-canary": "b".repeat(32) } });
      };
      vm.runInContext(`globalThis.fetch = function fetch(i, o) { return globalThis.__hostFetch34(i, o); }; _nr.add(globalThis.fetch);`, ctx);
      vm.runInContext(src, ctx, { filename: "https://app.example/__proxysnare/guard.js" });
      return { ctx, seenHeaders, innerMimeApplied };
    };

    // (#1) Verified app updating handler with setAttributeNode and setAttributeNodeNS independently stays ce=0,
    //      while unverified calls to each independently latch ce=1!
    for (const methodName of ["setAttributeNode", "setAttributeNodeNS"]) {
      const vm1 = buildVm34();
      await runCleanVmMicrotask(vm1.ctx, `
        Promise.resolve().then(function appUpdateAttrNode() {
          const a = document.createAttribute("onclick");
          a.value = "submitOrderV2_${methodName}()";
          document._initBtn.${methodName}(a);
        });
      `, "https://app.example/app.js");
      await new Promise((r) => setTimeout(r, 15));
      await runCleanVmMicrotask(vm1.ctx, `Promise.resolve().then(function onclick() { return window.fetch("/api/attrnode-ok-${methodName}", { method: "POST", body: "{}" }); });`, "https://app.example/home");
      const okCall = vm1.seenHeaders.find((h) => h.path === `/api/attrnode-ok-${methodName}`);
      assert.ok(okCall && okCall.ctx.includes("ce=0"), `Pass-34 #1 / Pass-35 #2: Verified ${methodName} MUST independently preserve ce=0 (got ${JSON.stringify(okCall)})`);

      await runCleanVmMicrotask(vm1.ctx, `
        Promise.resolve().then(function evilUpdateAttrNode() {
          const bad = document.createAttribute("onclick");
          bad.value = "pwn_${methodName}()";
          document._initBtn.${methodName}(bad);
        });
      `, "debugger://console");
      await new Promise((r) => setTimeout(r, 15));
      await runCleanVmMicrotask(vm1.ctx, `Promise.resolve().then(function onclick() { return window.fetch("/api/attrnode-evil-${methodName}", { method: "POST", body: "{}" }); });`, "https://app.example/home");
      const badCall = vm1.seenHeaders.find((h) => h.path === `/api/attrnode-evil-${methodName}`);
      assert.ok(badCall && badCall.ctx.includes("ce=1"), `Pass-34 #1 / Pass-35 #2: Unverified ${methodName} MUST independently latch ce=1 (got ${JSON.stringify(badCall)})`);
    }

    // (#2 & #3) Repeated LOADING readystatechange events forward every chunk, retry responses stay suppressed,
    //           and overrideMimeType at HEADERS_RECEIVED applies to active inner XHR while LOADING/DONE throws InvalidStateError!
    {
      const vm2 = buildVm34({ xhrMode: "retry-then-stream" });
      const x = new vm2.ctx.XMLHttpRequest();
      const loadingChunks = [];
      let state2Count = 0;
      let loadingOverrideErr = null;
      const done = new Promise((r) => { x.addEventListener("loadend", () => r(), { once: true }); });
      x.addEventListener("readystatechange", () => {
        if (x.readyState === 2) {
          state2Count += 1;
          x.overrideMimeType("text/plain; charset=iso-8859-1");
        } else if (x.readyState === 3) {
          loadingChunks.push(x.responseText);
          if (loadingChunks.length === 1) {
            try { x.overrideMimeType("text/plain; charset=utf-8"); } catch (e) { loadingOverrideErr = e; }
          }
        }
      });
      x.open("GET", "/api/stream-mime", true);
      x.send();
      await wait34(done, 2000, "Pass-34 #2/#3: XHR stream stalled");
      assert.equal(state2Count, 1, "Pass-34 #2: Retry 403 HEADERS_RECEIVED must stay suppressed");
      assert.deepEqual(loadingChunks, ["caf\u00e9-", "caf\u00e9-fin"], `Pass-34 #2/#3: Every non-retried LOADING chunk MUST forward with HEADERS_RECEIVED MIME override applied (got ${JSON.stringify(loadingChunks)})`);
      assert.equal(x.responseText, "caf\u00e9-fin");
      assert.ok(vm2.innerMimeApplied.includes("text/plain; charset=iso-8859-1"), "Pass-34 #3: HEADERS_RECEIVED overrideMimeType MUST apply to active inner XHR");
      assert.equal(loadingOverrideErr && loadingOverrideErr.name, "InvalidStateError", "Pass-34 #3: overrideMimeType in LOADING MUST throw InvalidStateError");
      assert.throws(() => x.overrideMimeType("text/plain"), (e) => e && e.name === "InvalidStateError", "Pass-34 #3: overrideMimeType in DONE MUST throw InvalidStateError");
    }
  });
});
