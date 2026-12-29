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
  compileNaturalLanguage,
} = require("../src/index.js");

const {
  vm,
  CHROME_UA,
  makeBrowserHeaders,
} = require("./helpers.js");

test("6. NL CLI compiler fixes, browser guard syntax and PS_ECDH_V2 + PoW", async () => {
  // Slashes in English prose ("caido/burp") must NOT hijack --paths!
  const pSlash = compileNaturalLanguage("block caido/burp repeater on http://localhost:3000 on port 8099 behind nginx");
  assert.equal(pSlash.intent, "protect");
  assert.equal(pSlash.options.mode, "strict");
  assert.equal(pSlash.options.port, 8099);
  assert.deepEqual(pSlash.options.protectedPaths, ["/api"]);
  assert.equal(pSlash.options.trustProxy, "127.0.0.1");

  // Negated block & observe mode compile safely to monitor (NEVER strict!)
  assert.equal(compileNaturalLanguage("don't block burp, observe http://localhost:3000").options.mode, "monitor");
  assert.equal(compileNaturalLanguage("start monitoring http://localhost:3000").options.mode, "monitor");
  assert.equal(compileNaturalLanguage("audit and block burp on http://localhost:3000").options.mode, "strict");
  assert.equal(compileNaturalLanguage("protect /api in balanced mode and audit replays on http://localhost:3000").options.mode, "balanced");
  assert.equal(compileNaturalLanguage("block reverse proxy on http://localhost:3000").options.trustProxy, "");
  assert.equal(compileNaturalLanguage("protect my app (http://localhost:3000)").options.target, "http://localhost:3000");
  assert.throws(() => compileNaturalLanguage("protect ftp://127.0.0.1:21"));
  assert.throws(() => compileNaturalLanguage("demo on port 99999"));

  // Browser guard parses cleanly as valid JS even with RegExp in protectedPaths and initialBoot
  new Function(
    buildBrowserGuardScript({
      protectedPaths: ["/api", /^\/v\d+\/pay/i],
      initialBoot: { bootToken: "a".repeat(32) + "." + "b".repeat(32), challenge: "c".repeat(32), difficulty: 10, exp: Date.now() + 60_000 },
    })
  );

  // Node WebCrypto ECDH <-> ProxySnare engine P-256 ECDH + HKDF-SHA256 exact bit-for-bit key agreement!
  const subtle = crypto.webcrypto.subtle;
  const kp = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  const clientPubB64 = Buffer.from(await subtle.exportKey("raw", kp.publicKey)).toString("base64");
  const ecdhEng = createProxySnareEngine({ mode: "strict", protectedPaths: ["/api/"] });
  const hs6 = ecdhEng.issueSession({ userAgent: "Mozilla/5.0 Chrome/158.0", clientPubB64 });
  assert.equal(hs6.protocol, "PS_ECDH_V2");
  assert.equal("sessionKeyHex" in hs6, false);
  const serverPubKey = await subtle.importKey(
    "raw",
    Buffer.from(hs6.serverPubB64, "base64"),
    { name: "ECDH", namedCurve: "P-256" },
    false,
    []
  );
  const sharedBits = await subtle.deriveBits({ name: "ECDH", public: serverPubKey }, kp.privateKey, 256);
  const hkdfKey = await subtle.importKey("raw", sharedBits, "HKDF", false, ["deriveKey"]);
  const info = Buffer.from(`PS_ECDH_V2|${hs6.sessionId}|${clientPubB64}|${hs6.serverPubB64}`, "utf8");
  const hmacKey = await subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: Buffer.from(hs6.saltB64, "base64"), info },
    hkdfKey,
    { name: "HMAC", hash: "SHA-256", length: 256 },
    true,
    ["sign"]
  );
  const nodeDerivedHex = Buffer.from(await subtle.exportKey("raw", hmacKey)).toString("hex");
  const ts6 = String(Date.now());
  const nonce6 = "ecdh-parity-nonce-01";
  const body6 = Buffer.from('{"ok":1}', "utf8");
  const proof6 = ecdhEng.signRequest({
    sessionKeyHex: nodeDerivedHex,
    method: "POST",
    pathWithQuery: "/api/ecdh-check",
    body: body6,
    seq: 1,
    ts: ts6,
    nonce: nonce6,
    canary: hs6.canary,
  });
  const ver6 = ecdhEng.inspectRequest({
    method: "POST",
    url: "/api/ecdh-check",
    body: body6,
    headers: {
      "user-agent": "Mozilla/5.0 Chrome/158.0",
      "sec-fetch-site": "same-origin",
      "sec-fetch-mode": "cors",
      "x-ps-session": hs6.sessionId,
      "x-ps-seq": "1",
      "x-ps-ts": ts6,
      "x-ps-nonce": nonce6,
      "x-ps-canary": hs6.canary,
      "x-ps-proof": proof6,
    },
  });
  assert.equal(ver6.ok, true, `WebCrypto ECDH+HKDF derived key MUST verify on server (got ${JSON.stringify(ver6.reasons)})`);
  assert.equal(ver6.score, 0);
  assert.ok(typeof ver6.nextCanary === "string" && ver6.nextCanary.length > 0 && ver6.nextCanary !== hs6.canary, "Accepted ECDH request MUST rotate canary");

  const kp6b = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  const clientPubB64b = Buffer.from(await subtle.exportKey("raw", kp6b.publicKey)).toString("base64");
  const hs6b = ecdhEng.issueSession({ userAgent: "Mozilla/5.0 Chrome/158.0", clientPubB64: clientPubB64b });
  const ts6b = String(Date.now());
  const badProof6b = ecdhEng.signRequest({
    sessionKeyHex: nodeDerivedHex,
    method: "POST",
    pathWithQuery: "/api/ecdh-check",
    body: body6,
    seq: 1,
    ts: ts6b,
    nonce: "ecdh-wrong-key-nonce-02",
    canary: hs6b.canary,
  });
  const ver6Bad = ecdhEng.inspectRequest({
    method: "POST",
    url: "/api/ecdh-check",
    body: body6,
    headers: {
      "user-agent": "Mozilla/5.0 Chrome/158.0",
      "sec-fetch-site": "same-origin",
      "sec-fetch-mode": "cors",
      "x-ps-session": hs6b.sessionId,
      "x-ps-seq": "1",
      "x-ps-ts": ts6b,
      "x-ps-nonce": "ecdh-wrong-key-nonce-02",
      "x-ps-canary": hs6b.canary,
      "x-ps-proof": badProof6b,
    },
  });
  assert.equal(ver6Bad.ok, false, "ECDH session signed with mismatched session key MUST be rejected");
  assert.ok(ver6Bad.reasons.some((r) => r.code === "REPEATER_BODY_OR_PATH_TAMPERED"), `Expected proof mismatch reason, got ${JSON.stringify(ver6Bad.reasons)}`);
});

test("67. Release & Audit Parity: 1:1 ESM/TS exports, WHATWG fetch(Request)/GET-body/undefined-init & XHR monitor snapshot, NL negation/IPv6, unified veilbreakOptions, handshake bv.cdpActive, boundedExt null-deadline, IPv6 listen & standalone CLI", async (t) => {
  const fsMod = require("node:fs");
  const osMod = require("node:os");
  const pathMod = require("node:path");
  const { execFileSync } = require("node:child_process");
  const { pathToFileURL } = require("node:url");

  await t.test("67.1 Root ESM/CJS exports match .d.ts declarations 1:1 and middleware helpers are non-enumerable", async () => {
    const pkg = require("../package.json");
    const { createRequire } = require("node:module");
    const pkgRequire = createRequire(pathMod.resolve(__dirname, "../package.json"));

    const extractDtsValueExports = (relPath, seen = new Set()) => {
      const absPath = pathMod.resolve(__dirname, "..", relPath);
      if (seen.has(absPath)) return new Set();
      seen.add(absPath);
      const content = fsMod.readFileSync(absPath, "utf8");
      const names = new Set();
      for (const m of content.matchAll(/^export\s+(?:const|function)\s+([A-Za-z0-9_$]+)\b/gm)) {
        names.add(m[1]);
      }
      for (const m of content.matchAll(/^export\s+\{([^}]+)\}/gm)) {
        for (const part of m[1].split(",")) {
          const clean = part.trim();
          if (!clean || clean.startsWith("type ")) continue;
          const asParts = clean.split(/\s+as\s+/);
          names.add((asParts[1] || asParts[0]).trim());
        }
      }
      const dirRel = pathMod.posix.dirname(relPath.replace(/\\/g, "/"));
      for (const m of content.matchAll(/^export\s+\*\s+from\s+["']([^"']+)["']/gm)) {
        const spec = m[1].replace(/\.js$/, ".d.ts");
        const childRel = pathMod.posix.normalize(`${dirRel}/${spec}`);
        for (const k of extractDtsValueExports(childRel, seen)) names.add(k);
      }
      return names;
    };

    for (const [subpath, target] of Object.entries(pkg.exports || {})) {
      if (subpath === "./package.json" || typeof target !== "object" || !target) continue;
      const pkgSpec = subpath === "." ? pkg.name : `${pkg.name}/${subpath.replace(/^\.\//, "")}`;
      const cjsMod = pkgRequire(pkgSpec);
      const esmMod = await import(pkgSpec);
      const dtsRel = String(target.types || "").replace(/^\.\//, "");
      const dtsKeys = [...extractDtsValueExports(dtsRel)].sort();
      const cjsKeys = [...Object.keys(cjsMod)].sort();
      const esmKeys = Object.keys(esmMod).filter((k) => k !== "default" && k !== "module.exports").sort();
      assert.deepEqual(cjsKeys, dtsKeys, `CJS exports parity failed for ${pkgSpec} (${target.default} <-> ${dtsRel})`);
      assert.deepEqual(esmKeys, dtsKeys, `ESM exports parity failed for ${pkgSpec} (${target.default} <-> ${dtsRel})`);
    }

    const rootDeclared = [...extractDtsValueExports("src/index.d.ts")].sort();
    const rootCjs = pkgRequire("proxysnare");
    const rootEsm = await import("proxysnare");
    assert.deepEqual([...Object.keys(rootCjs)].sort(), rootDeclared, "src/index.js MUST match parsed src/index.d.ts 1:1");
    assert.deepEqual(
      Object.keys(rootEsm).filter((k) => k !== "default" && k !== "module.exports").sort(),
      rootDeclared,
      "ESM named imports from 'proxysnare' MUST match parsed src/index.d.ts 1:1"
    );
    for (const fnName of ["hasValidPsProofSyntax", "stripScriptBySrc", "escapeHtmlAttr", "escapeInlineJson", "CLEAN_ASCII_PATH_RE", "parseBrowserMajorChrome", "parseBrowserMajorFirefox", "countDuplicateSensitiveHeaders", "evaluatePreBodyMinScore"]) {
      assert.ok(fnName in rootCjs && fnName in rootEsm, `Missing root export: ${fnName}`);
    }

    const mw = createProxySnareMiddleware({ mode: "strict" });
    const enumKeys = Object.keys(mw);
    assert.equal(enumKeys.some((k) => k.startsWith("_")), false, `Private _ helpers on middleware MUST be non-enumerable (got ${JSON.stringify(enumKeys)})`);
    assert.equal(typeof mw._setPrePath, "function");
    assert.equal(typeof mw._getPrePath, "function");
    assert.equal(typeof mw._setCleanRawPath, "function");
    assert.equal(typeof mw._getCleanRawPath, "function");
  });

  await t.test("67.2 strict TypeScript check for new detector/middleware/unified/root declarations", (subT) => {
    const resolveTscJsEntry = (cand) => {
      if (!cand || !fsMod.existsSync(cand)) return null;
      if (/\.(?:cmd|bat|ps1)$/i.test(cand)) {
        const dir = pathMod.dirname(cand);
        for (const sib of [
          pathMod.join(dir, "node_modules", "typescript", "bin", "tsc"),
          pathMod.join(dir, "..", "typescript", "bin", "tsc"),
        ]) {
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
    const tscBin = findTscJs();
    if (!tscBin) {
      if (process.env.CI_REQUIRE_TSC === "1") assert.fail("CI_REQUIRE_TSC=1 requires tsc");
      subT.skip("tsc not available in optional local environment");
      return;
    }
    const tmpDir = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "ps_p67_tsc_"));
    const shimsPath = pathMod.join(tmpDir, "node_shims.d.ts");
    const mtsPath = pathMod.join(tmpDir, "parity.mts");
    const relIdx = pathMod.relative(tmpDir, pathMod.join(__dirname, "..", "src", "index.js")).replace(/\\/g, "/");
    try {
      fsMod.writeFileSync(shimsPath, `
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
      fsMod.writeFileSync(mtsPath, `
import {
  CLEAN_ASCII_PATH_RE,
  countDuplicateSensitiveHeaders,
  createProxySnareEngine,
  createProxySnareMiddleware,
  createUnifiedMiddleware,
  escapeHtmlAttr,
  escapeInlineJson,
  evaluatePreBodyMinScore,
  hasValidPsProofSyntax,
  injectGuardIntoHtml,
  parseBrowserMajorChrome,
  parseBrowserMajorFirefox,
  stripScriptBySrc,
  type ProxySnareSessionSnapshot,
  type BrowserIntegrityVerdict,
} from ${JSON.stringify(relIdx)};

const eng = createProxySnareEngine({ mode: "strict" });
const sigHex = eng.signRequest({
  sessionKeyBuf: null,
  sessionKeyHex: "00".repeat(32),
  method: "POST",
  pathWithQuery: "/api/x",
  seq: 1,
  ts: 1000,
  nonce: "abcd1234",
  canary: "11".repeat(16),
});
const keyBuf = new Uint8Array(32) as unknown as Buffer;
const sigBuf = eng.signRequest({
  sessionKeyBuf: keyBuf,
  method: "POST",
  pathWithQuery: "/api/x",
  seq: 1,
  ts: 1000,
  nonce: "abcd1234",
  canary: "11".repeat(16),
});
// @ts-expect-error signRequest MUST reject omitting both sessionKeyHex and sessionKeyBuf
eng.signRequest({ method: "POST", pathWithQuery: "/api/x", seq: 1, ts: 1000, nonce: "abcd1234", canary: "11".repeat(16) });
// @ts-expect-error signRequest MUST reject sessionKeyBuf: null when sessionKeyHex is omitted
eng.signRequest({ sessionKeyBuf: null, method: "POST", pathWithQuery: "/api/x", seq: 1, ts: 1000, nonce: "abcd1234", canary: "11".repeat(16) });

const boolFlag: boolean = Math.random() > 0.5;
const mwAtomicBool = createProxySnareMiddleware({
  singleWorkerStore: boolFlag,
  store: { async get() { return null; }, async set() {}, async compareAndSet() { return true; }, async reset() { return true; } },
});
// @ts-expect-error get/set-only store MUST still reject boolean singleWorkerStore (requires true)
createProxySnareMiddleware({ singleWorkerStore: boolFlag, store: { async get() { return null; }, async set() {}, supportsAbortSignal: true } });

const uniBoolNoStore = createUnifiedMiddleware({ enableVeilBreakTickets: boolFlag });
const uniBoolTicketStore = createUnifiedMiddleware({
  enableVeilBreakTickets: boolFlag,
  store: { async get() { return null; }, async set() {}, async compareAndSet() { return true; }, async delete() {}, supportsAbortSignal: true },
});
// @ts-expect-error boolean enableVeilBreakTickets MUST be rejected when store cannot consume tickets
createUnifiedMiddleware({
  enableVeilBreakTickets: boolFlag,
  store: { async get() { return null; }, async set() {}, async compareAndSet() { return true; }, supportsAbortSignal: true },
});

const snap: ProxySnareSessionSnapshot = {
  sessionId: "11".repeat(16),
  keyB64: "AA==".repeat(11),
  lastSeq: 1,
  canary: "22".repeat(16),
  uaHash: "33".repeat(32),
  ip: "127.0.0.1",
  origin: "",
  exp: Date.now() + 5000,
  journalSteps: 3,
  journalExhausted: false,
};
const pp = eng.inspectPathProtection("/api/a", "/api/a");
const ov = eng.hasProtectedOverrideHeader({ "x-original-url": "/api/a" });
const pre = evaluatePreBodyMinScore({}, { mode: "strict" });
const ps = eng.precheckSessionHeaders(pre.hdrInfo);
const bv: BrowserIntegrityVerdict = { ok: true, cdpActive: true };
const mw = createProxySnareMiddleware({ verifyBrowserIntegrity: () => bv });
const html = injectGuardIntoHtml("<head></head>", "/__proxysnare", { lowHtml: "<head></head>", alreadyHasGuard: false, alreadyHasPrepend: false });
const okTuple: [RegExp, number, number, boolean, string, string, string] = [
  CLEAN_ASCII_PATH_RE,
  parseBrowserMajorChrome("Chrome/130"),
  parseBrowserMajorFirefox("Firefox/130"),
  hasValidPsProofSyntax({}),
  stripScriptBySrc(html, "/x.js", null),
  escapeHtmlAttr("a"),
  escapeInlineJson({ a: 1 }),
];
void sigHex; void sigBuf; void mwAtomicBool; void uniBoolNoStore; void uniBoolTicketStore;
void snap; void pp; void ov; void ps; void mw; void countDuplicateSensitiveHeaders([]); void okTuple;
`);
      execFileSync(process.execPath, [
        tscBin,
        "--noEmit",
        "--strict",
        "--module", "nodenext",
        "--moduleResolution", "nodenext",
        "--target", "es2022",
        shimsPath,
        mtsPath,
      ], { encoding: "utf8", stdio: "pipe" });
    } finally {
      fsMod.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  await t.test("67.3 Browser guard fetch() WHATWG Request body/init semantics & XHR monitor snapshot", async () => {
    const { sha256Hex } = require("../src/index.js");
    const secret = "pass67-browser-guard-secret-32b!";
    const mwStrict = createProxySnareMiddleware({ mode: "strict", secret, handshakePowBits: 0, allowDevTools: true, requireGuardIntegrity: false, protectedPaths: ["/api"] });
    const seenWire = [];

    const makeGuardCtx = (targetMw, { failHandshake = false, preloadZoneJs = false } = {}) => {
      const boot = targetMw.engine.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const guardSrc = buildBrowserGuardScript({
        mode: targetMw.engine.mode,
        protectedPaths: ["/api"],
        initialBoot: boot,
        allowDevTools: true,
        blockCdpActive: false,
        blockConsoleEval: false,
        requireGuardIntegrity: false,
        failClosedOnTamper: false,
      });
      const wireFetch = async (urlRaw, init = {}) => {
        const u = new URL(String(urlRaw), "http://app.local");
        if (u.pathname === "/__proxysnare/handshake") {
          if (failHandshake) {
            throw new Error("HANDSHAKE_UNAVAILABLE");
          }
          const hsReq = JSON.parse(Buffer.from(init.body).toString("utf8"));
          const bootCheck = targetMw.engine.consumeBootChallenge({
            bootToken: hsReq.bootToken,
            powNonce: hsReq.powNonce,
            ip: "127.0.0.1",
            userAgent: CHROME_UA,
          });
          assert.equal(bootCheck.ok, true);
          const suppliedGh = typeof hsReq.guardHash === "string" ? hsReq.guardHash : "";
          const hsBind = sha256Hex(`${suppliedGh}|${hsReq.cdpActive === true ? "1" : "0"}|`);
          const sess = targetMw.engine.issueSession({
            ip: "127.0.0.1",
            userAgent: CHROME_UA,
            origin: "http://app.local",
            clientPubB64: hsReq.clientPubB64,
            bootToken: hsReq.bootToken,
            hsBind,
          });
          return new Response(JSON.stringify(sess), { status: 200, headers: { "Content-Type": "application/json" } });
        }
        const hdrObj = {};
        const h = new Headers(init.headers || {});
        for (const [k, v] of h.entries()) hdrObj[k.toLowerCase()] = v;
        const bodyBuf = init.body ? Buffer.from(init.body) : Buffer.alloc(0);
        seenWire.push({ url: u.pathname + u.search, method: init.method, init, headers: hdrObj, body: bodyBuf.toString("utf8") });
        const verdict = targetMw.engine.inspectRequest({
          method: init.method || "GET",
          url: u.pathname + u.search,
          headers: { ...hdrObj, "user-agent": CHROME_UA, origin: "http://app.local", "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors" },
          body: bodyBuf,
          ip: "127.0.0.1",
        });
        const respHdrs = { "Content-Type": "application/json" };
        if (verdict.nextCanary) respHdrs["X-PS-Next-Canary"] = verdict.nextCanary;
        if (verdict.canaryAck) respHdrs["X-PS-Canary-Ack"] = verdict.canaryAck;
        return new Response(JSON.stringify({ ok: !verdict.blocked, score: verdict.score }), { status: verdict.blocked ? 403 : 200, headers: respHdrs });
      };

      const sentXhrBodies = [];
      class MockXHR {
        constructor() { this.readyState = 0; this.status = 0; this._hdrs = {}; this.upload = { addEventListener() {}, dispatchEvent() {} }; }
        open(m, u, a = true) { this.readyState = 1; this._m = m; this._u = u; this._a = a; this._hdrs = {}; }
        setRequestHeader(k, v) { this._hdrs[String(k).toLowerCase()] = String(v); }
        abort() { this.readyState = 0; }
        dispatchEvent() {}
        send(b) {
          sentXhrBodies.push({ body: b, headers: { ...this._hdrs } });
          this.readyState = 4;
          this.status = 200;
          if (this.onreadystatechange) this.onreadystatechange();
          if (this.onload) this.onload({ lengthComputable: true, loaded: 2, total: 2 });
        }
        getResponseHeader() { return null; }
        getAllResponseHeaders() { return ""; }
      }

      const ctx = vm.createContext({
        crypto: crypto.webcrypto,
        SubtleCrypto: crypto.webcrypto.subtle.constructor,
        CryptoKey: crypto.webcrypto.CryptoKey,
        TextEncoder,
        TextDecoder,
        Headers,
        Request,
        Response,
        ReadableStream,
        Blob,
        FormData,
        URL,
        URLSearchParams,
        AbortController,
        DOMException,
        Event: class Event { constructor(t) { this.type = t; } },
        ProgressEvent: class ProgressEvent { constructor(t) { this.type = t; } },
        XMLHttpRequest: MockXHR,
        performance: { now: () => Date.now() },
        navigator: { webdriver: false, userAgent: CHROME_UA },
        console,
        setTimeout,
        clearTimeout,
        location: { origin: "http://app.local", href: "http://app.local/" },
      });
      ctx.window = ctx;
      ctx.globalThis = ctx;
      ctx.self = ctx;
      ctx.fetch = wireFetch;
      if (preloadZoneJs) {
        vm.runInContext(`
          window.Zone = { current: { name: "<root>" } };
          const _OrigP = Promise;
          const _origThen = _OrigP.prototype.then;
          window.__zone_symbol__Promise = _OrigP;
          _OrigP.prototype.__zone_symbol__then = _origThen;
          _OrigP.prototype.then = function zoneThen(onF, onR) { return _origThen.call(this, onF, onR); };
          window.Promise = function ZoneAwarePromise(ex) { return new _OrigP(ex); };
          window.Promise.resolve = (v) => _OrigP.resolve(v);
          window.Promise.reject = (e) => _OrigP.reject(e);
        `, ctx);
      }
      vm.runInContext(guardSrc, ctx, { filename: "http://app.local/__proxysnare/guard.js" });
      return { ctx, sentXhrBodies, guardSrc };
    };

    const { ctx } = makeGuardCtx(mwStrict);
    await ctx.ProxySnare.ready();

    // 1) safeInit.body getter MUST be read strictly ONCE across the entire fetch() lifecycle
    let bodyGetterReads = 0;
    const singleReadInit = {
      method: "POST",
      get body() {
        bodyGetterReads += 1;
        return '{"once":true}';
      },
    };
    const rOnce = await ctx.fetch("http://app.local/api/once", singleReadInit);
    assert.equal(rOnce.status, 200);
    assert.equal(bodyGetterReads, 1, `safeInit.body MUST be read exactly once (read ${bodyGetterReads} times)`);
    assert.equal(seenWire.at(-1).headers["x-ps-seq"], "1");

    // 2) GET / HEAD with non-null effective body MUST reject with TypeError BEFORE burning session seq/nonce
    await assert.rejects(
      () => ctx.fetch("http://app.local/api/bad-get", { method: "GET", body: "illegal" }),
      (err) => err && err.name === "TypeError" && /GET\/HEAD method cannot have body/i.test(err.message)
    );
    await assert.rejects(
      () => ctx.fetch("http://app.local/api/bad-head", { method: "HEAD", body: "" }),
      (err) => err && err.name === "TypeError" && /GET\/HEAD method cannot have body/i.test(err.message)
    );
    const reqWithPostBody = new Request("http://app.local/api/from-req", { method: "POST", body: '{"x":1}' });
    await assert.rejects(
      () => ctx.fetch(reqWithPostBody, { method: "GET" }),
      (err) => err && err.name === "TypeError" && /GET\/HEAD method cannot have body/i.test(err.message)
    );
    // Next legitimate request MUST use seq=2 (proving zero seq/nonce was burned by the 3 rejected GET/HEAD calls!)
    const rAfterRejects = await ctx.fetch("http://app.local/api/seq-check", { method: "POST", body: '{"seq":2}' });
    assert.equal(rAfterRejects.status, 200);
    assert.equal(seenWire.at(-1).headers["x-ps-seq"], "2", "Rejected GET/HEAD with body MUST NOT burn a session seq!");

    // 3) { body: null } on a POST Request MUST preserve and consume input's body per WHATWG Fetch
    const postReqPreserve = new Request("http://app.local/api/preserve", {
      method: "POST",
      body: '{"preserved":42}',
      credentials: "omit",
      integrity: "sha256-test",
    });
    const rPreserved = await ctx.fetch(postReqPreserve, {
      body: null,
      credentials: undefined,
      integrity: undefined,
      cache: undefined,
    });
    assert.equal(rPreserved.status, 200);
    assert.equal(postReqPreserve.bodyUsed, true, "{ body: null } on Request MUST consume input.body");
    assert.equal(seenWire.at(-1).body, '{"preserved":42}', "{ body: null } on Request MUST preserve input's body bytes");
    assert.equal(seenWire.at(-1).init.credentials, "omit", "{ credentials: undefined } MUST NOT clobber Request.credentials");
    assert.equal(seenWire.at(-1).init.integrity, "sha256-test", "{ integrity: undefined } MUST NOT clobber Request.integrity");

    // 3b) Cross-realm Request (different Request constructor, [Symbol.toStringTag] === "Request") & inherited RequestInit dictionary members
    const crossRealmReq = {
      [Symbol.toStringTag]: "Request",
      url: "http://app.local/api/xrealm",
      method: "POST",
      headers: { "x-from-iframe": "yes" },
      credentials: "include",
      cache: "default",
      referrer: "about:client",
      referrerPolicy: "no-referrer",
      integrity: "",
      keepalive: true,
      mode: "cors",
      redirect: "follow",
      signal: null,
      bodyUsed: false,
      body: new ReadableStream({
        start(ctrl) {
          ctrl.enqueue(new TextEncoder().encode('{"xrealm":true}'));
          ctrl.close();
        },
      }),
    };
    assert.equal(crossRealmReq instanceof Request, false, "Cross-realm Request fixture MUST NOT be instanceof host Request");
    const inheritedInit = Object.create({ cache: "reload", mode: "same-origin" });
    const rXRealm = await ctx.fetch(crossRealmReq, inheritedInit);
    assert.equal(rXRealm.status, 200);
    assert.equal(seenWire.at(-1).method, "POST");
    assert.equal(seenWire.at(-1).body, '{"xrealm":true}');
    assert.equal(seenWire.at(-1).headers["x-from-iframe"], "yes");
    assert.equal(seenWire.at(-1).init.credentials, "include");
    assert.equal(seenWire.at(-1).init.cache, "reload", "Inherited RequestInit.cache MUST be honored via 'in init' without no-store clobber");
    assert.equal(seenWire.at(-1).init.mode, "same-origin", "Inherited RequestInit.mode MUST be honored via 'in init'");

    // 4) Monitor-mode XHR fallback when captured wireFetch fails at handshake MUST send unsigned "ABC" after caller mutates buffer
    const mwMon = createProxySnareMiddleware({ mode: "monitor", secret, handshakePowBits: 0, allowDevTools: true, protectedPaths: ["/api"] });
    const { ctx: monCtx, sentXhrBodies } = makeGuardCtx(mwMon, { failHandshake: true });
    const mutBuf = new Uint8Array([65, 66, 67]);
    const xhr = new monCtx.XMLHttpRequest();
    xhr.open("POST", "http://app.local/api/mon-xhr", true);
    xhr.send(mutBuf);
    mutBuf[0] = 90; // mutate caller's buffer immediately after xhr.send(mutBuf)!
    for (let i = 0; i < 50 && sentXhrBodies.length === 0; i++) {
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.equal(sentXhrBodies.length, 1, "Monitor mode XHR fallback MUST dispatch inner XHR");
    assert.equal(sentXhrBodies[0].headers["x-ps-proof"], undefined, "Failed handshake in monitor mode MUST take unsigned fallback path");
    assert.equal(Buffer.from(sentXhrBodies[0].body).toString("utf8"), "ABC", "Mutating Uint8Array after xhr.send() MUST NOT corrupt unsigned monitor fallback XHR body");
    const rawGuardSrc = buildBrowserGuardScript({ mode: "monitor", protectedPaths: ["/api"] });
    assert.match(rawGuardSrc, /runAtt\(reqUrl,meta\.method,eSnap\.sync\?eSnap\.bytes:body,false,false,false,hasUp,true\)/);
  });

  await t.test("67.4 NL compiler indirect negated off phrases & bracketed IPv6 port bounds, plus CLI bundle byte-exact stdout", () => {
    for (const prompt of [
      "do not disable proxysnare on http://localhost:3000",
      "don't turn off protection on http://localhost:3000",
      "never disable shield on http://localhost:3000",
      "without turning off defense on http://localhost:3000",
      "do not set mode off on http://localhost:3000",
      "I do not want to disable protection on http://localhost:3000",
      "don't want to turn off shield on http://localhost:3000",
      "never want to disable proxysnare on http://localhost:3000",
    ]) {
      for (let rep = 0; rep < 3; rep++) {
        const plan = compileNaturalLanguage(prompt);
        assert.notEqual(plan.options.mode, "off", `Negated off prompt "${prompt}" MUST NEVER compile to mode: "off"`);
        assert.equal(plan.options.mode, "strict");
      }
    }
    assert.equal(compileNaturalLanguage("disable proxysnare on http://localhost:3000").options.mode, "off");
    assert.equal(compileNaturalLanguage("turn off protection on http://localhost:3000").options.mode, "off");

    const v6Plan = compileNaturalLanguage("block repeater on http://[::1]:3000 on port 8090");
    assert.equal(v6Plan.intent, "protect");
    assert.equal(v6Plan.options.target, "http://[::1]:3000");
    assert.equal(v6Plan.options.port, 8090);
    assert.deepEqual(v6Plan.options.protectedPaths, ["/api"]);
    assert.match(v6Plan.command, /--target 'http:\/\/\[::1\]:3000'/);

    const v6Bare = compileNaturalLanguage("protect [::1]:4000 on port 8091");
    assert.equal(v6Bare.options.target, "http://[::1]:4000");

    assert.throws(() => compileNaturalLanguage("protect [::1]:300000"), /Invalid target URL|port/i);
    assert.throws(() => compileNaturalLanguage("protect [::1]:0"), /Invalid target URL|port/i);
    assert.throws(() => compileNaturalLanguage("protect localhost:70000"), /Invalid target URL|port/i);

    const cliBin = pathMod.resolve(__dirname, "../bin/proxysnare.js");
    const helpOut = execFileSync(process.execPath, [cliBin, "--help"], { encoding: "utf8" });
    assert.match(helpOut, /paranoid/);
    assert.match(helpOut, /\bbundle\b/);
    assert.match(helpOut, /\bsnippet\b/);

    const explainJson = JSON.parse(
      execFileSync(
        process.execPath,
        [cliBin, "explain", "block repeater on http://localhost:3000", "--port", "9191", "--mode", "paranoid", "--paths", "/v1,/v2", "--json"],
        { encoding: "utf8" }
      )
    );
    assert.equal(explainJson.options.port, 9191);
    assert.equal(explainJson.options.mode, "paranoid");
    assert.deepEqual(explainJson.options.protectedPaths, ["/v1", "/v2"]);
    assert.match(explainJson.command, /--port 9191/);
    assert.match(explainJson.command, /--mode paranoid/);
    assert.match(explainJson.command, /--paths \/v1,\/v2/);
    assert.match(explainJson.goal, /:9191$/);
    assert.match(explainJson.reasons[0], /^--mode paranoid:/);

    const sriOut = execFileSync(process.execPath, [cliBin, "bundle", "--mode", "strict", "--sri"], { encoding: "utf8" }).trim();
    assert.match(sriOut, /^sha384-[A-Za-z0-9+/=]+$/);
    const stdoutBundleBuf = execFileSync(process.execPath, [cliBin, "bundle", "--mode", "strict"]);
    const tmpBundleDir = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "ps_bundle_cmp_"));
    try {
      const outBundleFile = pathMod.join(tmpBundleDir, "guard.js");
      execFileSync(process.execPath, [cliBin, "bundle", "--mode", "strict", "--out", outBundleFile], { encoding: "utf8" });
      const fileBundleBuf = fsMod.readFileSync(outBundleFile);
      assert.equal(Buffer.compare(stdoutBundleBuf, fileBundleBuf), 0, "proxysnare bundle stdout MUST match --out file byte-for-byte");
      const actualSri = `sha384-${crypto.createHash("sha384").update(stdoutBundleBuf).digest("base64")}`;
      assert.equal(actualSri, sriOut, "proxysnare bundle stdout SRI MUST match --sri");
    } finally {
      fsMod.rmSync(tmpBundleDir, { recursive: true, force: true });
    }
    const snippetOut = execFileSync(process.execPath, [cliBin, "snippet", "--mode", "strict"], { encoding: "utf8" }).trim();
    assert.ok(snippetOut.includes(`integrity="${sriOut}"`), `snippet MUST match bundle --sri (${snippetOut} vs ${sriOut})`);
  });

  await t.test("67.5 Unified veilbreakOptions preservation, handshake bv.cdpActive enforcement, boundedExt null-deadline & IPv6 listen()", async () => {
    // 1) createUnifiedMiddleware MUST NOT overwrite explicit veilbreakOptions with undefined
    let capturedMwOpts = null;
    let capturedGateOpts = null;
    const mockVb = {
      createVeilBreakMiddleware(opts) {
        capturedMwOpts = opts;
        const fn = async () => false;
        fn.mode = "strict";
        fn.preset = { autoBlockPage: true, antiCdp: true, allowDevTools: false, sri: true };
        fn.gateSri = "sha384-mock";
        fn.gateVersion = "mockver";
        fn.verifyHandshakeProof = () => ({ ok: true });
        return fn;
      },
      buildBrowserGateScript(opts) {
        capturedGateOpts = opts;
        return "void 0;";
      },
    };
    createUnifiedMiddleware({
      mode: "strict",
      veilbreak: mockVb,
      veilbreakOptions: {
        trustProxy: "10.0.0.0/8",
        bindIp: false,
        exposeDebugHeaders: false,
        userGestureWindowMs: 4321,
      },
    });
    assert.equal(capturedMwOpts.trustProxy, "10.0.0.0/8");
    assert.equal(capturedMwOpts.bindIp, false);
    assert.equal(capturedMwOpts.exposeDebugHeaders, false);
    assert.equal(capturedMwOpts.userGestureWindowMs, 4321);
    assert.equal(capturedGateOpts.userGestureWindowMs, 4321);

    // 2) /handshake MUST enforce engine.blockCdpActive when bv.cdpActive === true (even if hsBody.cdpActive was spoofed as false)
    const runHs = async (mwInst, hsPayload) => {
      const boot = mwInst.engine.issueBootChallenge({ ip: "127.0.0.1", userAgent: CHROME_UA });
      const ecdh = crypto.createECDH("prime256v1");
      const clientPubB64 = ecdh.generateKeys().toString("base64");
      const bodyStr = JSON.stringify({
        protocol: "PS_ECDH_V2",
        clientPubB64,
        bootToken: boot.bootToken,
        powNonce: "0",
        guardHash: mwInst.guardHash,
        cdpActive: false,
        ...hsPayload,
      });
      const req = {
        method: "POST",
        url: "/__proxysnare/handshake",
        rawBody: Buffer.from(bodyStr, "utf8"),
        socket: { remoteAddress: "127.0.0.1" },
        headers: makeBrowserHeaders({
          host: "127.0.0.1:8080",
          origin: "http://127.0.0.1:8080",
          "content-type": "application/json",
        }),
      };
      let status = 0;
      let respBody = "";
      const res = {
        headersSent: false,
        writeHead(s) { status = s; this.headersSent = true; },
        setHeader() {},
        end(b) { if (b) respBody = Buffer.isBuffer(b) ? b.toString("utf8") : String(b); },
      };
      await mwInst(req, res);
      return { status, json: respBody ? JSON.parse(respBody) : null };
    };

    const mwBlockCdp = createProxySnareMiddleware({
      mode: "strict",
      handshakePowBits: 0,
      blockCdpActive: true,
      verifyBrowserIntegrity: () => ({ ok: true, blocked: false, cdpActive: true }),
    });
    const rDenied = await runHs(mwBlockCdp, {});
    assert.equal(rDenied.status, 403);
    assert.equal(rDenied.json.error, "CDP_ACTIVE_DENIED");

    const mwAllowCdp = createProxySnareMiddleware({
      mode: "strict",
      handshakePowBits: 0,
      blockCdpActive: false,
      verifyBrowserIntegrity: () => ({ ok: true, blocked: false, cdpActive: true }),
    });
    const rAllowed = await runHs(mwAllowCdp, {});
    assert.equal(rAllowed.status, 200);
    assert.ok(rAllowed.json.sessionId);

    // 3) IPv6 listen() MUST return valid bracketed http://[::1]:<port> URL
    const srv = createProxySnareServer({ target: "http://127.0.0.1:65530", mode: "off" });
    try {
      const listenUrl = await srv.listen(0, "::1");
      assert.match(listenUrl, /^http:\/\/\[::1\]:\d+$/);
      assert.equal(new URL(listenUrl).hostname, "[::1]");
    } catch (e) {
      if (e && (e.code === "EAFNOSUPPORT" || e.code === "EADDRNOTAVAIL")) {
        // IPv6 loopback disabled in container
      } else {
        throw e;
      }
    } finally {
      await srv.close();
    }

    // 4) Monitor-mode nonceStore claim error fails open (records warning, omits canary ack, no 503), while enforcing modes stay fail-closed (503)
    {
      const secretMon = "pass67-monitor-nonce-err-32byte!";
      const sessMap = new Map();
      const failingNonceStore = {
        supportsAbortSignal: true,
        async get(k) { return sessMap.get(k) || null; },
        async set(k, v) { sessMap.set(k, v); },
        async setIfNotExists(k) {
          if (k.startsWith("ps:nonce:")) {
            throw Object.assign(new Error("SHARED_NONCE_CLAIM_TIMEOUT"), { code: "SHARED_NONCE_CLAIM_TIMEOUT", retryable: true, statusCode: 503 });
          }
          sessMap.set(k, 1);
          return true;
        },
      };
      const monEvents = [];
      const mwMonStore = createProxySnareMiddleware({
        mode: "monitor",
        secret: secretMon,
        protectedPaths: ["/api"],
        store: failingNonceStore,
        onDetect: (ev) => monEvents.push(ev),
      });
      const sMon = mwMonStore.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      sessMap.set(`ps:sess:${sMon.sessionId}`, mwMonStore.engine.exportSessionRecord(sMon.sessionId));
      const tsMon = String(Date.now());
      const proofMon = mwMonStore.engine.signRequest({
        sessionKeyHex: sMon.sessionKeyHex,
        method: "GET",
        pathWithQuery: "/api/mon-ok",
        seq: 1,
        ts: tsMon,
        nonce: "mon_nonce_err_01",
        canary: sMon.canary,
      });
      const outHdrsMon = {};
      let monNextCalled = false;
      let monNextErr = null;
      let monStatus = 200;
      const reqMon = {
        method: "GET",
        url: "/api/mon-ok",
        socket: { remoteAddress: "127.0.0.1" },
        headers: makeBrowserHeaders({
          "x-ps-session": sMon.sessionId,
          "x-ps-seq": "1",
          "x-ps-ts": tsMon,
          "x-ps-nonce": "mon_nonce_err_01",
          "x-ps-canary": sMon.canary,
          "x-ps-proof": proofMon,
        }),
      };
      const resMon = {
        headersSent: false,
        setHeader(k, v) { outHdrsMon[k.toLowerCase()] = v; },
        writeHead(s) { monStatus = s; this.headersSent = true; },
        end() {},
      };
      const handledMon = await mwMonStore(reqMon, resMon, (err) => { monNextCalled = true; monNextErr = err || null; });
      assert.equal(handledMon, false, "Monitor mode MUST pass through via next() when nonceStore claim fails");
      assert.equal(monNextCalled, true);
      assert.equal(monNextErr, null);
      assert.equal(monStatus, 200);
      assert.equal(outHdrsMon["x-ps-next-canary"], undefined, "Monitor mode nonceStore failure MUST NOT rotate canary");
      assert.equal(outHdrsMon["x-ps-canary-ack"], undefined, "Monitor mode nonceStore failure MUST NOT emit X-PS-Canary-Ack");
      assert.equal(monEvents.length, 1);
      assert.ok(monEvents[0].reasons.some((r) => r.code === "SHARED_NONCE_CLAIM_TIMEOUT"));

      // Enforcing mode control: MUST still fail closed with 503!
      const mwStrictStore = createProxySnareMiddleware({
        mode: "strict",
        secret: secretMon,
        protectedPaths: ["/api"],
        store: failingNonceStore,
      });
      const sStr = mwStrictStore.engine.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
      sessMap.set(`ps:sess:${sStr.sessionId}`, mwStrictStore.engine.exportSessionRecord(sStr.sessionId));
      const tsStr = String(Date.now());
      const proofStr = mwStrictStore.engine.signRequest({
        sessionKeyHex: sStr.sessionKeyHex,
        method: "GET",
        pathWithQuery: "/api/str-fail",
        seq: 1,
        ts: tsStr,
        nonce: "str_nonce_err_01",
        canary: sStr.canary,
      });
      let strStatus = 200;
      const resStr = { headersSent: false, setHeader() {}, writeHead(s) { strStatus = s; this.headersSent = true; }, end() {} };
      const handledStr = await mwStrictStore(
        {
          method: "GET",
          url: "/api/str-fail",
          socket: { remoteAddress: "127.0.0.1" },
          headers: makeBrowserHeaders({
            "x-ps-session": sStr.sessionId,
            "x-ps-seq": "1",
            "x-ps-ts": tsStr,
            "x-ps-nonce": "str_nonce_err_01",
            "x-ps-canary": sStr.canary,
            "x-ps-proof": proofStr,
          }),
        },
        resStr
      );
      assert.equal(handledStr, true);
      assert.equal(strStatus, 503, "Strict mode MUST remain fail-closed (503) on nonceStore timeout");
    }

    // 5) Standalone zero-dependency proxysnare-cli.cjs built into temp PROXYSNARE_RELEASE_OUT_DIR works zero-install
    const expectedPkgVer = require("../package.json").version;
    const buildScript = pathMod.resolve(__dirname, "../packaging/build-release.js");
    const tmpRelOut = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "ps_rel_out_"));
    const isoDir = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "ps_iso_cli_"));
    try {
      execFileSync(process.execPath, [buildScript, "--standalone-only"], {
        encoding: "utf8",
        env: { ...process.env, PROXYSNARE_RELEASE_OUT_DIR: tmpRelOut },
      });
      const builtCli = pathMod.join(tmpRelOut, "proxysnare-cli.cjs");
      const isoCli = pathMod.join(isoDir, "proxysnare-cli.cjs");
      fsMod.copyFileSync(builtCli, isoCli);
      fsMod.chmodSync(isoCli, 0o755);
      const isoHelp = execFileSync(process.execPath, [isoCli, "--help"], { cwd: isoDir, encoding: "utf8" });
      assert.ok(isoHelp.includes(`ProxySnare v${expectedPkgVer}`), `Expected ProxySnare v${expectedPkgVer} in help output`);
      const isoExplain = JSON.parse(
        execFileSync(process.execPath, [isoCli, "explain", "block repeater on http://[::1]:3000", "--json"], { cwd: isoDir, encoding: "utf8" })
      );
      assert.equal(isoExplain.ok, true);
      assert.equal(isoExplain.options.target, "http://[::1]:3000");
    } finally {
      fsMod.rmSync(tmpRelOut, { recursive: true, force: true });
      fsMod.rmSync(isoDir, { recursive: true, force: true });
    }
  });
});

test("68. Stealth unified shield hardening: mangled keyed bundle, Fetch-Metadata script/document lockdown, disabled /boot, quarantine & uBOL sandbox", async () => {
  const veilbreak = require("../../veilbreak/src/index.js");
  const origin = http.createServer((req, res) => {
    if (req.url === "/__vibeslayer/lease" && req.method === "POST") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end("<!doctype html><html><head><meta charset='utf-8'><title>Hardened</title></head><body><div id='app'></div></body></html>");
  });
  await new Promise((r) => origin.listen(0, "127.0.0.1", r));
  const closeOrigin = () =>
    new Promise((resolve) => {
      if (typeof origin.closeAllConnections === "function") origin.closeAllConnections();
      origin.close(() => resolve());
    });
  const originPort = origin.address().port;
  let shield = null;
  try {
    shield = createUnifiedShield({
      target: `http://127.0.0.1:${originPort}`,
      veilbreak,
      mode: "strict",
      bindIp: false,
      handshakePowBits: 10,
      requireGuardIntegrity: true,
      requireSignedContext: true,
      blockConsoleEval: true,
      stealthMode: true,
      disableBootEndpoint: true,
      disallowIframeBoot: true,
      enforceScriptFetchDest: true,
      violationQuarantine: true,
      quarantineIpHardThreshold: 3,
      basePath: "/_s",
      veilbreakBasePath: "/_v",
      protectedPaths: ["/__vibeslayer/lease"],
      secret: Buffer.alloc(32, 0x41),
      sri: true,
      enablePlayground: false,
      enableVeilBreakTickets: false,
      exposeDebugHeaders: false,
      veilbreakOptions: { autoBlockPage: false, requireFetchMetadata: true },
    });
    await shield.listen(0, "127.0.0.1");
    const port = shield.server.address().port;

    const sendReq = (p, headers = {}, method = "GET", body = null) =>
      new Promise((resolve, reject) => {
        const r = http.request({ host: "127.0.0.1", port, path: p, method, headers }, (res) => {
          const chunks = [];
          res.on("data", (c) => chunks.push(c));
          res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString("utf8") }));
        });
        r.on("error", reject);
        if (body) r.write(body);
        r.end();
      });

    const uaA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36";
    const uaB = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36";

    // 1) Sec-Fetch-Dest: empty on /_s/guard.js MUST be rejected (403); script MUST pass with Vary: Accept-Encoding, Sec-Fetch-Dest
    const gBad = await sendReq(`/_s/guard.js?v=${shield.guardVersion}`, {
      "User-Agent": uaA, "Accept-Language": "en-US", "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty",
    });
    assert.equal(gBad.status, 403);

    const gOk = await sendReq(`/_s/guard.js?v=${shield.guardVersion}`, {
      "User-Agent": uaA, "Accept-Language": "en-US", "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "script",
    });
    assert.equal(gOk.status, 200);
    assert.equal(gOk.headers["vary"], "Accept-Encoding, Sec-Fetch-Dest");
    new vm.Script(gOk.body);
    for (const sym of ["PS_POW_V2", "PS_ECDH_V2", "VB_HS_V3", "VB_HS_V4", "__psGuardMain", "computeRuntimeGuardHash", "solvePow", "collectVeilBreakProof"]) {
      assert.equal(gOk.body.includes(sym), false, `Stealth guard.js MUST NOT expose plaintext symbol '${sym}'`);
    }
    assert.ok(gOk.body.includes("allow-same-origin"), "Fresh-realm iframe MUST set sandbox='allow-same-origin'");

    // 2) /_s/boot disabled -> 404 AND immediately quarantines the probing UA (without hurting clean uaA!)
    const bootRes = await sendReq("/_s/boot", {
      "User-Agent": "probe-boot-ua", "Accept-Language": "en-US", "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty",
    });
    assert.equal(bootRes.status, 404);
    assert.equal(shield.engine.isQuarantined({ ip: "127.0.0.1", userAgent: "probe-boot-ua" }), true);

    // 3) disallowIframeBoot: iframe navigation receives 200 HTML with NO data-ps-boot; document navigation gets data-ps-boot
    const hIframe = await sendReq("/", {
      "User-Agent": uaA, "Accept": "text/html", "Accept-Language": "en-US", "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "iframe",
    });
    assert.equal(hIframe.status, 200);
    assert.ok(hIframe.body.includes("<title>Hardened</title>"), "Iframe navigation MUST still receive origin HTML");
    assert.equal(hIframe.body.includes("data-ps-boot"), false);

    const hDoc = await sendReq("/", {
      "User-Agent": uaA, "Accept": "text/html", "Accept-Language": "en-US", "Sec-Fetch-Site": "none", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document",
    });
    assert.equal(hDoc.body.includes("data-ps-boot"), true);

    // 4) Forged V3 handshake from uaA -> rejected AND immediately quarantines (IP, uaA), NOT (IP, uaB)!
    const m = hDoc.body.match(/data-ps-boot="([^"]+)"/);
    const boot = JSON.parse(Buffer.from(m[1], "base64url").toString("utf8"));
    let pow = "0";
    for (let i = 0; i < 200000; i++) {
      const h = crypto.createHash("sha256").update(`${shield.engine.powPrefix}|${boot.challenge}|${i.toString(36)}`).digest();
      if (Math.clz32(h.readUInt32BE(0)) >= boot.difficulty) { pow = i.toString(36); break; }
    }
    const hsForged = await sendReq(
      "/_s/handshake",
      { "User-Agent": uaA, "Accept-Language": "en-US", "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty", "Content-Type": "application/json", "Origin": `http://127.0.0.1:${port}` },
      "POST",
      JSON.stringify({
        protocol: "PS_ECDH_V2", clientPubB64: "B" + "A".repeat(86) + "=", bootToken: boot.bootToken, powNonce: pow,
        guardHash: shield.guardHash, cdpActive: false,
        browserProof: { v: 3, ch: boot.challenge, s: 0, f: 0, p: "Win32", cdp: 0, wr: "ANGLE", wk: 1, ms: 50, d: "0".repeat(64) },
      })
    );
    assert.equal(hsForged.status, 403);
    assert.equal(shield.engine.isQuarantined({ ip: "127.0.0.1", userAgent: uaA }), true);
    assert.equal(shield.engine.isQuarantined({ ip: "127.0.0.1", userAgent: uaB }), false);

    // Quarantined uaA gets NO data-ps-boot on reload; clean uaB STILL gets data-ps-boot
    const hDocA2 = await sendReq("/", {
      "User-Agent": uaA, "Accept": "text/html", "Accept-Language": "en-US", "Sec-Fetch-Site": "none", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document",
    });
    assert.equal(hDocA2.body.includes("data-ps-boot"), false);

    const hDocB = await sendReq("/", {
      "User-Agent": uaB, "Accept": "text/html", "Accept-Language": "en-US", "Sec-Fetch-Site": "none", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document",
    });
    assert.equal(hDocB.body.includes("data-ps-boot"), true);

    // 5) 3 hard strikes across distinct UAs triggers IP-wide quarantine
    shield.engine.recordHandshakeViolation({ ip: "127.0.0.1", userAgent: "ua-rot-1", hard: true });
    shield.engine.recordHandshakeViolation({ ip: "127.0.0.1", userAgent: "ua-rot-2", hard: true });
    assert.equal(shield.engine.isQuarantined({ ip: "127.0.0.1", userAgent: uaB }), true, "IP-wide quarantine MUST trigger after quarantineIpHardThreshold hard strikes");
  } finally {
    if (shield) await shield.close().catch(() => {});
    await closeOrigin();
  }
});
