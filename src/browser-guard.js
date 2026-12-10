"use strict";

const crypto = require("node:crypto");

const pkgVersion = (() => {
  try {
    return require("../package.json").version || "2.2.4";
  } catch {
    return "2.2.4";
  }
})();

function serializeRulesForScript(raw) {
  return (Array.isArray(raw) ? raw : []).map((r) => {
    if (r instanceof RegExp) return { regex: r.source, flags: r.flags.replace(/[gy]/g, "") };
    return r;
  });
}

function escapeInlineJson(obj) {
  const raw = JSON.stringify(obj);
  return (raw === undefined ? "null" : raw)
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026")
    .replace(/[\u0080-\uffff]/g, (ch) => "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0"));
}

function extractMarkedSlice(source, startMarker, endMarker) {
  const s = source.indexOf(startMarker);
  if (s < 0) return "";
  const from = s + startMarker.length;
  const e = source.indexOf(endMarker, from);
  if (e < 0) return "";
  return source.slice(from, e);
}

function compactGeneratedJs(src) {
  const lines = String(src || "").split("\n");
  const out = [];
  let inTpl = false;
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed || (!inTpl && trimmed.startsWith("//"))) continue;
    const prev = out.length > 0 ? out[out.length - 1] : "";
    const btMatches = trimmed.match(/`/g);
    const hasBt = Boolean(btMatches && btMatches.length > 0);
    if (
      !inTpl &&
      !hasBt &&
      prev &&
      !prev.includes("`") &&
      !trimmed.startsWith("/*") &&
      /[;{]$/.test(prev) &&
      !/(?:^|[^:])\/\//.test(prev)
    ) {
      out[out.length - 1] += trimmed;
    } else {
      out.push(trimmed);
    }
    if (btMatches && (btMatches.length & 1) === 1) inTpl = !inTpl;
  }
  return out.join("\n");
}

/**
 * Computes the deterministic Subresource Integrity (`sha384-...`) digest, 12-char content
 * cache-busting version, and runtime `guardHash` (`sha256` hex covering the ENTIRE
 * `__psGuardMain` closure — including `SERVER_ECDSA_PUB`, config flags, intrinsic capture,
 * SubtleCrypto checks, CDP/console-eval detection, handshake, fetch/XHR wrappers & export lock).
 */
function computeGuardIntegrity(scriptSource) {
  const src = String(scriptSource || "");
  const sri = `sha384-${crypto.createHash("sha384").update(src, "utf8").digest("base64")}`;
  const version = crypto.createHash("sha256").update(src, "utf8").digest("hex").slice(0, 12);
  const mainSlice = extractMarkedSlice(src, "/*__PS_GUARD_MAIN_START__*/", "/*__PS_GUARD_MAIN_END__*/");
  const norm = mainSlice.replace(/\s+/g, " ").trim();
  const guardHash = crypto.createHash("sha256").update(norm, "utf8").digest("hex");
  return { sri, version, guardHash };
}

/**
 * Generates the zero-dependency browser guard served at `/__proxysnare/guard.js`.
 */
function encodeXorAscii(str, seed) {
  const bytes = Buffer.from(String(str || ""), "utf8");
  const mask = crypto.createHmac("sha256", String(seed || "ps")).update(bytes).digest();
  const a = new Array(bytes.length);
  const b = new Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    const m = mask[i % mask.length];
    a[i] = m;
    b[i] = bytes[i] ^ m;
  }
  return { a, b };
}

const STEALTH_RENAME_LIST = [
  "__psGuardMain", "INITIAL_BOOT_INLINE", "INITIAL_BOOT_ARG",
  "computeRuntimeGuardHash", "computeGuardHashWithRealm", "finalizeGuardHashWithRealm",
  "buildRuntimeContextHeader", "solvePow", "acquireBootChallenge", "ensureSession",
  "signRequestFields", "parseBootAttr", "collectVeilBreakProof", "collectHandshakeProof", "getTrustedVeilBreak",
  "verifyAllIntrinsicsWithRealm", "checkGuardIdentityFast", "checkSubtleIdentityFast",
  "openVerifiedFreshRealm", "openBaseFreshRealm", "runHardwareProbes",
  "mergeLiveDynamicSignals", "probeCdpWithConsole", "getProbePromise",
  "_privateVbApi", "__VB_PRIVATE_REGISTER__", "__PS_ON_FRESH_REALM__",
  "__PS_SYNC_CDP__", "__PS_SHA256_HEX__", "__PS_SHA256_BYTES_HEX__",
  "sha256WsHexSync", "sha256WordsFromBytes", "sha256HexSync",
  "sha256CompressPadded", "padSha256Into",
  "proxySnareFetch", "proxySnareXhrSend", "proxySnareXhrOpen",
  "proxySnareXhrSetHdr", "proxySnareXhrAbort", "proxySnareXhrOverrideMime",
  "isGuardControlPath", "isProtectedPath", "isNativeNamed",
  "ALLOW_DEVTOOLS", "BLOCK_CDP_ACTIVE", "BLOCK_CONSOLE_EVAL",
  "REQUIRE_GUARD_INTEGRITY", "FAIL_CLOSED_ON_TAMPER", "SERVER_ECDSA_PUB",
  "EMBEDDED_VB", "STEALTH_MODE", "DISABLE_BOOT_ENDPOINT",
  "UNIFIED_MODE", "POLICY_LOCKED", "SUSPICIOUS_CLICK_TTL_MS",
  "captureInteraction", "hmacSha256Hex", "sha256Bytes", "concatU8",
  "_POW_PFX", "_HKDF_PFX", "_SIGN_PFX",
];

function mangleStealthGuard(src, seedHex = "0") {
  const tag = crypto.createHash("sha256").update(`PS_MANGLE|${seedHex}`).digest("hex").slice(0, 4);
  const renameMap = new Map();
  for (let i = 0; i < STEALTH_RENAME_LIST.length; i++) {
    renameMap.set(STEALTH_RENAME_LIST[i], `_${tag}${i.toString(36)}`);
  }
  const n = src.length;
  const out = [];
  let i = 0;
  let prevSigType = "punct"; // "ident" | "num" | "str" | "close" | "punct"
  let prevSigVal = "";
  const isIdentStart = (c) => (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 36;
  const isIdentPart = (c) => isIdentStart(c) || (c >= 48 && c <= 57);
  const regexAllowedAfterKw = new Set(["return", "throw", "case", "in", "of", "typeof", "void", "delete", "new", "yield", "await", "else"]);

  while (i < n) {
    const ch = src.charCodeAt(i);
    // Whitespace
    if (ch === 32 || ch === 9 || ch === 10 || ch === 13) {
      out.push(src[i++]);
      continue;
    }
    // Line comment
    if (ch === 47 && i + 1 < n && src.charCodeAt(i + 1) === 47) {
      i += 2;
      while (i < n && src.charCodeAt(i) !== 10) i++;
      continue;
    }
    // Block comment (keep only integrity slice markers)
    if (ch === 47 && i + 1 < n && src.charCodeAt(i + 1) === 42) {
      const end = src.indexOf("*/", i + 2);
      const comment = end >= 0 ? src.slice(i, end + 2) : src.slice(i);
      if (comment === "/*__PS_GUARD_MAIN_START__*/" || comment === "/*__PS_GUARD_MAIN_END__*/") {
        out.push(comment);
      }
      i = end >= 0 ? end + 2 : n;
      continue;
    }
    // Strings (' or ")
    if (ch === 34 || ch === 39) {
      const q = ch;
      const start = i++;
      while (i < n) {
        const c = src.charCodeAt(i++);
        if (c === 92 && i < n) { i++; continue; }
        if (c === q) break;
      }
      out.push(src.slice(start, i));
      prevSigType = "str";
      prevSigVal = "";
      continue;
    }
    // Template literal (`...`)
    if (ch === 96) {
      const start = i++;
      let exprDepth = 0;
      while (i < n) {
        const c = src.charCodeAt(i++);
        if (c === 92 && i < n) { i++; continue; }
        if (exprDepth === 0 && c === 36 && i < n && src.charCodeAt(i) === 123) {
          i++;
          exprDepth = 1;
          continue;
        }
        if (exprDepth > 0) {
          if (c === 123) exprDepth++;
          else if (c === 125) exprDepth--;
          continue;
        }
        if (c === 96) break;
      }
      out.push(src.slice(start, i));
      prevSigType = "str";
      prevSigVal = "";
      continue;
    }
    // Regex literal vs division operator
    if (ch === 47) {
      const canBeRegex =
        prevSigType === "punct" ||
        (prevSigType === "ident" && regexAllowedAfterKw.has(prevSigVal));
      if (canBeRegex) {
        const start = i++;
        let inClass = false;
        while (i < n) {
          const c = src.charCodeAt(i++);
          if (c === 92 && i < n) { i++; continue; }
          if (c === 91) { inClass = true; continue; }
          if (c === 93) { inClass = false; continue; }
          if (c === 47 && !inClass) break;
          if (c === 10) break;
        }
        while (i < n && isIdentPart(src.charCodeAt(i))) i++;
        out.push(src.slice(start, i));
        prevSigType = "close";
        prevSigVal = "";
        continue;
      }
    }
    // Identifier
    if (isIdentStart(ch)) {
      const start = i++;
      while (i < n && isIdentPart(src.charCodeAt(i))) i++;
      const ident = src.slice(start, i);
      const isPropAccess = prevSigVal === ".";
      let nextNonWs = i;
      while (nextNonWs < n && (src.charCodeAt(nextNonWs) === 32 || src.charCodeAt(nextNonWs) === 9)) nextNonWs++;
      const isObjKey = src.charCodeAt(nextNonWs) === 58 && prevSigVal !== "?";
      if (!isPropAccess && !isObjKey && renameMap.has(ident)) {
        out.push(renameMap.get(ident));
      } else {
        out.push(ident);
      }
      prevSigType = "ident";
      prevSigVal = ident;
      continue;
    }
    // Number
    if (ch >= 48 && ch <= 57) {
      const start = i++;
      while (i < n && (isIdentPart(src.charCodeAt(i)) || src.charCodeAt(i) === 46)) i++;
      out.push(src.slice(start, i));
      prevSigType = "num";
      prevSigVal = "";
      continue;
    }
    // Punctuation
    const p = src[i++];
    out.push(p);
    if (p === ")" || p === "]") {
      prevSigType = "close";
      prevSigVal = p;
    } else {
      prevSigType = "punct";
      prevSigVal = p;
    }
  }
  return out.join("");
}

function buildBrowserGuardScript({
  basePath = "/__proxysnare",
  mode = "strict",
  protectedPaths = ["/api"],
  protectedRules = null,
  initialBoot = null,
  serverVerifyPubB64 = "",
  userGestureWindowMs = 15_000,
  requireVeilBreak = false,
  allowDevTools = false,
  blockCdpActive = !allowDevTools,
  blockConsoleEval = true,
  collectConsoleEvalTelemetry = (blockConsoleEval || !allowDevTools),
  requireGuardIntegrity = true,
  failClosedOnTamper = true,
  stealthMode = false,
  disableBootEndpoint = false,
  powPrefix = "PS_POW_V2",
  hkdfPrefix = "PS_ECDH_V2",
  signPrefix = "PS2",
  mangleSeed = "",
  embeddedVeilBreakScript = "",
} = {}) {
  const normBase = String(basePath || "/__proxysnare").replace(/\/+$/, "") || "/__proxysnare";
  const rawMode = String(mode || "strict").trim().toLowerCase();
  const normMode = rawMode === "observe" ? "monitor" : rawMode;
  const bootJson = escapeInlineJson(initialBoot || null);
  const verJson = escapeInlineJson(pkgVersion);
  if (normMode === "off") {
    return compactGeneratedJs(`(() => {
  "use strict";
  const INITIAL_BOOT_INLINE = ${bootJson};
  /*__PS_GUARD_MAIN_START__*/function __psGuardMain() {
    if (typeof window === "undefined") return;
    const psApi = Object.freeze({
      ready: () => Promise.resolve(true),
      detectCdpActive: () => false,
      guardHash: () => "OFF",
      version: ${verJson},
      mode: "off",
    });
    try {
      Object.defineProperty(window, "ProxySnare", { value: psApi, writable: false, enumerable: true, configurable: false });
    } catch {}
  }/*__PS_GUARD_MAIN_END__*/
  __psGuardMain(INITIAL_BOOT_INLINE);
})();
`);
  }
  const rules = serializeRulesForScript(
    Array.isArray(protectedRules) && protectedRules.length > 0 ? protectedRules : protectedPaths
  );
  const rulesJson = escapeInlineJson(rules);
  const bpJson = escapeInlineJson(normBase);
  const pubJson = escapeInlineJson(String(serverVerifyPubB64 || ""));
  const ugWin = Number.isFinite(userGestureWindowMs) && userGestureWindowMs > 0 ? Math.round(userGestureWindowMs) : 15_000;
  const reqVbJson = escapeInlineJson(Boolean(requireVeilBreak));
  const allowDtJson = escapeInlineJson(Boolean(allowDevTools));
  const blockCdpJson = escapeInlineJson(Boolean(blockCdpActive));
  const blockCeJson = escapeInlineJson(Boolean(blockConsoleEval));
  const collectCeJson = escapeInlineJson(Boolean(collectConsoleEvalTelemetry));
  const reqGiJson = escapeInlineJson(Boolean(requireGuardIntegrity));
  const failClosedTamperJson = escapeInlineJson(Boolean(failClosedOnTamper));
  const isMonitorJson = escapeInlineJson(normMode === "monitor");
  const isStealthMode = Boolean(stealthMode);
  const stealthJson = escapeInlineJson(isStealthMode);
  const disableBootJson = escapeInlineJson(Boolean(disableBootEndpoint));
  const powPfxStr = String(powPrefix || "PS_POW_V2");
  const hkdfPfxStr = String(hkdfPrefix || "PS_ECDH_V2");
  const signPfxStr = String(signPrefix || "PS2");
  const powEnc = isStealthMode ? encodeXorAscii(powPfxStr, `pow|${mangleSeed}`) : null;
  const hkdfEnc = isStealthMode ? encodeXorAscii(hkdfPfxStr, `hkdf|${mangleSeed}`) : null;
  const signEnc = isStealthMode ? encodeXorAscii(signPfxStr, `sign|${mangleSeed}`) : null;
  const authEnc = isStealthMode ? encodeXorAscii("PS_HS_AUTH_V1|", `auth|${mangleSeed}`) : null;
  const hasEmbeddedVb = typeof embeddedVeilBreakScript === "string" && embeddedVeilBreakScript.trim().length > 0;
  const embeddedVbJson = escapeInlineJson(hasEmbeddedVb);
  const embeddedVbBlock = hasEmbeddedVb
    ? `\n    // Private lexical closure embedding VeilBreak SDK (unreachable from window / Symbol.for / MutationObserver)\n    ${embeddedVeilBreakScript.trim()}\n`
    : "";

  const generated = compactGeneratedJs(`(() => {
  "use strict";
  const INITIAL_BOOT_INLINE = ${bootJson};
  /*__PS_GUARD_MAIN_START__*/function __psGuardMain(INITIAL_BOOT_ARG) {
    if (typeof window === "undefined") return;

    // Capture native intrinsics, constructors, prototypes & well-known Symbols before any page/DevTools script can overwrite them
    const _Object = Object;
    const _objProto = _Object.prototype;
    const _Array = Array;
    const _arrProto = _Array.prototype;
    const _RegExp = RegExp;
    const _regExpProto = _RegExp.prototype;
    const _Function = Function;
    const _fnProto = _Function.prototype;
    const _Reflect = Reflect;
    const _Date = Date;
    const _Math = Math;
    const _JSON = JSON;
    const _Symbol = typeof Symbol === "function" ? Symbol : null;
    const _symSpecies = _Symbol ? _Symbol.species : null;
    const _symIterator = _Symbol ? _Symbol.iterator : null;
    const _symReplace = _Symbol ? _Symbol.replace : null;
    const _symSplit = _Symbol ? _Symbol.split : null;
    const _symMatch = _Symbol ? _Symbol.match : null;
    const _symToStringTag = _Symbol ? _Symbol.toStringTag : null;
    const _ArrayBuffer = typeof ArrayBuffer === "function" ? ArrayBuffer : null;
    const _arrayBufferProto = _ArrayBuffer ? _ArrayBuffer.prototype : null;
    const _CryptoKey = typeof CryptoKey === "function" ? CryptoKey : null;
    const _cryptoKeyProto = _CryptoKey ? _CryptoKey.prototype : null;
    const _Error = Error;
    const _TypeError = TypeError;
    const _String = String;
    const _reflectApply = _Reflect.apply;
    const _ra = _reflectApply;
    const _p0 = _Object.getOwnPropertyDescriptor;
    const _hasOwn = _objProto.hasOwnProperty;
    const _hasZoneAtLoad = Boolean(window.Zone && (typeof window.Zone === "function" || typeof window.Zone === "object") && window.Zone.current && typeof window.Zone.current === "object");
    const _isZonePromFn = (fn) =>
      typeof fn === "function" &&
      (fn.name === "ZoneAwarePromise" ||
        (_ra(_hasOwn, fn, ["toString"]) && typeof fn.toString === "function" && fn.toString() === "function ZoneAwarePromise() { [native code] }"));
    const _zPromDesc = _hasZoneAtLoad && _isZonePromFn(Promise) ? _p0(window, "__zone_symbol__Promise") : null;
    const _p6 =
      (_zPromDesc && !_zPromDesc.get && !_zPromDesc.set && typeof _zPromDesc.value === "function")
        ? _zPromDesc.value
        : Promise;
    const _zThenDesc = _hasZoneAtLoad && _p6 && _p6.prototype ? _p0(_p6.prototype, "__zone_symbol__then") : null;
    const _nativePromiseThen =
      (_zThenDesc && !_zThenDesc.get && !_zThenDesc.set && typeof _zThenDesc.value === "function")
        ? _zThenDesc.value
        : _p6.prototype.then;
    const _Uint8Array = Uint8Array;
    const _Int32Array = Int32Array;
    const _MathRound = _Math.round;
    const _MathCeil = _Math.ceil;
    const _MathMin = _Math.min;
    const _MathMax = _Math.max;
    const _MathFloor = _Math.floor;
    const _MathClz32 = _Math.clz32;
    const _fnCall = _fnProto.call;
    const _fnApply = _fnProto.apply;
    const _fnBind = _fnProto.bind;
    const _p8 = _Object.defineProperty;
    const _objCreate = _Object.create;
    const _defData = (obj, k, val, writable, configurable, enumerable) => {
      const d = _objCreate(null);
      d.value = val;
      if (writable !== undefined) d.writable = writable;
      if (configurable !== undefined) d.configurable = configurable;
      if (enumerable !== undefined) d.enumerable = enumerable;
      return _p8(obj, k, d);
    };
    const _defGet = (obj, k, getter, configurable) => {
      const d = _objCreate(null);
      d.get = getter;
      if (configurable !== undefined) d.configurable = configurable;
      return _p8(obj, k, d);
    };
    const _copyNullDesc = (src) => {
      const d = _objCreate(null);
      if ("enumerable" in src) d.enumerable = src.enumerable;
      if ("configurable" in src) d.configurable = src.configurable;
      if ("get" in src || "set" in src) {
        if ("get" in src) d.get = src.get;
        if ("set" in src) d.set = src.set;
      } else {
        if ("value" in src) d.value = src.value;
        if ("writable" in src) d.writable = src.writable;
      }
      return d;
    };
    const _pe = _Object.getOwnPropertyNames;
    const _getProto = _Object.getPrototypeOf;
    const _objFreeze = _Object.freeze;
    const _isFrozen = _Object.isFrozen;
    const _fnToString = _fnProto.toString;
    const _regexTest = _regExpProto.test;
    const _regexExec = _regExpProto.exec;
    const _pa = _symReplace ? _regExpProto[_symReplace] : null;
    const _promiseSpeciesGet = _symSpecies ? (_p0(_p6, _symSpecies)?.get || null) : null;
    const _arrayIter = _symIterator ? _arrProto[_symIterator] : null;
    const _isArray = _Array.isArray;
    const _arrayValues = _arrProto.values;
    const _arrIterProto = _arrayValues ? (() => { try { return _getProto(_ra(_arrayValues, [], [])); } catch { return null; } })() : null;
    const _arrIterNext = _arrIterProto && typeof _arrIterProto.next === "function" ? _arrIterProto.next : null;
    const _strProto = _getProto("");
    const _strSplit = _strProto.split;
    const _strIncludes = _strProto.includes;
    const _strReplace = _strProto.replace;
    const _strTrim = _strProto.trim;
    const _p1 = _strProto.startsWith;
    const _strEndsWith = _strProto.endsWith;
    const _pv = _strProto.toLowerCase;
    const _pz = _strProto.toUpperCase;
    const _p11 = _strProto.charCodeAt;
    const _strCharAt = _strProto.charAt;
    const _strSlice = _strProto.slice;
    const _p7 = _strProto.indexOf;
    const _strLastIndexOf = _strProto.lastIndexOf;
    const rxTest = (re, s) => _ra(_regexExec, re, [s]) !== null;
    const _gp = (p, k) => (p ? (_p0(p, k)?.get || null) : null);
    const _mp = (p, k) => (p && typeof p[k] === "function" ? p[k] : null);
    const _URL = URL;
    const _urlProto = _URL && _URL.prototype ? _URL.prototype : null;
    const _urlOriginGet = _gp(_urlProto, "origin");
    const _urlPathnameGet = _gp(_urlProto, "pathname");
    const _urlSchemeGet = _gp(_urlProto, "protocol");
    const _urlHrefGet = _gp(_urlProto, "href");
    const _EMPTY_U8 = new _Uint8Array(0);
    const _typedArrayProto = _Uint8Array && _Uint8Array.prototype ? _getProto(_Uint8Array.prototype) : null;
    const _taToStringTagGet = _symToStringTag ? _gp(_typedArrayProto, _symToStringTag) : null;
    const _taByteLenGet = _gp(_typedArrayProto, "byteLength");
    const _u8Set = _mp(_typedArrayProto, "set") || _mp(_Uint8Array && _Uint8Array.prototype, "set");
    const _SymbolFor = _Symbol && typeof _Symbol.for === "function" ? _Symbol.for : null;
    const _TextEncoder = typeof TextEncoder === "function" ? TextEncoder : null;
    const _TextEncoderProto = _TextEncoder && _TextEncoder.prototype ? _TextEncoder.prototype : null;
    const _textEncoder = _TextEncoder ? new _TextEncoder() : null;
    const _encode = _mp(_TextEncoderProto, "encode");
    const _encodeUtf8 = (s) => (_encode && _textEncoder ? _ra(_encode, _textEncoder, [_String(s)]) : _textEncoder.encode(_String(s)));
    const _textDecoder = typeof TextDecoder === "function" ? new TextDecoder() : null;
    const _decodeUtf8 = _textDecoder && TextDecoder.prototype ? TextDecoder.prototype.decode : null;
    const _jsonStringify = _JSON.stringify;
    const _jsonParse = _JSON.parse;
    const _Headers = typeof Headers === "function" ? Headers : null;
    const _HeadersProto = _Headers && _Headers.prototype ? _Headers.prototype : null;
    const _hdrSet = _mp(_HeadersProto, "set");
    const _hdrGet = _mp(_HeadersProto, "get");
    const _hdrHas = _mp(_HeadersProto, "has");
    const _WeakMap = typeof WeakMap === "function" ? WeakMap : null;
    const _wmProto = _WeakMap && _WeakMap.prototype ? _WeakMap.prototype : null;
    const _wmGet = _mp(_wmProto, "get");
    const _wmSet = _mp(_wmProto, "set");
    const _zMoDesc = _hasZoneAtLoad ? _p0(window, "__zone_symbol__MutationObserver") : null;
    const _pk =
      (_zMoDesc && !_zMoDesc.get && !_zMoDesc.set && typeof _zMoDesc.value === "function")
        ? _zMoDesc.value
        : (typeof MutationObserver === "function" ? MutationObserver : null);
    const _moProto = _pk && _pk.prototype ? _pk.prototype : null;
    const _moObserve = _mp(_moProto, "observe");
    const _moTakeRecords = _mp(_moProto, "takeRecords");
    const _moDisconnect = _mp(_moProto, "disconnect");
    const _MutationRecord = typeof MutationRecord === "function" ? MutationRecord : null;
    const _mrProto = _MutationRecord && _MutationRecord.prototype ? _MutationRecord.prototype : null;
    const _mrTypeGet = _gp(_mrProto, "type");
    const _mrAddedGet = _gp(_mrProto, "addedNodes");
    const _mrTargetGet = _gp(_mrProto, "target");
    const _mrAttrGet = _gp(_mrProto, "attributeName");
    const _mrOldValGet = _gp(_mrProto, "oldValue");
    const _p9 = typeof PerformanceObserver === "function" ? PerformanceObserver : null;
    const _poProto = _p9 && _p9.prototype ? _p9.prototype : null;
    const _poObserve = _mp(_poProto, "observe");
    const _poTakeRecords = _mp(_poProto, "takeRecords");
    const _poDisconnect = _mp(_poProto, "disconnect");
    const _PerfObsEntryList = typeof PerformanceObserverEntryList === "function" ? PerformanceObserverEntryList : null;
    const _poListGetEntries = _PerfObsEntryList && _PerfObsEntryList.prototype && typeof _PerfObsEntryList.prototype.getEntries === "function" ? _PerfObsEntryList.prototype.getEntries : null;
    const _PerfEntry = typeof PerformanceEntry === "function" ? PerformanceEntry : null;
    const _peProto = _PerfEntry && _PerfEntry.prototype ? _PerfEntry.prototype : null;
    const _peNameGet = _peProto ? (_p0(_peProto, "name")?.get || null) : null;
    const _peStartTimeGet = _peProto ? (_p0(_peProto, "startTime")?.get || null) : null;
    const _peDurationGet = _peProto ? (_p0(_peProto, "duration")?.get || null) : null;
    const _p2 = typeof PerformanceResourceTiming === "function" ? PerformanceResourceTiming : null;
    const _prtProto = _p2 && _p2.prototype ? _p2.prototype : null;
    const _prtInitTypeGet = _prtProto ? (_p0(_prtProto, "initiatorType")?.get || null) : null;
    const _prtStatusGet = _prtProto ? (_p0(_prtProto, "responseStatus")?.get || null) : null;
    const _prtDecodedGet = _prtProto ? (_p0(_prtProto, "decodedBodySize")?.get || null) : null;
    const _prtTransferGet = _prtProto ? (_p0(_prtProto, "transferSize")?.get || null) : null;
    const _prtEncodedGet = _prtProto ? (_p0(_prtProto, "encodedBodySize")?.get || null) : null;
    const _prtRedirEndGet = _prtProto ? (_p0(_prtProto, "redirectEnd")?.get || null) : null;
    const _prtRespStartGet = _prtProto ? (_p0(_prtProto, "responseStart")?.get || null) : null;
    const _prtRespEndGet = _prtProto ? (_p0(_prtProto, "responseEnd")?.get || null) : null;
    const _Event = typeof Event === "function" ? Event : null;
    const _isTrustedGet = _Event && _Event.prototype ? (_p0(_Event.prototype, "isTrusted")?.get || null) : null;
    const _EventTarget = typeof EventTarget === "function" ? EventTarget : null;
    const _etProto = _EventTarget && _EventTarget.prototype ? _EventTarget.prototype : null;
    const _winIsEventTarget = Boolean(_EventTarget && window instanceof _EventTarget);
    const _zAelDesc = _hasZoneAtLoad && _etProto ? _p0(_etProto, "__zone_symbol__addEventListener") : null;
    const _addEventListener =
      (_zAelDesc && !_zAelDesc.get && !_zAelDesc.set && typeof _zAelDesc.value === "function")
        ? _zAelDesc.value
        : (_winIsEventTarget && _etProto && typeof _etProto.addEventListener === "function"
            ? _etProto.addEventListener
            : (typeof window.addEventListener === "function" ? window.addEventListener : null));
    const _listen = (target, ev, fn, opts) => {
      if (!target) return;
      if (_addEventListener && (_winIsEventTarget || target === window)) {
        try { _ra(_addEventListener, target, [ev, fn, opts]); return; } catch {}
      }
      if (typeof target.addEventListener === "function") target.addEventListener(ev, fn, opts);
    };
    const _zStDesc = _hasZoneAtLoad ? _p0(window, "__zone_symbol__setTimeout") : null;
    const _setTimeout = (_zStDesc && !_zStDesc.get && !_zStDesc.set && typeof _zStDesc.value === "function") ? _zStDesc.value : (typeof setTimeout === "function" ? setTimeout : null);
    const _zCtDesc = _hasZoneAtLoad ? _p0(window, "__zone_symbol__clearTimeout") : null;
    const _clearTimeout = (_zCtDesc && !_zCtDesc.get && !_zCtDesc.set && typeof _zCtDesc.value === "function") ? _zCtDesc.value : (typeof clearTimeout === "function" ? clearTimeout : null);
    const _Response = typeof Response === "function" ? Response : null;
    const _RespProto = _Response && _Response.prototype ? _Response.prototype : null;
    const _ResponseJson = _mp(_RespProto, "json");
    const _respClone = _mp(_RespProto, "clone");
    const _respArrayBuffer = _mp(_RespProto, "arrayBuffer");
    const _respStatusGet = _gp(_RespProto, "status");
    const _respHeadersGet = _gp(_RespProto, "headers");
    const _respRedirectedGet = _gp(_RespProto, "redirected");
    const _respUrlGet = _gp(_RespProto, "url");
    const _respTypeGet = _gp(_RespProto, "type");
    const _rawFetch = typeof window.fetch === "function" ? window.fetch : null;
    const origFetch = _rawFetch ? _ra(_fnBind, _rawFetch, [window]) : null;
    const _getRandomValues =
      typeof Crypto !== "undefined" && Crypto.prototype && typeof Crypto.prototype.getRandomValues === "function"
        ? Crypto.prototype.getRandomValues
        : (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function" ? crypto.getRandomValues : null);
    const _pf =
      typeof Performance !== "undefined" && Performance.prototype && typeof Performance.prototype.getEntriesByType === "function"
        ? Performance.prototype.getEntriesByType
        : (typeof performance !== "undefined" && typeof performance.getEntriesByType === "function" ? performance.getEntriesByType : null);
    const hasXhr = typeof XMLHttpRequest !== "undefined";
    const OrigXHR = hasXhr ? XMLHttpRequest : null;
    const _XhrProto = hasXhr ? XMLHttpRequest.prototype : null;
    const origOpen = _XhrProto ? _XhrProto.open : null;
    const origSend = _XhrProto ? _XhrProto.send : null;
    const origAbort = _XhrProto ? _XhrProto.abort : null;
    const origSetHdr = _XhrProto ? _XhrProto.setRequestHeader : null;
    const origOverrideMime = _XhrProto ? _XhrProto.overrideMimeType : null;
    const _xhrReadyStateGet = _gp(_XhrProto, "readyState");
    const _xhrStatusGet = _gp(_XhrProto, "status");
    const _xhrResponseUrlGet = _gp(_XhrProto, "responseURL");
    const _xhrGetRespHdr = _mp(_XhrProto, "getResponseHeader");
    const _rg = (o, g, p) => (g ? _ra(g, o, []) : o[p]);
    const readRespStatus = (r) => _rg(r, _respStatusGet, "status");
    const readRespHeaders = (r) => _rg(r, _respHeadersGet, "headers");
    const readRespRedirected = (r) => _rg(r, _respRedirectedGet, "redirected");
    const readRespUrl = (r) => _rg(r, _respUrlGet, "url");
    const readRespType = (r) => _rg(r, _respTypeGet, "type");
    const readHdr = (h, k) => (h ? (_hdrGet ? _ra(_hdrGet, h, [k]) : h.get(k)) : null);
    const readRespCloneJson = (r) => {
      const c = _respClone ? _ra(_respClone, r, []) : r.clone();
      return _ResponseJson ? _ra(_ResponseJson, c, []) : c.json();
    };
    const readXhrReadyState = (x) => _rg(x, _xhrReadyStateGet, "readyState");
    const readXhrStatus = (x) => _rg(x, _xhrStatusGet, "status");
    const readXhrResponseUrl = (x) => _rg(x, _xhrResponseUrlGet, "responseURL");
    const readXhrRespHdr = (x, k) => (_xhrGetRespHdr ? _ra(_xhrGetRespHdr, x, [k]) : x.getResponseHeader(k));
    const _Document = typeof Document === "function" ? Document : null;
    const _docProto = _Document ? _Document.prototype : null;
    const _Node = typeof Node === "function" ? Node : null;
    const _nodeProto = _Node ? _Node.prototype : null;
    const _HTMLIFrameElement = typeof HTMLIFrameElement === "function" ? HTMLIFrameElement : null;
    const _iframeProto = _HTMLIFrameElement ? _HTMLIFrameElement.prototype : null;
    const _Element = typeof Element === "function" ? Element : null;
    const _HTMLElement = typeof HTMLElement === "function" ? HTMLElement : null;
    const _elProto = _Element && _Element.prototype ? _Element.prototype : null;
    const _htmElProto = _HTMLElement && _HTMLElement.prototype ? _HTMLElement.prototype : null;
    const _docCreateElement = _docProto ? _docProto.createElement : null;
    const _nodeAppendChild = _nodeProto ? _nodeProto.appendChild : null;
    const _nodeTypeGet = _gp(_nodeProto, "nodeType");
    const _docElGet = _gp(_docProto, "documentElement");
    const _iframeCwGet = _gp(_iframeProto, "contentWindow");
    const _elGetAttr = _elProto ? _elProto.getAttribute : null;
    const _elGetAttrNames = _mp(_elProto, "getAttributeNames");
    const _elGetByTag = _mp(_elProto, "getElementsByTagName");
    const _elSetAttr = _mp(_elProto, "setAttribute");
    const _elSetAttrNS = _mp(_elProto, "setAttributeNS");
    const _elSetAttrNode = _mp(_elProto, "setAttributeNode");
    const _elSetAttrNodeNS = _mp(_elProto, "setAttributeNodeNS");
    const _Attr = typeof Attr === "function" ? Attr : null;
    const _attrProto = _Attr && _Attr.prototype ? _Attr.prototype : null;
    const _attrNameGet = _gp(_attrProto, "name");
    const _attrLocalNameGet = _gp(_attrProto, "localName");
    const _attrValGet = _gp(_attrProto, "value");
    const _attrNsGet = _gp(_attrProto, "namespaceURI");
    const _elInsertAdjHtml = _mp(_elProto, "insertAdjacentHTML");
    const _elInnerHtmlDesc = _elProto ? _p0(_elProto, "innerHTML") : null;
    const _nodeInsertBefore = _mp(_nodeProto, "insertBefore");
    const _nodeReplaceChild = _mp(_nodeProto, "replaceChild");
    const _History = typeof History === "function" ? History : null;
    const _histProto = _History ? _History.prototype : null;
    const _histPushState = _mp(_histProto, "pushState");
    const _histReplaceState = _mp(_histProto, "replaceState");
    const _elAttachShadow = _mp(_elProto, "attachShadow");
    const _elShadowRootGet = _gp(_elProto, "shadowRoot");
    const _ShadowRoot = typeof ShadowRoot === "function" ? ShadowRoot : null;
    const _DocumentFragment = typeof DocumentFragment === "function" ? DocumentFragment : null;
    const _elRemove = _mp(_elProto, "remove");
    const _pg = _Error && _Error.prototype ? (_p0(_Error.prototype, "stack")?.get || null) : null;
    const _errInstStackGet = !_pg ? (_p0(new _Error(), "stack")?.get || null) : null;
    const _errStackGet = _pg || _errInstStackGet;
    const _hasInitialStackTraceLimit = "stackTraceLimit" in _Error;
    // Detect V8's leading "Error" stack header AND capture native V8 CallSite.prototype methods inside a unified
    // save/restore block so pre-existing writable/configurable Error.prepareStackTrace formatters (e.g. source-map-support, Bluebird)
    // neither break V8 detection (false-positive TAMPERED_GUARD) nor get overwritten!
    const _capSites = (_, sites) => sites;
    let _p4 = false;
    let _callSiteCaptureTampered = false;
    let _callSiteProto = null;
    let _csGetFileName = null;
    let _csGetSrcUrl = null;
    let _csIsEval = null;
    let _csIsNative = null;
    let _csIsPromiseAll = null;
    let _csGetFnName = null;
    let _csGetLineNumber = null;
    let _csToString = null;
    (() => {
      const checkV8Header = () => {
        try {
          const pe = new _Error();
          _defData(pe, "name", "Error", true, true);
          _defData(pe, "message", "", true, true);
          const st = _errStackGet ? _ra(_errStackGet, pe, []) : pe.stack;
          if (typeof st !== "string" || !st) return false;
          const nl = _ra(_p7, st, ["\\n"]);
          const first = nl >= 0 ? _ra(_strSlice, st, [0, nl]) : st;
          return _ra(_strTrim, first, []) === "Error";
        } catch {
          return false;
        }
      };
      if (_pg) {
        _p4 = checkV8Header();
        return;
      }
      try {
        const pDesc0 = _p0(_Error, "prepareStackTrace");
        const pInh0 = !pDesc0 && ("prepareStackTrace" in _Error);
        const pLocked0 = Boolean(pInh0 || (pDesc0 && !pDesc0.configurable && (!pDesc0.writable || pDesc0.get || pDesc0.set)));
        const stlDesc0 = _p0(_Error, "stackTraceLimit");
        const stlInh0 = _hasInitialStackTraceLimit && !stlDesc0 && ("stackTraceLimit" in _Error);
        const stlAcc0 = Boolean(stlDesc0 && (stlDesc0.get || stlDesc0.set));
        const stlVal0 = typeof _Error.stackTraceLimit === "number" ? _Error.stackTraceLimit : NaN;
        const stlLocked0 = Boolean(stlInh0 || (stlDesc0 && !stlDesc0.configurable && (stlAcc0 || (!stlDesc0.writable && !(stlVal0 >= 2)))));
        if (pLocked0 || stlLocked0) {
          _p4 = checkV8Header();
          if (_p4 || pLocked0 || stlLocked0) _callSiteCaptureTampered = true;
          return;
        }
        let savedPst0;
        let clA0 = false;
        let clD0 = false;
        if (pDesc0) {
          if (pDesc0.writable && !pDesc0.get && !pDesc0.set) { savedPst0 = _Error.prepareStackTrace; clA0 = true; }
          else if (pDesc0.configurable) { clD0 = true; }
        }
        let savedStl0;
        let rStlA0 = false;
        let rStlD0 = false;
        try {
          if (_hasInitialStackTraceLimit && (!(stlVal0 >= 2) || stlAcc0)) {
            if (!stlDesc0 || (stlDesc0.writable && !stlAcc0)) {
              savedStl0 = _Error.stackTraceLimit;
              _Error.stackTraceLimit = 64;
              rStlA0 = true;
            } else if (stlDesc0.configurable) {
              _defData(_Error, "stackTraceLimit", 64, true, true);
              rStlD0 = true;
            }
          }
          if (clD0) _defData(_Error, "prepareStackTrace", undefined, true, true);
          else if (pDesc0) _Error.prepareStackTrace = undefined;
          _p4 = checkV8Header();
          if (_p4) {
            if (clD0) _defData(_Error, "prepareStackTrace", _capSites, true, true);
            else _Error.prepareStackTrace = _capSites;
            const pe2 = new _Error();
            const rawSites0 = _errStackGet ? _ra(_errStackGet, pe2, []) : pe2.stack;
            if (_isArray(rawSites0) && rawSites0.length > 0 && rawSites0[0] && typeof rawSites0[0] === "object") {
              const csp = _getProto(rawSites0[0]);
              if (csp && typeof csp.getFileName === "function" && typeof csp.isEval === "function") {
                _callSiteProto = csp;
                _csGetFileName = csp.getFileName;
                _csGetSrcUrl = typeof csp.getScriptNameOrSourceURL === "function" ? csp.getScriptNameOrSourceURL : null;
                _csIsEval = csp.isEval;
                _csIsNative = typeof csp.isNative === "function" ? csp.isNative : null;
                _csIsPromiseAll = typeof csp.isPromiseAll === "function" ? csp.isPromiseAll : null;
                _csGetFnName = typeof csp.getFunctionName === "function" ? csp.getFunctionName : null;
                _csGetLineNumber = typeof csp.getLineNumber === "function" ? csp.getLineNumber : null;
                _csToString = typeof csp.toString === "function" ? csp.toString : null;
              }
            }
            if (!_callSiteProto || !_csGetFileName || !_csIsEval) {
              _callSiteCaptureTampered = true;
            }
          }
        } finally {
          if (rStlA0) { try { _Error.stackTraceLimit = savedStl0; } catch {} }
          else if (rStlD0) { try { _p8(_Error, "stackTraceLimit", _copyNullDesc(stlDesc0)); } catch {} }
          if (clA0) { try { _Error.prepareStackTrace = savedPst0; } catch {} }
          else if (clD0) { try { _p8(_Error, "prepareStackTrace", _copyNullDesc(pDesc0)); } catch {} }
          else if (_p4) { try { _Error.prepareStackTrace = undefined; } catch {} }
        }
      } catch {
        _callSiteCaptureTampered = true;
      }
    })();
    const _rawDateNow = Date.now;
    const _rawPerfNow =
      typeof Performance !== "undefined" && Performance.prototype && typeof Performance.prototype.now === "function"
        ? Performance.prototype.now
        : (typeof performance !== "undefined" && typeof performance.now === "function" ? performance.now : null);
    const _dateNow = () => _ra(_rawDateNow, Date, []);
    const _perfNow = _rawPerfNow ? () => _ra(_rawPerfNow, performance, []) : null;
    const monoNow = () => (_perfNow ? _perfNow() : _dateNow());
    // Single unified native-code regex pair (replaces ~87 per-method RegExp literals; immune to window.RegExp hooks & .bind(null)!)
    const _NATIVE_FN_RE = /^function\\s+(\\[Symbol\\.[A-Za-z]+\\]|[A-Za-z0-9_$]+)\\s*\\(\\s*\\)\\s*\\{\\s*\\[native code\\]\\s*\\}$/;
    const _NATIVE_GET_RE = /^function\\s+(?:get\\s+)?(\\[Symbol\\.[A-Za-z]+\\]|[A-Za-z0-9_$]+)\\s*\\(\\s*\\)\\s*\\{\\s*\\[native code\\]\\s*\\}$/;
    const _ERR_INST_STACK_GET_RE = /^function(?:\\s+(?:get\\s+)?stack)?\\s*\\(\\s*\\)\\s*\\{\\s*\\[native code\\]\\s*\\}$/;
    const _ARR_IDX_RE = /^(?:0|[1-9]\\d*)$/;
    const _WS_RE = /\\s/;
    const isNativeNamed = (fn, name, toStrFn = _fnToString, execFn = _regexExec, applyFn = _reflectApply, isGetter = false) => {
      if (typeof fn !== "function") return false;
      const m = applyFn(execFn, isGetter ? _NATIVE_GET_RE : _NATIVE_FN_RE, [applyFn(toStrFn, fn, [])]);
      return m !== null && m[1] === name;
    };
    const hasProtoIndexPollutionFast = () =>
      ("0" in _arrProto) || ("1" in _arrProto) || ("2" in _arrProto) || ("3" in _arrProto) || ("4" in _arrProto);
    const hasProtoIndexPollution = (getNamesFn = _pe, execFn = _regexExec, applyFn = _reflectApply) => {
      const ap = getNamesFn(_arrProto);
      for (let i = 0; i < ap.length; i++) {
        if (applyFn(execFn, _ARR_IDX_RE, [ap[i]]) !== null) return true;
      }
      const op = getNamesFn(_objProto);
      for (let i = 0; i < op.length; i++) {
        if (applyFn(execFn, _ARR_IDX_RE, [op[i]]) !== null) return true;
      }
      return false;
    };
    const _EXT_SCHEME_RE = /^(?:chrome|moz|safari(?:-web)?)-extension:\\/\\//i;
    const _EXEC_CLASSIC_SCRIPT_MIME_RE = /^(?:(?:application|text)\\/(?:javascript|ecmascript|x-javascript|x-ecmascript)|text\\/(?:javascript1\\.[0-5]|jscript|livescript))$/;
    const _LINE_COL_PAREN_RE = /:\\d+(?::\\d+)?\\)$/;
    const _SUS_AUTOMATION_RE = /^(\\$?cdc_|__playwright|__pw_manual|__pwInitScripts|__puppeteer|__webdriver|_selenium|_Selenium|__fxdriver|__driver_|domAutomation|callPhantom|_phantom|__nightmare|__lastWatir)/i;
    const _FAST_AUTOMATION_KEYS = [
      "__playwright", "__pw_manual", "__pwInitScripts", "__puppeteer_evaluation_script__",
      "__webdriver_evaluate", "__selenium_evaluate", "__webdriver_script_function",
      "__fxdriver_evaluate", "__driver_evaluate", "domAutomation", "domAutomationController",
      "callPhantom", "_phantom", "__nightmare", "__lastWatirAlert", "_Selenium_IDE_Recorder",
    ];
    const _EXPLICIT_EVAL_RE = /pptr:\\/\\/|devtools:\\/\\/|inspector:\\/\\/|debugger eval code|__puppeteer_evaluation_script__|__playwright_evaluation_script__|UtilityScript\\./i;
    const _LOC_PREFIX_RE = /^(?:[A-Za-z][A-Za-z0-9+.-]*:\\/\\/|(?:about|blob|data|file|javascript):|debugger eval code|\\[native code\\]|<anonymous>|VM\\d+:|eval\\b|$)/i;
    const _BARE_URL_LOC_RE = /^(?:https?|webpack(?:-internal)?):\\/\\/[^\\s]+$/i;
    const _HTTP_URL_PREFIX_RE = /^https?:\\/\\//i;
    const _AT_EVAL_PREFIX_RE = /^at\\s+eval\\s*\\(/i;
    const _EVAL_TAIL_ANON_RE = /(?:<anonymous>(?::\\d+(?::\\d+)?)?|VM\\d+:\\d+(?::\\d+)?)$/i;
    const _ANON_FRAME_RE = /(?:^|,\\s*|\\(\\s*)(?:<anonymous>(?::\\d+|$)|VM\\d+:\\d+|eval\\s+at\\s+<anonymous>)/i;
    const _V8_NATIVE_BUILTIN_FRAME_RE = /^at\\s+(?:new\\s+)?(?!eval\\b)(?:[A-Za-z_$][\\w$ ]*\\.)?(?:\\[Symbol\\.[A-Za-z]+\\]|[A-Za-z_$][\\w$.]*)(?:\\s+\\[as\\s+(?:\\[Symbol\\.[A-Za-z]+\\]|[A-Za-z_$][\\w$]*)\\])?\\s*\\(<anonymous>\\)$/;
    const _INERT_JS_HREF_RE = /^javascript:\\s*(?:void\\s*(?:\\(\\s*0\\s*\\)|0)|;)?\\s*;?$/i;
    const _URL_CTRL_STRIP_RE = /[\\u0000-\\u0020]+/g;
    const _INLINE_HTML_HINT_RE = /<script\\b|\\bon[a-z]+\\s*=|java[\\t\\n\\r]*s[\\t\\n\\r]*c[\\t\\n\\r]*r[\\t\\n\\r]*i[\\t\\n\\r]*p[\\t\\n\\r]*t:/i;
    const _SCRIPT_TAG_RE = /<script(?:[\\s/>]|$)/i;
    const _V8_ASYNC_PROMISE_COMB_RE = /^at\\s+async\\s+Promise\\.(?:all|allSettled|any|race)\\s*\\(index\\s+\\d+\\)$/;
    const _EVAL_FRAME_RE = /^eval\\s+at\\s+(?!<anonymous>)|>\\s*(?:eval|Function)(?::\\d|$)/i;
    const _WEBPACK_DEV_RE = /\\bwebpack(?:-internal)?:\\/\\//i;
    const _BARE_TOP_FRAME_RE = /^(?:at\\s+(?:https?|webpack(?:-internal)?):\\/\\/|@(?:https?|webpack(?:-internal)?):\\/\\/|global code@(?:https?|webpack(?:-internal)?):\\/\\/)/i;
    const _HTTP_URL_TOKEN_RE = /https?:\\/\\/[^\\s]+/gi;
    const _p10 = /(?::\\d+(?::\\d+)?)$/i;
    const _SCRIPT_EXT_RE = /\\.(?:m?js|cjs|tsx?|jsx|vue|svelte|astro)$|(?:^|\\/)@(?:vite|id|fs|react-refresh)(?:\\/|$)/i;
    const _EMPTY_SHA256_HEX = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    const _rawConsoleDebug = typeof console !== "undefined" && typeof console.debug === "function" ? console.debug : null;
    const _consoleDebugIsNative = Boolean(_rawConsoleDebug && _rawConsoleDebug.name === "debug" && (() => {
      try { return isNativeNamed(_rawConsoleDebug, "debug"); } catch { return false; }
    })());
    const _consoleDebug = _consoleDebugIsNative ? _ra(_fnBind, _rawConsoleDebug, [console]) : null;
    const _subtle = typeof crypto !== "undefined" && crypto && crypto.subtle ? crypto.subtle : null;
    const _subtleProto = _subtle ? _getProto(_subtle) : null;
    const _SUBTLE_METHODS = ["generateKey", "exportKey", "importKey", "deriveBits", "deriveKey", "verify", "sign", "digest"];
    const _EXTRA_SUBTLE_METHODS = ["decrypt", "encrypt", "wrapKey", "unwrapKey"];
    const _pp = Object.create(null);
    const _ppe = Object.create(null);
    if (_subtle) {
      for (let i = 0; i < _SUBTLE_METHODS.length; i++) {
        const m = _SUBTLE_METHODS[i];
        _pp[m] = (_subtleProto && typeof _subtleProto[m] === "function") ? _subtleProto[m] : _subtle[m];
      }
      for (let i = 0; i < _EXTRA_SUBTLE_METHODS.length; i++) {
        const m = _EXTRA_SUBTLE_METHODS[i];
        const fn = (_subtleProto && typeof _subtleProto[m] === "function") ? _subtleProto[m] : _subtle[m];
        if (typeof fn === "function") _ppe[m] = fn;
      }
    }

    const BASE = ${bpJson};
    const VERSION = ${verJson};
    const SERVER_ECDSA_PUB = ${pubJson};
    const USER_GESTURE_WINDOW_MS = ${ugWin};
    const ALLOW_DEVTOOLS = ${allowDtJson};
    const BLOCK_CDP_ACTIVE = ${blockCdpJson};
    const BLOCK_CONSOLE_EVAL = ${blockCeJson};
    const COLLECT_CE_TELEMETRY = ${collectCeJson};
    const REQUIRE_GUARD_INTEGRITY = ${reqGiJson};
    const FAIL_CLOSED_ON_TAMPER = ${failClosedTamperJson};
    const IS_MONITOR_MODE = ${isMonitorJson};
    const EMBEDDED_VB = ${embeddedVbJson};
    const STEALTH_MODE = ${stealthJson};
    const DISABLE_BOOT_ENDPOINT = ${disableBootJson};${isStealthMode ? `
    const _dx = (a, b) => { let s = ""; for (let i = 0; i < a.length; i++) s += _String.fromCharCode((a[i] ^ b[i]) & 255); return s; };` : ""}
    const _POW_PFX = ${powEnc ? `_dx(${escapeInlineJson(powEnc.a)},${escapeInlineJson(powEnc.b)})` : escapeInlineJson(powPfxStr)};
    const _HKDF_PFX = ${hkdfEnc ? `_dx(${escapeInlineJson(hkdfEnc.a)},${escapeInlineJson(hkdfEnc.b)})` : escapeInlineJson(hkdfPfxStr)};
    const _SIGN_PFX = ${signEnc ? `_dx(${escapeInlineJson(signEnc.a)},${escapeInlineJson(signEnc.b)})` : escapeInlineJson(signPfxStr)};

    // Fail-closed pre-existing global check: NEVER bail out early via forgeable Function.prototype.toString() comparisons!
    // If a preload script pre-defined window.ProxySnare, mark _initTampered = true AND still wrap fetch/XHR + run embedded VeilBreak.
    let _initTampered = false;${isStealthMode ? "" : `
    try {
      if (_p0(window, "ProxySnare")) {
        _initTampered = true;
      }
    } catch {
      _initTampered = true;
    }`}

    // Hoisted DataView-free, _Uint8Array/_Int32Array-only FIPS 180-4 SHA-256 kernel (initialized BEFORE embeddedVbBlock to avoid TDZ on synchronous cold-boot probes!)
    const _HEX = "0123456789abcdef";
    const SHA256_K = [
      0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
      0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
      0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
      0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
      0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
      0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
      0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
      0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    ];
    const SHA256_W = new _Int32Array(64);
    const SHA256_OUT = new _Int32Array(8);
    const _B36_CODES = [
      48,49,50,51,52,53,54,55,56,57,
      97,98,99,100,101,102,103,104,105,106,107,108,109,110,111,112,113,114,115,116,117,118,119,120,121,122
    ];

    function sha256CompressPadded(buf, padLen) {
      let h0=0x6a09e667,h1=0xbb67ae85,h2=0x3c6ef372,h3=0xa54ff53a,h4=0x510e527f,h5=0x9b05688c,h6=0x1f83d9ab,h7=0x5be0cd19;
      for (let o = 0; o < padLen; o += 64) {
        for (let i = 0; i < 16; i++) {
          const p = o + (i << 2);
          SHA256_W[i] = (buf[p] << 24) | (buf[p + 1] << 16) | (buf[p + 2] << 8) | buf[p + 3];
        }
        for (let i = 16; i < 64; i++) {
          const s0 = ((SHA256_W[i-15]>>>7)|(SHA256_W[i-15]<<25)) ^ ((SHA256_W[i-15]>>>18)|(SHA256_W[i-15]<<14)) ^ (SHA256_W[i-15]>>>3);
          const s1 = ((SHA256_W[i-2]>>>17)|(SHA256_W[i-2]<<15)) ^ ((SHA256_W[i-2]>>>19)|(SHA256_W[i-2]<<13)) ^ (SHA256_W[i-2]>>>10);
          SHA256_W[i] = (SHA256_W[i-16] + s0 + SHA256_W[i-7] + s1) | 0;
        }
        let a=h0,b=h1,c=h2,d=h3,e=h4,f=h5,g=h6,h=h7;
        for (let i = 0; i < 64; i++) {
          const S1 = ((e>>>6)|(e<<26)) ^ ((e>>>11)|(e<<21)) ^ ((e>>>25)|(e<<7));
          const ch = (e & f) ^ (~e & g);
          const t1 = (h + S1 + ch + SHA256_K[i] + SHA256_W[i]) | 0;
          const S0 = ((a>>>2)|(a<<30)) ^ ((a>>>13)|(a<<19)) ^ ((a>>>22)|(a<<10));
          const maj = (a & b) ^ (a & c) ^ (b & c);
          const t2 = (S0 + maj) | 0;
          h=g; g=f; f=e; e=(d+t1)|0; d=c; c=b; b=a; a=(t1+t2)|0;
        }
        h0=(h0+a)|0; h1=(h1+b)|0; h2=(h2+c)|0; h3=(h3+d)|0; h4=(h4+e)|0; h5=(h5+f)|0; h6=(h6+g)|0; h7=(h7+h)|0;
      }
      SHA256_OUT[0] = h0; SHA256_OUT[1] = h1; SHA256_OUT[2] = h2; SHA256_OUT[3] = h3;
      SHA256_OUT[4] = h4; SHA256_OUT[5] = h5; SHA256_OUT[6] = h6; SHA256_OUT[7] = h7;
      return SHA256_OUT;
    }

    function padSha256Into(buf, byteLen) {
      const padLen = ((byteLen + 9 + 63) >> 6) << 6;
      buf[byteLen] = 0x80;
      for (let z = byteLen + 1; z < padLen - 8; z++) buf[z] = 0;
      const bitLen = byteLen * 8;
      const hi = _MathFloor(bitLen / 0x100000000) >>> 0;
      const lo = bitLen >>> 0;
      buf[padLen - 8] = (hi >>> 24) & 255;
      buf[padLen - 7] = (hi >>> 16) & 255;
      buf[padLen - 6] = (hi >>> 8) & 255;
      buf[padLen - 5] = hi & 255;
      buf[padLen - 4] = (lo >>> 24) & 255;
      buf[padLen - 3] = (lo >>> 16) & 255;
      buf[padLen - 2] = (lo >>> 8) & 255;
      buf[padLen - 1] = lo & 255;
      return padLen;
    }

    function sha256WordsFromBytes(bytes, len = bytes.length) {
      const padLen = ((len + 9 + 63) >> 6) << 6;
      const m = new _Uint8Array(padLen);
      for (let i = 0; i < len; i++) m[i] = bytes[i];
      padSha256Into(m, len);
      return sha256CompressPadded(m, padLen);
    }

    function sha256Words(str) {
      const bytes = _encodeUtf8(str);
      return sha256WordsFromBytes(bytes, bytes.length);
    }

    function wordsToHex(w) {
      let out = "";
      for (let i = 0; i < 8; i++) {
        const v = w[i] >>> 0;
        out += _HEX[(v >>> 28) & 15] + _HEX[(v >>> 24) & 15] + _HEX[(v >>> 20) & 15] + _HEX[(v >>> 16) & 15]
             + _HEX[(v >>> 12) & 15] + _HEX[(v >>> 8) & 15] + _HEX[(v >>> 4) & 15] + _HEX[v & 15];
      }
      return out;
    }

    function sha256HexSync(str) {
      return wordsToHex(sha256Words(str));
    }

    // Single-pass in-place UTF-8 whitespace compaction + SHA-256 (eliminates 212k Reflect.apply calls & string allocations!)
    function sha256WsHexSync(str) {
      const raw = _encodeUtf8(str);
      const len = raw.length;
      let outLen = 0;
      let pendingWs = false;
      for (let i = 0; i < len; i++) {
        const b = raw[i];
        if (b === 32 || b === 9 || b === 10 || b === 13 || b === 12 || b === 11) {
          pendingWs = true;
          continue;
        }
        if (b === 0xc2 && i + 1 < len && raw[i + 1] === 0xa0) {
          pendingWs = true;
          i += 1;
          continue;
        }
        if (b === 0xef && i + 2 < len && raw[i + 1] === 0xbb && raw[i + 2] === 0xbf) {
          pendingWs = true;
          i += 2;
          continue;
        }
        if (b === 0xe2 && i + 2 < len && raw[i + 1] === 0x80 && (raw[i + 2] === 0xa8 || raw[i + 2] === 0xa9)) {
          pendingWs = true;
          i += 2;
          continue;
        }
        if (pendingWs && outLen > 0) raw[outLen++] = 32;
        pendingWs = false;
        raw[outLen++] = b;
      }
      return wordsToHex(sha256WordsFromBytes(raw, outLen));
    }

    let _privateVbApi = null;
    let _pm = null;
    let _startupRealmTs = -1;
    let _verifiedSourceHash = null;
    let _gestureHandlerRef = null;
    let cachedCdp = { ts: -1, active: false };
    let cdpEverDetected = false;
    let lastFullScanTs = -1;
    const __PS_SHA256_HEX__ = (s) => sha256HexSync(s);
    const __PS_SHA256_BYTES_HEX__ = (u8) => wordsToHex(sha256WordsFromBytes(u8, u8.length));
    const __VB_PRIVATE_REGISTER__ = (api) => {
      if (!_privateVbApi && api && typeof api === "object") {
        const rec = _objCreate(null);
        ${isStealthMode ? `rec._hp = typeof api._hp === "function" ? api._hp : null;` : `rec.collectHandshakeProof = typeof api.collectHandshakeProof === "function" ? api.collectHandshakeProof : (typeof api._hp === "function" ? api._hp : null);`}
        rec.getLastInteraction = typeof api.getLastInteraction === "function" ? api.getLastInteraction : null;
        rec.antiCdp = Boolean(api.antiCdp);
        rec.mode = _String(api.mode || "");
        _privateVbApi = _objFreeze(rec);
      }
    };
    const __PS_ON_FRESH_REALM__ = (fToStr, fExec, fWin) => {
      try {
        if (_pm !== null) return;
        const h = computeGuardHashWithRealm(fToStr, fExec, REQUIRE_GUARD_INTEGRITY, fWin || null, true);
        if (h && h !== "TAMPERED_GUARD" && h !== "TAMPERED_SUBTLE") {
          _pm = h;
          _startupRealmTs = monoNow();
        }
      } catch {}
    };
    const __PS_SYNC_CDP__ = (active, ts) => {
      try {
        const t = typeof ts === "number" && Number.isFinite(ts) ? ts : monoNow();
        if (active) cdpEverDetected = true;
        cachedCdp = { ts: t, active: Boolean(active || (!ALLOW_DEVTOOLS && cdpEverDetected)) };
        lastFullScanTs = t;
      } catch {}
    };
    const __PS_MARK_GESTURE__ = (ev) => {
      if (_gestureHandlerRef) _gestureHandlerRef(ev);
    };
    const __PS_OPEN_BASE_REALM__ = () => openBaseFreshRealm();${embeddedVbBlock}
    const _readAttr = (el, name) => {
      if (!el) return null;
      try {
        if (_elGetAttr) return _ra(_elGetAttr, el, [name]);
        return typeof el.getAttribute === "function" ? el.getAttribute(name) : null;
      } catch { return null; }
    };
    const scriptEl = typeof document !== "undefined" ? document.currentScript : null;
    const VB_BRIDGE_TOKEN = _readAttr(scriptEl, "data-vb-bridge") || "";
    const VB_INTERNAL_SYM = ${isStealthMode && hasEmbeddedVb ? "null" : `_SymbolFor ? _SymbolFor("__VEILBREAK_INTERNAL__") : null`};
    const VB_TAMPER_SYM = ${isStealthMode && hasEmbeddedVb ? "null" : `_SymbolFor ? _SymbolFor("__VB_BRIDGE_TAMPERED__") : null`};
    const VB_BRIDGE_SYM = ${isStealthMode && hasEmbeddedVb ? "null" : `_SymbolFor ? (VB_BRIDGE_TOKEN ? _SymbolFor("__VB_CH_" + VB_BRIDGE_TOKEN) : VB_INTERNAL_SYM) : null`};
    function _p3(raw) {
      const s = _String(raw || "");
      const h = _ra(_p7, s, ["#"]);
      const noHash = h >= 0 ? _ra(_strSlice, s, [0, h]) : s;
      const q = _ra(_p7, noHash, ["?"]);
      return q >= 0 ? _ra(_strSlice, noHash, [0, q]) : noHash;
    }
    function splitByChar(raw, sep) {
      const s = _String(raw || "");
      const out = _objCreate(null);
      let n = 0;
      let start = 0;
      const len = s.length;
      while (start <= len) {
        const idx = _ra(_p7, s, [sep, start]);
        if (idx < 0) {
          out[n++] = _ra(_strSlice, s, [start]);
          break;
        }
        out[n++] = _ra(_strSlice, s, [start, idx]);
        start = idx + 1;
      }
      out.length = n;
      return out;
    }
    const _INITIAL_DOC_RAW = _String((typeof document !== "undefined" && document.location && document.location.href) || (window.location && window.location.href) || "");
    const _initialHashIdx = _ra(_p7, _INITIAL_DOC_RAW, ["#"]);
    const INITIAL_DOC_FULL_HREF = _INITIAL_DOC_RAW;
    const INITIAL_DOC_HASHLESS_HREF = _initialHashIdx >= 0 ? _ra(_strSlice, _INITIAL_DOC_RAW, [0, _initialHashIdx]) : _INITIAL_DOC_RAW;
    const INITIAL_DOC_URL = _p3(_INITIAL_DOC_RAW);
    const attrReqVb = _readAttr(scriptEl, "data-require-vb");
    // Monotone policy: data-require-vb="true" may opt in, but untrusted data-require-vb="false" NEVER weakens server-compiled requireVeilBreak:true!
    const REQUIRE_VB = ${reqVbJson} || (attrReqVb !== null && /^(true|1)$/i.test(String(attrReqVb).trim()));
    const RAW_RULES = ${rulesJson};
    const RULES = RAW_RULES.map((r) => {
      if (r && typeof r === "object" && typeof r.regex === "string") {
        try { return new RegExp(r.regex, r.flags || ""); } catch { return null; }
      }
      if (typeof r !== "string") return null;
      const t = r.trim();
      if (t === "*") return "*";
      return normalizeClientPath(t).toLowerCase();
    }).filter(Boolean);

    function isControlEndpointUrl(cleanUrl) {
      if (_ra(_p7, cleanUrl, [BASE]) < 0) return false;
      try {
        const p = new _URL(cleanUrl).pathname;
        return p === BASE || _ra(_p1, p, [BASE + "/"]);
      } catch {
        return false;
      }
    }

    const _readPeName = (ent) => (_peNameGet && _PerfEntry && ent instanceof _PerfEntry ? _ra(_peNameGet, ent, []) : (ent ? ent.name : ""));
    const _readPeStart = (ent) => (_peStartTimeGet && _PerfEntry && ent instanceof _PerfEntry ? _ra(_peStartTimeGet, ent, []) : (ent ? ent.startTime : 0));
    const _readPeDur = (ent) => (_peDurationGet && _PerfEntry && ent instanceof _PerfEntry ? _ra(_peDurationGet, ent, []) : (ent ? ent.duration : 0));
    const _readPrtInit = (ent) => (_prtInitTypeGet && _p2 && ent instanceof _p2 ? _ra(_prtInitTypeGet, ent, []) : (ent ? ent.initiatorType : ""));
    const _readPrtStatus = (ent) => (_prtStatusGet && _p2 && ent instanceof _p2 ? _ra(_prtStatusGet, ent, []) : (ent ? ent.responseStatus : undefined));
    const _readPrtDecoded = (ent) => (_prtDecodedGet && _p2 && ent instanceof _p2 ? _ra(_prtDecodedGet, ent, []) : (ent ? ent.decodedBodySize : undefined));
    const _readPrtTransfer = (ent) => (_prtTransferGet && _p2 && ent instanceof _p2 ? _ra(_prtTransferGet, ent, []) : (ent ? ent.transferSize : undefined));
    const _readPrtEncoded = (ent) => (_prtEncodedGet && _p2 && ent instanceof _p2 ? _ra(_prtEncodedGet, ent, []) : (ent ? ent.encodedBodySize : undefined));
    const _readPrtRedirEnd = (ent) => (_prtRedirEndGet && _p2 && ent instanceof _p2 ? _ra(_prtRedirEndGet, ent, []) : (ent ? ent.redirectEnd : 0));
    const _readPrtRespStart = (ent) => (_prtRespStartGet && _p2 && ent instanceof _p2 ? _ra(_prtRespStartGet, ent, []) : (ent ? ent.responseStart : 0));
    const _readPrtRespEnd = (ent) => (_prtRespEndGet && _p2 && ent instanceof _p2 ? _ra(_prtRespEndGet, ent, []) : (ent ? ent.responseEnd : 0));
    const readRtEntry = (ent) => {
      if (!ent) return null;
      const name = _readPeName(ent);
      const rawIt = _readPrtInit(ent);
      return {
        name,
        cleanUrl: _p3(name),
        initiatorType: typeof rawIt === "string" ? rawIt : "",
        startTime: _readPeStart(ent),
        duration: _readPeDur(ent),
        responseStatus: _readPrtStatus(ent),
        decodedBodySize: _readPrtDecoded(ent),
        transferSize: _readPrtTransfer(ent),
        encodedBodySize: _readPrtEncoded(ent),
        redirectEnd: _readPrtRedirEnd(ent),
        responseStart: _readPrtRespStart(ent),
        responseEnd: _readPrtRespEnd(ent),
      };
    };
    const isEntryPreCompleteSnapshot = (rf, docPreComplete, navCutoff) => {
      if (docPreComplete) return true;
      const st = rf ? rf.startTime : 0;
      return Boolean(navCutoff > 0 && typeof st === "number" && st > 0 && st <= navCutoff);
    };
    const scanRtScriptEntry = (ent, isPreComplete, navCutoff, allowUnknownInit = false, cacheVerified = true) => {
      const rf = readRtEntry(ent);
      if (!rf) return null;
      const it = rf.initiatorType;
      if (!allowUnknownInit && it && it !== "script" && it !== "link" && it !== "other") return null;
      const n = rf.cleanUrl;
      const preC = isEntryPreCompleteSnapshot(rf, isPreComplete, navCutoff);
      const isSc = Boolean(n) && isScriptResourceEntry(rf, n, preC);
      noteScriptRedirectEntry(rf, n, preC, isSc);
      if (isSc) {
        const addedNew = !_ra(_hasOwn, _q9, [n]) && !_ra(_hasOwn, verifiedUrlCache, [n]);
        if (cacheVerified) rememberVerifiedUrl(n, false);
        if (typeof rf.name === "string") rememberExactScriptUrl(rf.name);
        return { rf, n, it, preC, isSc: true, addedNew };
      }
      if (n && it === "script") rememberRejectedScriptUrl(n);
      return { rf, n, it, preC, isSc: false, addedNew: false };
    };

    function isScriptResourceEntry(entry, cleanUrl, isPreComplete = false) {
      if (entry && typeof entry.responseStatus === "number" && entry.responseStatus >= 400) return false;
      const it = entry && typeof entry.initiatorType === "string" ? entry.initiatorType : "";
      if (it !== "script" && it !== "link" && it !== "other" && it !== "") return false;
      if (isControlEndpointUrl(cleanUrl)) return false;
      if (_ra(_hasOwn, _q9, [cleanUrl])) return true;
      try {
        const u = new _URL(cleanUrl);
        if (!isPreComplete && !_ra(_hasOwn, _q4, [u.origin])) return false;
        if (it === "script") return true;
        return rxTest(_SCRIPT_EXT_RE, u.pathname);
      } catch {
        return false;
      }
    }

    // Self-contained pure-JS Base64 encoder/decoder (pure arithmetic decode: zero Int16Array/atob tampering surface!)
    const _B64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    function b64Val(c) {
      if (c >= 65 && c <= 90) return c - 65;
      if (c >= 97 && c <= 122) return c - 71;
      if (c >= 48 && c <= 57) return c + 4;
      if (c === 43 || c === 45) return 62;
      if (c === 47 || c === 95) return 63;
      return -1;
    }

    function toBase64(bytes) {
      const u = bytes instanceof _Uint8Array ? bytes : new _Uint8Array(bytes);
      let out = "";
      const len = u.length;
      let i = 0;
      for (; i + 2 < len; i += 3) {
        const n = (u[i] << 16) | (u[i + 1] << 8) | u[i + 2];
        out += _ra(_strCharAt, _B64_CHARS, [(n >>> 18) & 63]) +
               _ra(_strCharAt, _B64_CHARS, [(n >>> 12) & 63]) +
               _ra(_strCharAt, _B64_CHARS, [(n >>> 6) & 63]) +
               _ra(_strCharAt, _B64_CHARS, [n & 63]);
      }
      if (i < len) {
        const rem = len - i;
        const n = (u[i] << 16) | (rem === 2 ? (u[i + 1] << 8) : 0);
        out += _ra(_strCharAt, _B64_CHARS, [(n >>> 18) & 63]) +
               _ra(_strCharAt, _B64_CHARS, [(n >>> 12) & 63]) +
               (rem === 2 ? _ra(_strCharAt, _B64_CHARS, [(n >>> 6) & 63]) : "=") + "=";
      }
      return out;
    }

    function fromBase64(b64) {
      const s = _String(b64 || "");
      const sLen = s.length;
      const vals = new _Uint8Array(sLen);
      let count = 0;
      for (let i = 0; i < sLen; i++) {
        const c = _ra(_p11, s, [i]);
        if (c === 61 || c === 32 || c === 9 || c === 10 || c === 13) continue;
        const v = b64Val(c);
        if (v < 0) throw new _Error(${isStealthMode ? '"E_B64"' : '"PROXYSNARE_BAD_BASE64"'});
        vals[count++] = v;
      }
      const rem = count & 3;
      if (rem === 1) throw new _Error(${isStealthMode ? '"E_B64"' : '"PROXYSNARE_BAD_BASE64"'});
      const byteLen = ((count >>> 2) * 3) + (rem === 2 ? 1 : rem === 3 ? 2 : 0);
      const out = new _Uint8Array(byteLen);
      let o = 0;
      let i = 0;
      for (; i + 3 < count; i += 4) {
        const n = (vals[i] << 18) | (vals[i + 1] << 12) | (vals[i + 2] << 6) | vals[i + 3];
        out[o++] = (n >>> 16) & 255;
        out[o++] = (n >>> 8) & 255;
        out[o++] = n & 255;
      }
      if (rem === 2) {
        out[o] = ((vals[i] << 2) | (vals[i + 1] >>> 4)) & 255;
      } else if (rem === 3) {
        const n = (vals[i] << 12) | (vals[i + 1] << 6) | vals[i + 2];
        out[o++] = (n >>> 10) & 255;
        out[o] = (n >>> 2) & 255;
      }
      return out;
    }

    function decodeBootB64(raw) {
      try {
        if (!raw || typeof raw !== "string") return null;
        const bytes = fromBase64(raw);
        let text = "";
        if (_textDecoder && _decodeUtf8) {
          text = _ra(_decodeUtf8, _textDecoder, [bytes]);
        } else {
          for (let i = 0; i < bytes.length; i++) text += String.fromCharCode(bytes[i]);
        }
        const parsed = _ra(_jsonParse, JSON, [text]);
        return parsed && typeof parsed === "object" && typeof parsed.bootToken === "string" ? parsed : null;
      } catch {
        return null;
      }
    }

    function absorbNextBootHdr(raw) {
      const parsed = decodeBootB64(raw);
      if (parsed && (!parsed.exp || parsed.exp > _dateNow() + 2000)) {
        pendingBoot = parsed;
      }
    }

    function parseBootAttr(el) {
      try {
        const _bAttr = ${isStealthMode ? `_dx(${escapeInlineJson(encodeXorAscii("data-ps-boot", `ba|${mangleSeed}`).a)},${escapeInlineJson(encodeXorAscii("data-ps-boot", `ba|${mangleSeed}`).b)})` : '"data-ps-boot"'};
        const raw = _readAttr(el, _bAttr);
        if (STEALTH_MODE && el && typeof el.removeAttribute === "function") {
          try { el.removeAttribute(_bAttr); } catch {}
          try { el.removeAttribute("data-require-vb"); } catch {}
          try { el.removeAttribute("data-unified-bundle"); } catch {}
        }
        return decodeBootB64(raw);
      } catch {
        return null;
      }
    }

    let pendingBoot = parseBootAttr(scriptEl) || INITIAL_BOOT_ARG;
    let state = null;
    let initPromise = null;
    let initRec = null;
    let sessionGen = 0;
    let seq = 0;
    let clockOffsetMs = 0;
    let reqChain = new _p6((r) => r());
    let _q5 = -1;
    let _gateScriptVerified = false;
    let _q0 = false;
    let _q1 = false;
    let _q2 = null;
    const VERIFIED_URL_CAP = 2048;
    const _q9 = _objCreate(null);
    let pinnedVerifiedCount = 0;
    const verifiedUrlCache = _objCreate(null);
    const verifiedUrlRing = _objCreate(null);
    let verifiedUrlRingCount = 0;
    let verifiedUrlRingIdx = 0;
    const EXACT_SCRIPT_URL_CAP = 512;
    const exactScriptUrls = _objCreate(null);
    const exactScriptUrlRing = _objCreate(null);
    let exactScriptUrlCount = 0;
    let exactScriptUrlIdx = 0;
    const rememberExactScriptUrl = (rawUrl) => {
      if (typeof rawUrl !== "string" || !rawUrl) return;
      const hi = _ra(_p7, rawUrl, ["#"]);
      const full = hi >= 0 ? _ra(_strSlice, rawUrl, [0, hi]) : rawUrl;
      if (!full || _ra(_hasOwn, exactScriptUrls, [full])) return;
      if (exactScriptUrlCount >= EXACT_SCRIPT_URL_CAP) {
        const ev = exactScriptUrlRing[exactScriptUrlIdx];
        if (ev !== undefined) delete exactScriptUrls[ev];
      } else {
        exactScriptUrlCount += 1;
      }
      exactScriptUrlRing[exactScriptUrlIdx] = full;
      exactScriptUrlIdx = (exactScriptUrlIdx + 1) % EXACT_SCRIPT_URL_CAP;
      exactScriptUrls[full] = 1;
    };
    let rtMissUrlCache = _objCreate(null);
    let rtMissUrlCount = 0;
    let rejectedScriptUrls = _objCreate(null);
    let rejectedScriptUrlCount = 0;
    const rememberRejectedScriptUrl = (u) => {
      if (!u || _ra(_hasOwn, rejectedScriptUrls, [u])) return;
      if (rejectedScriptUrlCount >= 256) {
        rejectedScriptUrls = _objCreate(null);
        rejectedScriptUrlCount = 0;
      }
      rejectedScriptUrls[u] = 1;
      rejectedScriptUrlCount += 1;
    };
    let _p12 = _objCreate(null);
    let _p13 = 0;
    let preCdpRedirectUrlCache = _objCreate(null);
    let preCdpRedirectUrlCount = 0;
    const _q4 = _objCreate(null);
    const taoCrossScriptOrigins = _objCreate(null);
    let hasTaoCrossOriginScript = false;
    let _q3 = false;
    let hasSameOriginScriptRedirect = false;
    let _ps = false;
    let domLoadedSeeded = false;
    let lastSeedScriptCount = -1;
    let lastSeedTs = -1;
    if (window.location && window.location.origin) _q4[window.location.origin] = 1;

    const clearUrlMissCaches = () => {
      if (rtMissUrlCount > 0) { rtMissUrlCache = _objCreate(null); rtMissUrlCount = 0; }
      if (_p13 > 0) { _p12 = _objCreate(null); _p13 = 0; }
    };

    const noteScriptRedirectEntry = (ent, cleanUrl = "", isPreComplete = false, precheckedScript = undefined) => {
      if (!ent) return;
      const it = typeof ent.initiatorType === "string" ? ent.initiatorType : "";
      if (it !== "script" && it !== "link" && it !== "other" && it !== "") return;
      const targetUrl = cleanUrl || _p3(ent.name);
      if (!targetUrl) return;
      // Enforce origin/pre-complete trust for ALL initiator types including "script" (prevents post-load untrusted <script> from poisoning _q4/redirect heuristics!)
      const okSc = precheckedScript !== undefined ? precheckedScript : isScriptResourceEntry(ent, targetUrl, isPreComplete);
      if (!okSc) return;
      // 1) Confirmed W3C Resource Timing redirect (same-origin OR TAO-enabled cross-origin)
      if (typeof ent.redirectEnd === "number" && ent.redirectEnd > 0) {
        _q3 = true;
        try {
          const u = new _URL(targetUrl);
          const curOrigin = window.location && window.location.origin ? window.location.origin : "";
          const isSameOrig = Boolean(curOrigin && u.origin === curOrigin);
          if (isSameOrig) {
            hasSameOriginScriptRedirect = true;
            if (
              ent.responseStatus === 0 ||
              (ent.transferSize === 0 && (ent.responseStart === 0 || (ent.encodedBodySize === 0 && ent.decodedBodySize === 0)))
            ) {
              _ps = true;
            }
          } else {
            _ps = true;
          }
        } catch {}
        return;
      }
      if (
        ent.transferSize === 0 &&
        typeof ent.responseEnd === "number" && ent.responseEnd > 0
      ) {
        try {
          const u = new _URL(targetUrl);
          const curOrigin = window.location && window.location.origin ? window.location.origin : "";
          const isSameOrig = Boolean(curOrigin && u.origin === curOrigin);
          const isTaoMasked = ent.responseStart === 0 || (ent.encodedBodySize === 0 && ent.decodedBodySize === 0);
          // 2) Same-origin <script> with TAO-masked timing -> proves a same-origin-to-cross-origin 302 redirect occurred
          if (isSameOrig && isTaoMasked) {
            _q3 = true;
            hasSameOriginScriptRedirect = true;
            _ps = true;
            return;
          }
          // 3) Cross-origin TAO-masked CDN scripts: record origin in taoCrossScriptOrigins so same-CDN 302 redirects
          //    on trusted CDN origins stay 0-FP WITHOUT globally setting _q3 or trusting post-load origins!
          if (!isSameOrig && isTaoMasked) {
            taoCrossScriptOrigins[u.origin] = 1;
            hasTaoCrossOriginScript = true;
            if (isPreComplete) {
              _q4[u.origin] = 1;
            }
          }
        } catch {}
      }
    };

    const _INLINE_EV_SEL = '[onclick],[onsubmit],[onchange],[oninput],[onblur],[onfocus],[onkeydown],[onkeyup],[onkeypress],[onmousedown],[onmouseup],[onpointerdown],[onpointerup],[ondblclick],[oncontextmenu],[onreset],[onscroll],[ontouchstart],[ontouchend],[onpaste],[oninvalid],[onload],[onerror],[ontoggle]';
    const readInlineScriptText = (el) => {
      try {
        if (typeof el.text === "string") return el.text;
        if (typeof el.textContent === "string") return el.textContent;
        if (typeof el.innerHTML === "string") return el.innerHTML;
      } catch {}
      return "";
    };
    const _SUPPORTS_NOMODULE = (() => {
      try {
        if (typeof HTMLScriptElement === "function" && HTMLScriptElement.prototype) {
          return "noModule" in HTMLScriptElement.prototype;
        }
        if (typeof document !== "undefined" && typeof document.createElement === "function") {
          return "noModule" in document.createElement("script");
        }
      } catch {}
      return false;
    })();
    const _ASCII_WS_TRIM_RE = /^[ \\t\\n\\f\\r]+|[ \\t\\n\\f\\r]+$/g;
    const _pw = (el, requireText = false) => {
      if (!el || _readAttr(el, "src") !== null) return false;
      const rawT = _readAttr(el, "type");
      const rawLo = rawT ? _ra(_pv, rawT, []) : "";
      const isMod = rawLo === "module";
      if (rawT !== null && rawT !== "") {
        const mime = _pa ? _ra(_pa, _ASCII_WS_TRIM_RE, [rawT, ""]) : _ra(_strReplace, rawT, [_ASCII_WS_TRIM_RE, ""]);
        const mimeLo = mime ? _ra(_pv, mime, []) : "";
        if (!isMod && (!mimeLo || !rxTest(_EXEC_CLASSIC_SCRIPT_MIME_RE, mimeLo))) return false;
      } else if (rawT === null) {
        const rawLang = _readAttr(el, "language");
        if (rawLang !== null && rawLang !== "") {
          const langLo = _ra(_pv, rawLang, []);
          if (!rxTest(_EXEC_CLASSIC_SCRIPT_MIME_RE, "text/" + langLo)) return false;
        }
      }
      if (_SUPPORTS_NOMODULE && !isMod && (_readAttr(el, "nomodule") !== null || el.noModule === true)) return false;
      return !requireText || _ra(_strTrim, readInlineScriptText(el), []).length > 0;
    };
    const isExecJsUrlAttr = (val) => {
      if (val === null || val === undefined) return false;
      const raw = _String(val);
      if (!raw) return false;
      let parsedHref = "";
      try {
        const u = new _URL(raw, baseHref() || "https://a.invalid/");
        const proto = _urlSchemeGet ? _ra(_urlSchemeGet, u, []) : u.protocol;
        if (proto !== "javascript:") return false;
        parsedHref = _urlHrefGet ? _ra(_urlHrefGet, u, []) : (u.href || raw);
      } catch {
        const cleaned = _ra(_strReplace, raw, [_URL_CTRL_STRIP_RE, ""]);
        const lo = _ra(_pv, cleaned, []);
        if (!_ra(_p1, lo, ["javascript:"])) return false;
        parsedHref = lo;
      }
      let decHref = parsedHref;
      try {
        const b = _ra(_strSlice, parsedHref, [11]);
        if (b && _ra(_strIncludes, b, ["%"])) decHref = "javascript:" + decodeURIComponent(b);
      } catch {}
      return !rxTest(_INERT_JS_HREF_RE, decHref);
    };
    const _WINDOW_EVENT_HANDLER_ATTR_RE = /^on(?:afterprint|beforeprint|beforeunload|hashchange|languagechange|message|messageerror|offline|online|pagehide|pagereveal|pageshow|pageswap|popstate|rejectionhandled|storage|unhandledrejection|unload)$/;
    const _SVG_ANIM_EVENT_HANDLER_ATTR_RE = /^on(?:begin|end|repeat)$/;
    const _GLOBAL_EVENT_HANDLER_ATTR_RE = /^on(?:abort|animationcancel|animationend|animationiteration|animationstart|auxclick|beforecopy|beforecut|beforeinput|beforematch|beforepaste|beforetoggle|beforexrselect|blur|cancel|canplay|canplaythrough|change|click|close|command|contentvisibilityautostatechange|contextlost|contextmenu|contextrestored|copy|cuechange|cut|dblclick|drag|dragend|dragenter|dragleave|dragover|dragstart|drop|durationchange|emptied|ended|error|focus|focusin|focusout|formdata|fullscreenchange|fullscreenerror|gotpointercapture|input|invalid|keydown|keypress|keyup|load|loadeddata|loadedmetadata|loadstart|lostpointercapture|mousedown|mouseenter|mouseleave|mousemove|mouseout|mouseover|mouseup|mousewheel|paste|pause|play|playing|pointercancel|pointerdown|pointerenter|pointerleave|pointermove|pointerout|pointerover|pointerrawupdate|pointerup|progress|ratechange|reset|resize|scroll|scrollend|scrollsnapchange|scrollsnapchanging|search|securitypolicyviolation|seeked|seeking|select|selectionchange|selectstart|slotchange|stalled|submit|suspend|timeupdate|toggle|touchcancel|touchend|touchmove|touchstart|transitioncancel|transitionend|transitionrun|transitionstart|volumechange|waiting|webkitanimationend|webkitanimationiteration|webkitanimationstart|webkitfullscreenchange|webkitfullscreenerror|webkittransitionend|wheel)$/;
    const isExecEventHandlerAttr = (attrLower, el = null) => {
      if (typeof attrLower !== "string" || attrLower.length < 5 || !_ra(_p1, attrLower, ["on"])) return false;
      if (!el) {
        if (rxTest(_GLOBAL_EVENT_HANDLER_ATTR_RE, attrLower) || rxTest(_WINDOW_EVENT_HANDLER_ATTR_RE, attrLower) || rxTest(_SVG_ANIM_EVENT_HANDLER_ATTR_RE, attrLower)) return true;
        try {
          return Boolean(
            (_elProto && (attrLower in _elProto)) ||
            (_htmElProto && (attrLower in _htmElProto))
          );
        } catch {
          return false;
        }
      }
      if (el.nodeType !== 1) return false;
      const tag = _ra(_pz, _String(el.localName || el.tagName || ""), []);
      const ns = el.namespaceURI;
      const isHtmlLike = !ns || ns === "http://www.w3.org/1999/xhtml";
      const isSvg = ns === "http://www.w3.org/2000/svg";
      if (rxTest(_WINDOW_EVENT_HANDLER_ATTR_RE, attrLower)) {
        if (attrLower === "onunload") return (isHtmlLike && (tag === "BODY" || tag === "FRAMESET")) || (isSvg && tag === "SVG");
        return isHtmlLike && (tag === "BODY" || tag === "FRAMESET");
      }
      if (rxTest(_SVG_ANIM_EVENT_HANDLER_ATTR_RE, attrLower)) {
        return isSvg || tag === "ANIMATE" || tag === "ANIMATEMOTION" || tag === "ANIMATETRANSFORM" || tag === "SET" || tag === "DISCARD";
      }
      if (rxTest(_GLOBAL_EVENT_HANDLER_ATTR_RE, attrLower)) {
        return isHtmlLike || isSvg || ns === "http://www.w3.org/1998/Math/MathML";
      }
      try {
        const proto = _getProto ? _getProto(el) : null;
        return Boolean(
          (proto && (attrLower in proto)) ||
          (_elProto && (attrLower in _elProto)) ||
          (_htmElProto && (attrLower in _htmElProto))
        );
      } catch {
        return false;
      }
    };
    const canElExecUrlAttr = (el, attrLower) => {
      if (!el || el.nodeType !== 1) return false;
      const tag = _ra(_pz, _String(el.localName || el.tagName || ""), []);
      if (attrLower === "href") return tag === "A" || tag === "AREA";
      if (attrLower === "action") return tag === "FORM";
      if (attrLower === "formaction") return tag === "BUTTON" || tag === "INPUT";
      return false;
    };
    const isExecAttrPair = (el, attrLower, val) => {
      if (attrLower === "href" || attrLower === "action" || attrLower === "formaction") {
        return canElExecUrlAttr(el, attrLower) && isExecJsUrlAttr(val);
      }
      if (isExecEventHandlerAttr(attrLower, el)) {
        return val !== null && val !== undefined && _ra(_strTrim, _String(val), []).length > 0;
      }
      return false;
    };
    const isTrackedExecAttr = (n) => n === "href" || n === "action" || n === "formaction" || isExecEventHandlerAttr(n);
    const mrGet = (r, getter, prop) => (getter ? _ra(getter, r, []) : r[prop]);
    const forEachExecInlineAttr = (el, visitor) => {
      if (!el || el.nodeType !== 1) return false;
      try {
        if (_elGetAttrNames) {
          const names = _ra(_elGetAttrNames, el, []);
          for (let i = 0; i < names.length; i++) {
            const rawN = names[i];
            if (typeof rawN !== "string" || rawN.length < 4) continue;
            const n = _ra(_pv, rawN, []);
            if (isTrackedExecAttr(n)) {
              const v = _readAttr(el, rawN);
              if (isExecAttrPair(el, n, v) && visitor(n, _String(v))) return true;
            }
          }
          return false;
        }
        const attrs = el.attributes;
        if (attrs && attrs.length) {
          for (let i = 0; i < attrs.length; i++) {
            const a = attrs[i];
            const rawN = a && typeof a.name === "string" ? a.name : "";
            if (rawN.length < 4) continue;
            const n = _ra(_pv, rawN, []);
            if (isExecAttrPair(el, n, a.value) && visitor(n, _String(a.value))) return true;
          }
        }
      } catch {}
      return false;
    };
    const hasExecInlineAttr = (el) => forEachExecInlineAttr(el, () => true);
    const _initialInlineScripts = _WeakMap ? new _WeakMap() : null;
    const _initialInlineAttrs = _WeakMap ? new _WeakMap() : null;
    const isStartedInlineScript = (el) => {
      if (!_initialInlineScripts || !_wmGet || !el) return false;
      try {
        return typeof _ra(_wmGet, _initialInlineScripts, [el]) === "string";
      } catch {
        return false;
      }
    };
    const isUnchangedInitialInlineScript = (el) => {
      if (!_initialInlineScripts || !_wmGet || !el) return false;
      try {
        const snap = _ra(_wmGet, _initialInlineScripts, [el]);
        return typeof snap === "string" && readInlineScriptText(el) === snap;
      } catch {
        return false;
      }
    };
    const isUnchangedInitialInlineAttr = (el) => {
      if (!_initialInlineAttrs || !_wmGet || !el) return false;
      try {
        const snap = _ra(_wmGet, _initialInlineAttrs, [el]);
        if (!snap || typeof snap !== "object") return false;
        let seen = 0;
        const mismatch = forEachExecInlineAttr(el, (attrLower, valStr) => {
          seen++;
          return snap.attrs[attrLower] !== valStr;
        });
        return !mismatch && seen === snap.count;
      } catch {
        return false;
      }
    };
    const snapshotInitialInlineAttr = (el, force = false) => {
      if (!_initialInlineAttrs || !_wmSet || !el) return;
      try {
        if (!force && _wmGet && _ra(_wmGet, _initialInlineAttrs, [el])) return;
        const attrs = _objCreate(null);
        let count = 0;
        forEachExecInlineAttr(el, (attrLower, valStr) => {
          attrs[attrLower] = valStr;
          count++;
          return false;
        });
        if (count > 0 || force) {
          _ra(_wmSet, _initialInlineAttrs, [el, { attrs, count }]);
        }
      } catch {}
    };
    const recordInitScriptEl = (sc) => {
      if (!_initialInlineScripts || !_wmSet || !sc || sc.nodeType !== 1) return;
      if (_ra(_pz, _String(sc.tagName || ""), []) !== "SCRIPT" || !_pw(sc)) return;
      const txt = readInlineScriptText(sc);
      if (_ra(_strTrim, txt, []).length > 0) _ra(_wmSet, _initialInlineScripts, [sc, txt]);
    };
    const recordApprovedNodeTree = (nd) => visitTreeNodes(nd, (el) => { recordInitScriptEl(el); snapshotInitialInlineAttr(el, true); }, () => {});
    const visitTreeNodes = (startNode, onEl, onShadow) => {
      if (!startNode) return;
      const queue = [startNode];
      for (let qi = 0; qi < queue.length; qi++) {
        const cur = queue[qi];
        if (!cur || typeof cur !== "object") continue;
        if (cur.nodeType === 1) {
          if (onEl) onEl(cur);
          if (onShadow) {
            try {
              const sr = _elShadowRootGet ? _ra(_elShadowRootGet, cur, []) : cur.shadowRoot;
              if (sr && typeof sr === "object") {
                onShadow(sr);
                queue[queue.length] = sr;
              }
            } catch {}
          }
        }
        const kids = cur.children || cur.childNodes;
        if (kids && kids.length) {
          for (let k = 0; k < kids.length; k++) {
            const kd = kids[k];
            if (kd && kd.nodeType === 1) queue[queue.length] = kd;
          }
        }
      }
    };
    const _py = (startNode, onShadow) => visitTreeNodes(startNode, null, onShadow);
    const recordInitialScriptsIn = (container) => {
      if (!container) return;
      if (typeof container.querySelectorAll !== "function") {
        visitTreeNodes(container, (nd) => { recordInitScriptEl(nd); snapshotInitialInlineAttr(nd); }, null);
        return;
      }
      const inlineEls = container.querySelectorAll("script:not([src])");
      for (let i = 0; i < inlineEls.length; i++) recordInitScriptEl(inlineEls[i]);
      if (_initialInlineAttrs && _wmSet) {
        const snapAll = (list) => { if (list) for (let i = 0; i < list.length; i++) snapshotInitialInlineAttr(list[i]); };
        const allEls = container.querySelectorAll("*");
        if (allEls && allEls.length > 0) snapAll(allEls);
        else { snapAll(container.querySelectorAll(_INLINE_EV_SEL)); snapAll(container.querySelectorAll('a[href],area[href],form[action],button[formaction],input[formaction]')); }
      }
    };
    const recordInitialInlineScripts = () => {
      if (typeof document === "undefined") return;
      try {
        recordInitialScriptsIn(document);
        const obsRoot = (_docElGet ? _ra(_docElGet, document, []) : document.documentElement) || document;
        _py(obsRoot, (sr) => { recordInitialScriptsIn(sr); });
      } catch {}
    };
    const _inertHtmlScripts = _WeakMap ? new _WeakMap() : null;
    const isInertHtmlScript = (el) => {
      if (!_inertHtmlScripts || !_wmGet || !el) return false;
      try { return Boolean(_ra(_wmGet, _inertHtmlScripts, [el])); } catch { return false; }
    };
    const collectSubtreeScripts = (root) => {
      const out = [];
      if (!root || (root.nodeType !== 1 && root.nodeType !== 11)) return out;
      if (root.nodeType === 1) {
        if (_ra(_pz, _String(root.tagName || ""), []) === "SCRIPT") out[out.length] = root;
        const scs = _elGetByTag ? _ra(_elGetByTag, root, ["script"]) : (typeof root.getElementsByTagName === "function" ? root.getElementsByTagName("script") : null);
        if (scs) {
          for (let i = 0; i < scs.length; i++) if (scs[i]) out[out.length] = scs[i];
          return out;
        }
      }
      visitTreeNodes(root, (el) => {
        if (el !== root && _ra(_pz, _String(el.tagName || ""), []) === "SCRIPT") out[out.length] = el;
      }, null);
      return out;
    };
    const _pn = (nd, allowMovedInitial = false, includeShadow = false) => {
      if (!nd) return false;
      if (nd.nodeType === 11) {
        const kids = nd.children || nd.childNodes;
        if (kids && kids.length) {
          for (let i = 0; i < kids.length; i++) {
            if (_pn(kids[i], allowMovedInitial, includeShadow)) return true;
          }
        }
        return false;
      }
      if (nd.nodeType !== 1) return false;
      const tag = _ra(_pz, _String(nd.tagName || ""), []);
      if (tag === "SCRIPT" && _pw(nd, true) && !isInertHtmlScript(nd) && !(allowMovedInitial && isUnchangedInitialInlineScript(nd))) return true;
      if (hasExecInlineAttr(nd) && !(allowMovedInitial && isUnchangedInitialInlineAttr(nd))) return true;
      if (nd.childElementCount > 0) {
        try {
          const all = _elGetByTag ? _ra(_elGetByTag, nd, ["*"]) : (typeof nd.getElementsByTagName === "function" ? nd.getElementsByTagName("*") : null);
          if (all) {
            for (let k = 0; k < all.length; k++) {
              const el = all[k];
              if (!el) continue;
              if (_ra(_pz, _String(el.tagName || ""), []) === "SCRIPT" && _pw(el, true) && !isInertHtmlScript(el) && !(allowMovedInitial && isUnchangedInitialInlineScript(el))) return true;
              if (hasExecInlineAttr(el) && !(allowMovedInitial && isUnchangedInitialInlineAttr(el))) return true;
            }
          }
        } catch {}
      }
      if (includeShadow) {
        let shadowHit = false;
        _py(nd, (sr) => {
          if (!shadowHit && _pn(sr, allowMovedInitial, false)) shadowHit = true;
        });
        if (shadowHit) return true;
      }
      return false;
    };
    const scanInlineHandlers = () => {
      if (_q0 || typeof document === "undefined") return;
      try {
        if (document.currentScript && _pw(document.currentScript)) {
          _q0 = true;
          return;
        }
        const firstEv = typeof document.querySelector === "function" ? document.querySelector(_INLINE_EV_SEL) : null;
        if (firstEv && hasExecInlineAttr(firstEv)) {
          _q0 = true;
          return;
        }
        if (typeof document.querySelectorAll === "function") {
          const evEls = document.querySelectorAll(_INLINE_EV_SEL);
          if (evEls && evEls.length > 0) {
            for (let i = 0; i < evEls.length; i++) {
              if (hasExecInlineAttr(evEls[i])) {
                _q0 = true;
                return;
              }
            }
          }
          const allEls = document.querySelectorAll("*");
          if (allEls && allEls.length > 0) {
            for (let i = 0; i < allEls.length; i++) {
              if (hasExecInlineAttr(allEls[i])) {
                _q0 = true;
                return;
              }
            }
          } else {
            const jsLinks = document.querySelectorAll('a[href],area[href],form[action],button[formaction],input[formaction]');
            for (let i = 0; i < jsLinks.length; i++) {
              const el = jsLinks[i];
              const elTag = _ra(_pz, _String((el && (el.localName || el.tagName)) || ""), []);
              if (
                ((!elTag || elTag === "A" || elTag === "AREA") && isExecJsUrlAttr(_readAttr(el, "href"))) ||
                ((!elTag || elTag === "FORM") && isExecJsUrlAttr(_readAttr(el, "action"))) ||
                ((!elTag || elTag === "BUTTON" || elTag === "INPUT") && isExecJsUrlAttr(_readAttr(el, "formaction")))
              ) {
                _q0 = true;
                return;
              }
            }
          }
          const inlineEls = document.querySelectorAll("script:not([src])");
          for (let i = 0; i < inlineEls.length; i++) {
            if (_pw(inlineEls[i])) {
              _q0 = true;
              return;
            }
          }
        }
        const scanRoot = (_docElGet ? _ra(_docElGet, document, []) : document.documentElement) || document;
        if (scanRoot) {
          _py(scanRoot, (sr) => {
            if (!_q0 && _pn(sr, false, false)) {
              _q0 = true;
            }
          });
        }
      } catch {}
    };
    const _MO_ATTR_FILTER = (() => {
      const seen = _objCreate(null);
      const list = [];
      const add = (name) => {
        if (typeof name !== "string" || !name || seen[name]) return;
        seen[name] = 1;
        list[list.length] = name;
      };
      add("href");
      add("action");
      add("formaction");
      for (const re of [_GLOBAL_EVENT_HANDLER_ATTR_RE, _WINDOW_EVENT_HANDLER_ATTR_RE, _SVG_ANIM_EVENT_HANDLER_ATTR_RE]) {
        const rawNames = _ra(_strSplit, _ra(_strSlice, re.source, [6, -2]), ["|"]);
        for (let i = 0; i < rawNames.length; i++) add("on" + rawNames[i]);
      }
      const addProtoOn = (proto) => {
        try {
          for (let p = proto; p && p !== _Object.prototype; p = _getProto(p)) {
            const keys = _pe(p);
            for (let i = 0; i < keys.length; i++) {
              const k = keys[i];
              if (typeof k === "string" && k.length >= 5 && _ra(_p1, k, ["on"])) {
                add(_ra(_pv, k, []));
              }
            }
          }
        } catch {}
      };
      addProtoOn(_htmElProto);
      addProtoOn(_elProto);
      return list;
    })();
    const _MO_OPTS = _objCreate(null);
    _MO_OPTS.childList = true;
    _MO_OPTS.subtree = true;
    _MO_OPTS.attributes = true;
    _MO_OPTS.attributeOldValue = true;
    _MO_OPTS.attributeFilter = _MO_ATTR_FILTER;
    const _observedRoots = _WeakMap && _wmSet && _wmGet ? new _WeakMap() : null;
    const _observedRootList = _observedRoots ? null : [];
    const markObservedRoot = (root) => {
      if (!root || (typeof root !== "object" && typeof root !== "function")) return;
      if (_observedRoots) {
        try { _ra(_wmSet, _observedRoots, [root, 1]); } catch {}
      } else if (_observedRootList) {
        for (let i = 0; i < _observedRootList.length; i++) if (_observedRootList[i] === root) return;
        _observedRootList[_observedRootList.length] = root;
      }
    };
    const _po = (root) => {
      if (!root || (typeof root !== "object" && typeof root !== "function")) return false;
      if (_observedRoots) {
        try { return Boolean(_ra(_wmGet, _observedRoots, [root])); } catch { return false; }
      }
      if (_observedRootList) {
        for (let i = 0; i < _observedRootList.length; i++) if (_observedRootList[i] === root) return true;
      }
      return false;
    };
    const observeInlineRoot = (mo, root) => {
      if (!mo || !root || !_moObserve) return;
      _ra(_moObserve, mo, [root, _MO_OPTS]);
      markObservedRoot(root);
    };
    const inspectAndObserveAddedShadowRoots = (nd) => {
      let foundExec = false;
      _py(nd, (sr) => {
        if (foundExec) return;
        if (_po(sr)) return;
        if (_pn(sr, false)) {
          foundExec = true;
          return;
        }
        if (_q2 && _moObserve) {
          try { observeInlineRoot(_q2, sr); } catch {}
        }
      });
      return foundExec;
    };
    let _inlineDomHooksInstalled = false;
    let _pb = 0;
    let _px = null;
    const _pq = [];
    const _restoreInlineDomHooks = () => {
      if (!_inlineDomHooksInstalled) return;
      _inlineDomHooksInstalled = false;
      try {
        for (let i = _pq.length - 1; i >= 0; i--) {
          const rec = _pq[i];
          if (!rec) continue;
          if (rec.inst) rec.inst.active = false;
          if (!rec.proto) continue;
          const curDesc = _p0(rec.proto, rec.key);
          const stillOwned = rec.isSetter
            ? Boolean(curDesc && curDesc.set === rec.installedFn)
            : Boolean(curDesc && curDesc.value === rec.installedFn);
          if (!stillOwned) continue;
          if (rec.prevDesc) {
            _p8(rec.proto, rec.key, _copyNullDesc(rec.prevDesc));
          }
        }
      } catch {}
      _pq.length = 0;
    };
    const latchDynamicInline = () => {
      _q1 = true;
      if (_q2) {
        try {
          if (_moDisconnect) _ra(_moDisconnect, _q2, []);
          else if (typeof _q2.disconnect === "function") _q2.disconnect();
        } catch {}
        _q2 = null;
      }
      _restoreInlineDomHooks();
    };
    const inspectOrderedMutations = (recs, verifiedFlags) => {
      if (_q1 || !recs) return;
      const nextWrittenVals = [];
      const hasNextAttr = [];
      if (recs.length > 1 && _WeakMap && _wmGet && _wmSet) {
        // O(N) reverse pass over all records so every unverified attribute record recovers any overwritten
        // intermediate value from the immediately following record on the same (target, attrN) pair.
        const lastByTarget = new _WeakMap();
        for (let i = recs.length - 1; i >= 0; i--) {
          const nr = recs[i];
          if (!nr || mrGet(nr, _mrTypeGet, "type") !== "attributes") continue;
          const nTarget = mrGet(nr, _mrTargetGet, "target");
          if (!nTarget || (typeof nTarget !== "object" && typeof nTarget !== "function")) continue;
          const nRawAttr = mrGet(nr, _mrAttrGet, "attributeName");
          if (typeof nRawAttr !== "string" || nRawAttr.length < 4) continue;
          const nAttr = _ra(_pv, nRawAttr, []);
          if (!isTrackedExecAttr(nAttr)) continue;
          let attrMap = _ra(_wmGet, lastByTarget, [nTarget]);
          if (attrMap && _ra(_hasOwn, attrMap, [nAttr])) {
            nextWrittenVals[i] = mrGet(attrMap[nAttr], _mrOldValGet, "oldValue");
            hasNextAttr[i] = true;
          }
          if (!attrMap) {
            attrMap = _objCreate(null);
            _ra(_wmSet, lastByTarget, [nTarget, attrMap]);
          }
          attrMap[nAttr] = nr;
        }
      }
      for (let i = 0; i < recs.length; i++) {
        if (verifiedFlags && verifiedFlags[i]) continue;
        const r = recs[i];
        if (!r) continue;
        const rType = mrGet(r, _mrTypeGet, "type");
        const rTarget = mrGet(r, _mrTargetGet, "target");
        if (rType === "childList") {
          if (rTarget && rTarget.nodeType === 1 && _ra(_pz, _String(rTarget.tagName || ""), []) === "SCRIPT" && (hasExecInsEvidence(rTarget) || (_pw(rTarget, true) && !isInertHtmlScript(rTarget) && !isStartedInlineScript(rTarget)))) {
            latchDynamicInline();
            return;
          }
          const added = mrGet(r, _mrAddedGet, "addedNodes");
          if (added) {
            for (let j = 0; j < added.length; j++) {
              if (hasExecInsEvidence(added[j]) || _pn(added[j], true) || inspectAndObserveAddedShadowRoots(added[j])) {
                latchDynamicInline();
                return;
              }
            }
          }
        } else if (rType === "attributes" && rTarget) {
          const rawAttr = mrGet(r, _mrAttrGet, "attributeName");
          if (typeof rawAttr !== "string" || rawAttr.length < 4) continue;
          const attrN = _ra(_pv, rawAttr, []);
          if (!isTrackedExecAttr(attrN)) continue;
          const writtenVal = hasNextAttr[i] ? nextWrittenVals[i] : _readAttr(rTarget, rawAttr);
          if (!isExecAttrPair(rTarget, attrN, writtenVal)) continue;
          const prevVal = mrGet(r, _mrOldValGet, "oldValue");
          const writtenStr = (writtenVal === null || writtenVal === undefined) ? null : _String(writtenVal);
          const prevStr = (prevVal === null || prevVal === undefined) ? null : _String(prevVal);
          if (prevStr === writtenStr) continue;
          latchDynamicInline();
          return;
        }
      }
    };
    const inspectInlineMutations = (recs) => inspectOrderedMutations(recs, null);
    const _pc = [];
    let _pr = 0;
    const nodeInContainer = (root, nd) => {
      if (!root || !nd) return false;
      if (nd === root) return true;
      try {
        if (typeof root.contains === "function") return Boolean(root.contains(nd));
      } catch {}
      return false;
    };
    const findVerifiedMutationOp = (r) => {
      if (!r || _pc.length === 0) return null;
      const rType = mrGet(r, _mrTypeGet, "type");
      const rTarget = mrGet(r, _mrTargetGet, "target");
      for (let i = _pc.length - 1; i >= 0; i--) {
        const op = _pc[i];
        if (!op) continue;
        if (op.kind === "attr") {
          if (op.attrConsumed || rType !== "attributes" || rTarget !== op.target) continue;
          const rawAttr = mrGet(r, _mrAttrGet, "attributeName");
          if (typeof rawAttr === "string" && _ra(_pv, rawAttr, []) === op.attrLower) {
            op.attrConsumed = true;
            return op;
          }
        } else if (op.kind === "child") {
          if (rType !== "childList" || rTarget !== op.parent) continue;
          const added = mrGet(r, _mrAddedGet, "addedNodes");
          if (!added || added.length === 0) return op;
          let allMatched = true;
          if (op.nodeMap && _wmGet) {
            for (let j = 0; j < added.length; j++) {
              const node = added[j];
              if (op.allowTextNodes && node && node.nodeType === 3) continue;
              if (!node || (typeof node !== "object" && typeof node !== "function") || !_ra(_wmGet, op.nodeMap, [node])) {
                allMatched = false;
                break;
              }
            }
          } else {
            for (let j = 0; j < added.length; j++) {
              const node = added[j];
              if (op.allowTextNodes && node && node.nodeType === 3) continue;
              let found = false;
              for (let k = 0; k < op.nodes.length; k++) {
                if (op.nodes[k] === node) { found = true; break; }
              }
              if (!found) { allMatched = false; break; }
            }
          }
          if (allMatched) return op;
        } else if (op.kind === "html") {
          if (rType === "childList" && rTarget === op.container && !op.parserBatchDone) {
            const added = _mrAddedGet ? _ra(_mrAddedGet, r, []) : r.addedNodes;
            if (added && added.length > 0) op.parserBatchDone = true;
            return op;
          }
        }
      }
      return null;
    };
    const drainInlineMutations = () => {
      if (!_q2 || !_moTakeRecords || _q1) return;
      try {
        const recs = _ra(_moTakeRecords, _q2, []);
        if (!recs || !recs.length) return;
        if (_pc.length === 0) {
          inspectOrderedMutations(recs, null);
          return;
        }
        const verifiedFlags = [];
        let hasUnrelated = false;
        for (let i = 0; i < recs.length; i++) {
          const r = recs[i];
          const mOp = findVerifiedMutationOp(r);
          verifiedFlags[i] = Boolean(mOp);
          if (mOp) {
            const rt = mrGet(r, _mrTypeGet, "type");
            if (rt === "childList") {
              recordInitScriptEl(mrGet(r, _mrTargetGet, "target"));
              const ad = mrGet(r, _mrAddedGet, "addedNodes");
              if (ad) {
                for (let j = 0; j < ad.length; j++) {
                  recordApprovedNodeTree(ad[j]);
                  _py(ad[j], (sr) => {
                    if (!_po(sr) && _q2 && _moObserve) {
                      try { observeInlineRoot(_q2, sr); } catch {}
                    }
                  });
                  if (mOp.kind === "html" && !mOp.matchedInline && _pn(ad[j], true)) {
                    mOp.matchedInline = true;
                  }
                }
              }
            } else if (rt === "attributes") {
              snapshotInitialInlineAttr(mrGet(r, _mrTargetGet, "target"), true);
            }
          } else {
            hasUnrelated = true;
          }
        }
        if (hasUnrelated) inspectOrderedMutations(recs, verifiedFlags);
      } catch {}
    };
    const _stripLineCol = (l) => (l
      ? (_pa
        ? _ra(_pa, _p10, [l, ""])
        : _ra(_strReplace, l, [_p10, ""]))
      : "");
    const _isGuardFileUrl = (cf) => {
      if (typeof cf !== "string" || !cf) return false;
      const guardMarker = BASE + "/guard.js";
      const curOrigin = window.location && window.location.origin ? window.location.origin : "";
      const guardExactUrl = curOrigin ? (curOrigin + guardMarker) : "";
      return Boolean((guardExactUrl && cf === guardExactUrl) || (!guardExactUrl && _ra(_strIncludes, cf, [guardMarker])));
    };
    const _extractFrameFnName = (ln, loc) => {
      if (!loc || loc === ln) return "";
      const atTailIdx = _ra(_strLastIndexOf, ln, ["@" + loc]);
      if (atTailIdx > 0) return _ra(_strSlice, ln, [0, atTailIdx]);
      if (_ra(_p1, ln, ["at "])) {
        const pIdx = _ra(_strLastIndexOf, ln, [" (" + loc + ")"]);
        if (pIdx > 3) {
          let nm = _ra(_strTrim, _ra(_strSlice, ln, [3, pIdx]), []);
          const asIdx = _ra(_p7, nm, [" [as "]);
          if (asIdx > 0) nm = _ra(_strSlice, nm, [0, asIdx]);
          const sp = _ra(_strLastIndexOf, nm, ["."]);
          return sp >= 0 ? _ra(_strSlice, nm, [sp + 1]) : nm;
        }
      }
      return "";
    };
    const _isGuardStackWrapper = (fnN, allowActiveHtmlOp = false) =>
      fnN === "isVerifiedExternalAppCaller" ||
      fnN === "psGuardedDomOp" ||
      fnN === "runVerifiedDomOp" ||
      fnN === "runVerifiedHtmlWrite" ||
      (allowActiveHtmlOp && (fnN === "runWrappedOrig" || fnN === "invokeHtmlWithInertMark")) ||
      fnN === "runVerifiedChildInsert" ||
      fnN === "_q6" ||
      fnN === "runVerifiedSiblingInsert" ||
      fnN === "psGuardedPushState" ||
      fnN === "psAttachShadow" ||
      fnN === "runAttrOp" ||
      fnN === "runNodeAttr" ||
      fnN === "psSetAttr" ||
      fnN === "psSetAttrNS" ||
      fnN === "psSetAttrNode" ||
      fnN === "psSetAttrNodeNS" ||
      fnN === "psSetReflectedUrl" ||
      fnN === "psInsertAdjHtml" ||
      fnN === "psSetInnerHtml" ||
      fnN === "psSetOuterHtml" ||
      fnN === "psDomIns" ||
      fnN === "psAppendChild" ||
      fnN === "psInsertBefore" ||
      fnN === "psReplaceChild" ||
      fnN === "psRangeInsertNode";
    const isVerifiedExternalAppCaller = (allowTrustedDoc = false) => {
      if (cdpEverDetected || cachedCdp.active) return false;
      try {
        const liveDocUrl = getCurrentSameOriginDocUrl();
        const curDocHref = _String((typeof document !== "undefined" && document.location && document.location.href) || (window.location && window.location.href) || "");
        const curDocHashIdx = _ra(_p7, curDocHref, ["#"]);
        const curDocHashless = curDocHashIdx >= 0 ? _ra(_strSlice, curDocHref, [0, curDocHashIdx]) : curDocHref;
        const isActualDocUrl = (u) => {
          const bare = _stripLineCol(u);
          if (bare === INITIAL_DOC_FULL_HREF || bare === INITIAL_DOC_HASHLESS_HREF || (curDocHref && bare === curDocHref) || (curDocHashless && bare === curDocHashless)) return true;
          const hi = _ra(_p7, bare, ["#"]);
          if (hi >= 0) {
            const nh = _ra(_strSlice, bare, [0, hi]);
            return nh === INITIAL_DOC_HASHLESS_HREF || Boolean(curDocHashless && nh === curDocHashless);
          }
          return false;
        };
        const isExtVerifiedUrl = (u) => {
          if (typeof u !== "string" || !rxTest(_HTTP_URL_PREFIX_RE, u)) return false;
          const c = _p3(u);
          if (!c || _isGuardFileUrl(c)) return false;
          if (c === INITIAL_DOC_URL || (liveDocUrl && c === liveDocUrl)) {
            if (isActualDocUrl(u)) return false;
            return isExactKnownUrl(u, true);
          }
          return isKnownPageScriptUrl(u, true, true, 2, c, true);
        };
        const pstDesc = _p0(_Error, "prepareStackTrace");
        const pstLocked = Boolean((!pstDesc && ("prepareStackTrace" in _Error)) || (pstDesc && !pstDesc.configurable && (!pstDesc.writable || pstDesc.get || pstDesc.set)));
        if (_p4 && _callSiteProto && _csGetFileName && _csIsEval && !pstLocked) {
          let savedPst;
          let clA = false;
          let clD = false;
          let sites = null;
          try {
            if (!pstDesc || (pstDesc.writable && !pstDesc.get && !pstDesc.set)) { savedPst = _Error.prepareStackTrace; _Error.prepareStackTrace = _capSites; clA = true; }
            else if (pstDesc.configurable) { _defData(_Error, "prepareStackTrace", _capSites, true, true); clD = true; }
            const eo = new _Error();
            sites = _errStackGet ? _ra(_errStackGet, eo, []) : eo.stack;
          } finally {
            if (clA) { try { _Error.prepareStackTrace = pstDesc ? savedPst : undefined; } catch {} }
            else if (clD) { try { _p8(_Error, "prepareStackTrace", _copyNullDesc(pstDesc)); } catch {} }
          }
          if (!_isArray(sites) || sites.length === 0) return false;
          const selfSite0 = sites[0];
          const _selfFile = selfSite0 && typeof selfSite0 === "object" && _getProto(selfSite0) === _callSiteProto
            ? _ra(_csGetFileName, selfSite0, [])
            : null;
          let hasExt = false;
          let hasTrustedDoc = false;
          for (let i = 0; i < sites.length; i++) {
            const s = sites[i];
            if (!s || typeof s !== "object" || _getProto(s) !== _callSiteProto) return false;
            const f = _ra(_csGetFileName, s, []);
            if (i < 7) {
              const fnN = _csGetFnName ? _ra(_csGetFnName, s, []) : null;
              if (_selfFile !== null && f === _selfFile && _isGuardStackWrapper(fnN, _pc.length > 0 && _pr > 0)) continue;
              if (typeof f === "string" && f.length > 0 && _isGuardFileUrl(_p3(f))) continue;
            }
            if (_ra(_csIsEval, s, [])) return false;
            if (_csIsNative && _ra(_csIsNative, s, [])) continue;
            if (_csIsPromiseAll && _ra(_csIsPromiseAll, s, [])) continue;
            if (typeof f !== "string" || !f) {
              const su = _csGetSrcUrl ? _ra(_csGetSrcUrl, s, []) : null;
              const lnNum = _csGetLineNumber ? _ra(_csGetLineNumber, s, []) : null;
              if (f === null && su === null && lnNum === null && _csToString) {
                const sStr = "at " + _String(_ra(_csToString, s, []));
                if (rxTest(_V8_ASYNC_PROMISE_COMB_RE, sStr) || rxTest(_V8_NATIVE_BUILTIN_FRAME_RE, sStr)) continue;
              }
              return false;
            }
            if (rxTest(_EXPLICIT_EVAL_RE, f) || f === "<anonymous>" || f === "evalmachine.<anonymous>" || rxTest(_ANON_FRAME_RE, f)) return false;
            if (isExtVerifiedUrl(f)) { hasExt = true; continue; }
            const cf = _p3(f);
            if (_q0 && !_q1 && (cf === INITIAL_DOC_URL || (liveDocUrl && cf === liveDocUrl))) {
              hasTrustedDoc = true;
              continue;
            }
            return false;
          }
          return hasExt || (allowTrustedDoc && hasTrustedDoc);
        }
        const eo = new _Error();
        _defData(eo, "name", "Error", true, true);
        _defData(eo, "message", "", true, true);
        const st = _errStackGet ? _ra(_errStackGet, eo, []) : eo.stack;
        if (typeof st !== "string" || !st) return false;
        const lines = splitByChar(st, "\\n");
        let _selfBaseLoc = "";
        let hasExt = false;
        let hasTrustedDoc = false;
        let seen = 0;
        for (let i = 0; i < lines.length; i++) {
          const ln = _ra(_strTrim, lines[i], []);
          if (!ln || ln === "Error" || _ra(_p1, ln, ["Error:"])) continue;
          const loc = extractFrameLocation(ln);
          const baseLoc = _stripLineCol(loc);
          if (seen === 0 && baseLoc) _selfBaseLoc = baseLoc;
          if (seen < 7) {
            const fnName = _extractFrameFnName(ln, loc);
            if ((_selfBaseLoc && baseLoc === _selfBaseLoc && _isGuardStackWrapper(fnName, _pc.length > 0 && _pr > 0)) || _isGuardFileUrl(_p3(baseLoc))) {
              seen++;
              continue;
            }
          }
          seen++;
          if (!loc || rxTest(_EXPLICIT_EVAL_RE, loc) || rxTest(_ANON_FRAME_RE, loc) || rxTest(_EVAL_FRAME_RE, loc)) return false;
          if (loc === "[native code]") continue;
          const urls = extractFrameUrls(loc);
          if (!urls || urls.length === 0) return false;
          let matched = false;
          for (let j = 0; j < urls.length; j++) {
            if (isExtVerifiedUrl(urls[j])) { hasExt = true; matched = true; break; }
            const cf = _p3(urls[j]);
            if (_q0 && !_q1 && (cf === INITIAL_DOC_URL || (liveDocUrl && cf === liveDocUrl))) {
              hasTrustedDoc = true;
              matched = true;
              break;
            }
          }
          if (!matched) return false;
        }
        return hasExt || (allowTrustedDoc && hasTrustedDoc);
      } catch {
        return false;
      }
    };
    const _execInsEvidence = _WeakMap ? new _WeakMap() : null;
    let _inHtmlParse = 0;
    const hasExecInsEvidence = (nd) => Boolean(nd && (typeof nd === "object" || typeof nd === "function") && !isInertHtmlScript(nd) && _execInsEvidence && _wmGet && _ra(_wmGet, _execInsEvidence, [nd]));
    const _installInlineDomHooks = () => {
      if (_inlineDomHooksInstalled || _q1 || !BLOCK_CONSOLE_EVAL) return;
      _inlineDomHooksInstalled = true;
      const inst = { active: true };
      const _qa = (nd) => {
        if (!nd || typeof nd !== "object") return true;
        if (!_q2) return typeof nd.isConnected !== "boolean" || nd.isConnected;
        if (_po(nd)) return true;
        if (typeof nd.getRootNode === "function") {
          try {
            const rn = nd.getRootNode();
            if (_po(rn)) return true;
            if (rn && rn.nodeType === 9 && _po(rn.documentElement)) return true;
          } catch {}
        }
        let cur = nd.parentNode;
        for (let steps = 0; cur && steps < 4096; steps++) {
          if (_po(cur)) return true;
          const p = cur.parentNode;
          if (!p || p === cur) break;
          cur = p;
        }
        if (cur && cur.nodeType === 9 && _po(cur.documentElement)) return true;
        return false;
      };
      const isNavOrObserveActive = () => _q2 !== null || (_pb > 0 && monoNow() <= _pb);
      const runVerifiedDomOp = (origFn, ctx, args, hasInlinePayload, opFactory = null, postInlineCheck = null, markUnverifiedExec = null) => {
        if (!inst.active || (!hasInlinePayload && !postInlineCheck) || _q1) {
          return _ra(origFn, ctx, args);
        }
        const psGuardedDomOp = () => {
          const okExt = isVerifiedExternalAppCaller(_q0 && !_q1);
          if (!okExt) {
            const addedEv = markUnverifiedExec ? markUnverifiedExec() : null;
            try {
              return _ra(origFn, ctx, args);
            } catch (err) {
              if (addedEv && _execInsEvidence && _wmDel) {
                for (let k = 0; k < addedEv.length; k++) {
                  try { _ra(_wmDel, _execInsEvidence, [addedEv[k]]); } catch {}
                }
              }
              throw err;
            }
          }
          drainInlineMutations();
          if (_q1) return _ra(origFn, ctx, args);
          let pushedPushState = false;
          if (hasInlinePayload && !_q0 && _pb > 0 && monoNow() <= _pb) {
            _q0 = true;
            pushedPushState = true;
          }
          const op = opFactory ? opFactory(ctx, args) : null;
          if (op) _pc[_pc.length] = op;
          let ret;
          let threw = false;
          try {
            ret = _ra(origFn, ctx, args);
          } catch (err) {
            threw = true;
            if (pushedPushState) _q0 = false;
            throw err;
          } finally {
            drainInlineMutations();
            if (op && _pc.length > 0 && _pc[_pc.length - 1] === op) {
              _pc.length -= 1;
            }
            if (!threw) {
              let confirmedInline = hasInlinePayload || Boolean(op && op.matchedInline);
              if (postInlineCheck) {
                try {
                  confirmedInline = Boolean(postInlineCheck(op));
                } catch {
                  confirmedInline = false;
                }
              }
              if (!confirmedInline) {
                if (pushedPushState) _q0 = false;
              } else if (pushedPushState || (!_q0 && _pb > 0 && monoNow() <= _pb)) {
                _q0 = true;
                _pb = 0;
                if (_px !== null && _clearTimeout) {
                  try { _ra(_clearTimeout, window, [_px]); } catch {}
                  _px = null;
                }
                attachInlineScriptObserver();
              }
            }
          }
          return ret;
        };
        return psGuardedDomOp();
      };
      try {
        _pq.length = 0;
        const _pt = (proto, key, makeWrapper) => {
          const prevDesc = _p0(proto, key);
          const baseFn = prevDesc && typeof prevDesc.value === "function" ? prevDesc.value : null;
          if (!prevDesc || !baseFn) return;
          if (prevDesc.configurable === false && prevDesc.writable === false) return;
          const wrapper = makeWrapper(baseFn);
          const nd = _copyNullDesc(prevDesc);
          nd.value = wrapper;
          _p8(proto, key, nd);
          _pq[_pq.length] = { proto, key, prevDesc: _copyNullDesc(prevDesc), installedFn: wrapper, isSetter: false, inst };
        };
        if (_Element && _Element.prototype) {
          if (_elAttachShadow) {
            _pt(_Element.prototype, "attachShadow", (origFn) => function psAttachShadow(init) {
              const sr = _ra(origFn, this, [init]);
              if (inst.active && sr && _q2 && _moObserve && !_q1) {
                try {
                  observeInlineRoot(_q2, sr);
                  _py(sr, (nested) => {
                    try { observeInlineRoot(_q2, nested); } catch {}
                  });
                } catch {}
              }
              return sr;
            });
          }
          const runAttrOp = (origFn, ctx, args, nameStr, val) => {
            const rn = _ra(_pv, nameStr, []);
            if (!rn || !isTrackedExecAttr(rn)) return _ra(origFn, ctx, args);
            const isStrVal = typeof val === "string";
            const isInline = isStrVal ? isExecAttrPair(ctx, rn, val) : false;
            const deferChk = !isStrVal && isNavOrObserveActive();
            return runVerifiedDomOp(
              origFn, ctx, args, isInline,
              (t) => ({ kind: "attr", target: t, attrLower: rn, attrConsumed: false }),
              deferChk ? () => isExecAttrPair(ctx, rn, _readAttr(ctx, nameStr)) : null
            );
          };
          if (_elSetAttr) {
            _pt(_Element.prototype, "setAttribute", (origFn) => function psSetAttr(name, val) {
              if (!inst.active || arguments.length < 2 || !_qa(this)) return _ra(origFn, this, arguments);
              const nameStr = typeof name === "string" ? name : \`\${name}\`;
              return runAttrOp(origFn, this, typeof name === "string" ? arguments : [nameStr, val], nameStr, val);
            });
          }
          if (_elSetAttrNS) {
            _pt(_Element.prototype, "setAttributeNS", (origFn) => function psSetAttrNS(ns, name, val) {
              if (!inst.active || arguments.length < 3 || !_qa(this)) return _ra(origFn, this, arguments);
              const nsVal = ns == null ? null : (typeof ns === "string" ? ns : \`\${ns}\`);
              if (nsVal !== null && nsVal !== "") return _ra(origFn, this, ns === nsVal ? arguments : [nsVal, name, val]);
              const nameStr = typeof name === "string" ? name : \`\${name}\`;
              return runAttrOp(origFn, this, (ns === nsVal && typeof name === "string") ? arguments : [nsVal, nameStr, val], nameStr, val);
            });
          }
          if (_elSetAttrNode || _elSetAttrNodeNS) {
            const rdAttrP = (o, g, p) => {
              if (!o || typeof o !== "object") return undefined;
              if (g) { try { return _ra(g, o, []); } catch {} }
              try { return o[p]; } catch { return undefined; }
            };
            const runNodeAttr = (origFn, ctx, args) => {
              if (!inst.active || args.length < 1 || !_qa(ctx)) return _ra(origFn, ctx, args);
              const a = args[0];
              if (!a || typeof a !== "object") return _ra(origFn, ctx, args);
              const nsVal = rdAttrP(a, _attrNsGet, "namespaceURI");
              if (nsVal != null && nsVal !== "") return _ra(origFn, ctx, args);
              const rawName = rdAttrP(a, _attrLocalNameGet, "localName") || rdAttrP(a, _attrNameGet, "name");
              if (typeof rawName !== "string" || !rawName) return _ra(origFn, ctx, args);
              return runAttrOp(origFn, ctx, args, rawName, rdAttrP(a, _attrValGet, "value"));
            };
            if (_elSetAttrNode) {
              _pt(_Element.prototype, "setAttributeNode", (origFn) => function psSetAttrNode() { return runNodeAttr(origFn, this, arguments); });
            }
            if (_elSetAttrNodeNS) {
              _pt(_Element.prototype, "setAttributeNodeNS", (origFn) => function psSetAttrNodeNS() { return runNodeAttr(origFn, this, arguments); });
            }
          }
          const wrapReflectedUrlProp = (Ctor, propKey, attrLower) => {
            if (!Ctor || !Ctor.prototype) return;
            const desc = _p0(Ctor.prototype, propKey);
            if (!desc || typeof desc.set !== "function" || !desc.configurable) return;
            const origSet = desc.set;
            const nd = _copyNullDesc(desc);
            const psSetReflectedUrl = function psSetReflectedUrl(val) {
              if (!inst.active || arguments.length < 1 || !_qa(this)) return _ra(origSet, this, arguments);
              return runAttrOp(origSet, this, arguments, attrLower, val);
            };
            nd.set = psSetReflectedUrl;
            _p8(Ctor.prototype, propKey, nd);
            _pq[_pq.length] = {
              proto: Ctor.prototype, key: propKey, prevDesc: _copyNullDesc(desc), installedFn: psSetReflectedUrl, isSetter: true, inst,
            };
          };
          wrapReflectedUrlProp(typeof HTMLAnchorElement === "function" ? HTMLAnchorElement : null, "href", "href");
          wrapReflectedUrlProp(typeof HTMLAreaElement === "function" ? HTMLAreaElement : null, "href", "href");
          wrapReflectedUrlProp(typeof HTMLFormElement === "function" ? HTMLFormElement : null, "action", "action");
          wrapReflectedUrlProp(typeof HTMLButtonElement === "function" ? HTMLButtonElement : null, "formAction", "formaction");
          wrapReflectedUrlProp(typeof HTMLInputElement === "function" ? HTMLInputElement : null, "formAction", "formaction");
          function invokeHtmlWithInertMark(origFn, ctx, args, html, resolveCont) {
            let cont = null, preSc = null;
            if (_inertHtmlScripts && _wmSet && inst.active && (typeof html === "string" ? rxTest(_SCRIPT_TAG_RE, html) : html != null)) {
              try {
                if (!ctx || ctx.nodeType !== 1 || _ra(_pz, _String(ctx.tagName || ""), []) !== "TEMPLATE") {
                  cont = resolveCont(ctx);
                  if (cont) preSc = collectSubtreeScripts(cont);
                }
              } catch {
                cont = null;
                preSc = null;
              }
            }
            let res;
            _inHtmlParse += 1;
            try {
              res = _ra(origFn, ctx, args);
            } finally {
              _inHtmlParse -= 1;
            }
            if (cont) {
              try {
                const postSc = collectSubtreeScripts(cont);
                let preMap = null;
                if (preSc && preSc.length > 0 && _WeakMap && _wmSet && _wmGet) {
                  preMap = new _WeakMap();
                  for (let j = 0; j < preSc.length; j++) _ra(_wmSet, preMap, [preSc[j], 1]);
                }
                for (let i = 0; i < postSc.length; i++) {
                  const sc = postSc[i];
                  if (preMap && _ra(_wmGet, preMap, [sc])) continue;
                  if (!preMap && preSc) {
                    let seen = false;
                    for (let j = 0; j < preSc.length; j++) if (preSc[j] === sc) { seen = true; break; }
                    if (seen) continue;
                  }
                  _ra(_wmSet, _inertHtmlScripts, [sc, 1]);
                  if (_execInsEvidence && _wmDel) { try { _ra(_wmDel, _execInsEvidence, [sc]); } catch {} }
                }
              } catch {}
            }
            return res;
          }
          const runVerifiedHtmlWrite = (origFn, ctx, args, html, resolveCont) => {
            const isStrHtml = typeof html === "string";
            if (!inst.active || !_qa(ctx)) {
              if (isStrHtml && !rxTest(_SCRIPT_TAG_RE, html)) return _ra(origFn, ctx, args);
              return invokeHtmlWithInertMark(origFn, ctx, args, html, resolveCont);
            }
            const hasHtmlTag = isStrHtml ? _ra(_p7, html, ["<"]) >= 0 : (html !== null && html !== undefined);
            const isInline = isStrHtml && hasHtmlTag && rxTest(_INLINE_HTML_HINT_RE, html);
            const mayParseInline = hasHtmlTag && !isInline && isNavOrObserveActive();
            if (!isInline && !mayParseInline && isStrHtml && !rxTest(_SCRIPT_TAG_RE, html)) {
              return _ra(origFn, ctx, args);
            }
            function runWrappedOrig() {
              const hasActiveHtmlOp = _pc.length > 0 && _pc[_pc.length - 1].kind === "html";
              if (hasActiveHtmlOp) _pr += 1;
              try {
                return invokeHtmlWithInertMark(origFn, this, arguments, html, resolveCont);
              } finally {
                if (hasActiveHtmlOp) _pr -= 1;
              }
            }
            return runVerifiedDomOp(
              runWrappedOrig,
              ctx,
              args,
              isInline,
              (t) => ({ kind: "html", container: resolveCont(t), parserBatchDone: false, matchedInline: false }),
              (isInline || mayParseInline)
                ? (opObj) => Boolean((opObj && opObj.matchedInline) || (!isStrHtml && _pn(resolveCont(ctx), true)) || (!_q2 && _pn(resolveCont(ctx), true)))
                : null
            );
          };
          if (_elInsertAdjHtml) {
            _pt(_Element.prototype, "insertAdjacentHTML", (origFn) => function psInsertAdjHtml(pos, html) {
              if (!inst.active || arguments.length < 2) {
                return _ra(origFn, this, arguments);
              }
              const posStr = typeof pos === "string" ? pos : \`\${pos}\`;
              const p = _ra(_pv, posStr, []);
              const fwdArgs = typeof pos === "string" ? arguments : [posStr, html];
              const resolveAdjCont = (t) =>
                (p === "beforebegin" || p === "afterend") ? (t && t.parentNode ? t.parentNode : t) : t;
              return runVerifiedHtmlWrite(origFn, this, fwdArgs, html, resolveAdjCont);
            });
          }
          const installHtmlSetterHook = (proto, propName, resolveCont, isOuter) => {
            if (!proto) return;
            const liveDesc = _p0(proto, propName);
            if (!liveDesc || typeof liveDesc.set !== "function" || !liveDesc.configurable) return;
            const origSet = liveDesc.set;
            const d = _copyNullDesc(liveDesc);
            const setWrapper = isOuter
              ? function psSetOuterHtml(html) {
                  if (!inst.active || arguments.length < 1) {
                    return _ra(origSet, this, arguments);
                  }
                  const targetParent = this && this.parentNode ? this.parentNode : this;
                  return runVerifiedHtmlWrite(origSet, this, arguments, html, () => targetParent);
                }
              : function psSetInnerHtml(html) {
                  if (!inst.active || arguments.length < 1) {
                    return _ra(origSet, this, arguments);
                  }
                  return runVerifiedHtmlWrite(origSet, this, arguments, html, resolveCont);
                };
            d.set = setWrapper;
            _p8(proto, propName, d);
            _pq[_pq.length] = {
              proto,
              key: propName,
              prevDesc: _copyNullDesc(liveDesc),
              installedFn: setWrapper,
              isSetter: true,
              inst,
            };
          };
          installHtmlSetterHook(_Element.prototype, "innerHTML", (t) => t, false);
          installHtmlSetterHook(_Element.prototype, "outerHTML", (t) => (t && t.parentNode ? t.parentNode : t), true);
          if (_ShadowRoot && _ShadowRoot.prototype) installHtmlSetterHook(_ShadowRoot.prototype, "innerHTML", (t) => t, false);
        }
        const getNodeBrandType = (v) => {
          if (!v || typeof v !== "object") return 0;
          if (_nodeTypeGet) {
            try {
              const t = _ra(_nodeTypeGet, v, []);
              return typeof t === "number" ? t : 0;
            } catch {
              return 0;
            }
          }
          if (
            (_Node && v instanceof _Node) ||
            (_Element && v instanceof _Element) ||
            (_DocumentFragment && v instanceof _DocumentFragment) ||
            (_Document && v instanceof _Document)
          ) {
            try { return typeof v.nodeType === "number" ? v.nodeType : 0; } catch { return 0; }
          }
          return 0;
        };
        const nodeIsInlineInsert = (nd) => {
          const nt = getNodeBrandType(nd);
          if (nt === 1 || nt === 11) return _pn(nd, false, true);
          return false;
        };
        const makeMultiChildOp = (parent, insNodes, allowSplitText = false) => {
          let nodeMap = null;
          const nodes = [];
          let allowTextNodes = Boolean(allowSplitText);
          if (_WeakMap && _wmSet) nodeMap = new _WeakMap();
          const addOne = (nd) => {
            const nt = getNodeBrandType(nd);
            if (!nt) { allowTextNodes = true; return; }
            if (nt === 11) {
              const kids = nd.childNodes || nd.children;
              if (kids) {
                for (let j = 0; j < kids.length; j++) {
                  const ch = kids[j];
                  if (ch && (typeof ch === "object" || typeof ch === "function")) {
                    if (nodeMap) _ra(_wmSet, nodeMap, [ch, 1]);
                    else nodes[nodes.length] = ch;
                  }
                }
              }
            } else {
              if (nodeMap) _ra(_wmSet, nodeMap, [nd, 1]);
              else nodes[nodes.length] = nd;
            }
          };
          for (let i = 0; i < insNodes.length; i++) addOne(insNodes[i]);
          return { kind: "child", parent, nodeMap, nodes, allowTextNodes };
        };
        const _q6 = (origFn, ctx, args, insNodes, mutParent = ctx, allowSplitText = false) => {
          if (!inst.active || !mutParent || !_qa(mutParent)) {
            return _ra(origFn, ctx, args);
          }
          const isScriptParent = Boolean(
            mutParent &&
            mutParent.nodeType === 1 &&
            _ra(_pz, _String(mutParent.tagName || ""), []) === "SCRIPT" &&
            _pw(mutParent, false)
          );
          let hasInlinePayload = false;
          if (isScriptParent) {
            hasInlinePayload = _pw(mutParent, true);
            if (!hasInlinePayload) {
              for (let i = 0; i < insNodes.length; i++) {
                const nd = insNodes[i];
                const txt = typeof nd === "string"
                  ? nd
                  : (nd && nd.textContent !== undefined ? nd.textContent : (nd && nd.data !== undefined ? nd.data : ""));
                if (_ra(_strTrim, _String(txt), []).length > 0) { hasInlinePayload = true; break; }
              }
            }
          } else {
            for (let i = 0; i < insNodes.length; i++) {
              if (nodeIsInlineInsert(insNodes[i])) { hasInlinePayload = true; break; }
            }
          }
          const markUnverifiedExec = () => {
            if (!hasInlinePayload || _inHtmlParse > 0 || !_execInsEvidence || !_wmSet) return null;
            const added = [];
            const markNode = (n) => {
              if (!n || (typeof n !== "object" && typeof n !== "function")) return;
              if (_wmGet && _ra(_wmGet, _execInsEvidence, [n])) return;
              _ra(_wmSet, _execInsEvidence, [n, 1]);
              added[added.length] = n;
            };
            if (isScriptParent) {
              if (!isInertHtmlScript(mutParent) && !isStartedInlineScript(mutParent)) markNode(mutParent);
            } else {
              for (let i = 0; i < insNodes.length; i++) {
                const nd = insNodes[i];
                const nt = getNodeBrandType(nd);
                if (!nt) continue;
                if (nt === 11) {
                  const kids = nd.childNodes || nd.children;
                  if (kids) {
                    for (let j = 0; j < kids.length; j++) {
                      if (_pn(kids[j], true, true)) markNode(kids[j]);
                    }
                  }
                } else if (_pn(nd, true, true)) {
                  markNode(nd);
                }
              }
            }
            return added.length ? added : null;
          };
          return runVerifiedDomOp(
            origFn,
            ctx,
            args,
            hasInlinePayload,
            () => makeMultiChildOp(mutParent, insNodes, allowSplitText),
            isScriptParent ? () => _pw(mutParent, true) : null,
            markUnverifiedExec
          );
        };
        const runVerifiedSiblingInsert = (origFn, ctx, args, insNodes) => {
          const parent = ctx && ctx.parentNode;
          if (!inst.active || !parent || !_qa(parent)) {
            return _ra(origFn, ctx, args);
          }
          return _q6(origFn, ctx, args, insNodes, parent);
        };
        const installArgsInsert = (protos, names, fn) => {
          for (let i = 0; i < protos.length; i++) {
            const p = protos[i];
            if (!p) continue;
            for (let j = 0; j < names.length; j++) {
              _pt(p, names[j], (origFn) => function psDomIns() {
                if (arguments.length < 1) return _ra(origFn, this, arguments);
                const ins = [];
                for (let k = 0; k < arguments.length; k++) ins[k] = arguments[k];
                return fn(origFn, this, arguments, ins);
              });
            }
          }
        };
        installArgsInsert(
          [_Element && _Element.prototype, typeof CharacterData === "function" && CharacterData.prototype],
          ["before", "after", "replaceWith"],
          runVerifiedSiblingInsert
        );
        installArgsInsert(
          [_Element && _Element.prototype, _DocumentFragment && _DocumentFragment.prototype, _ShadowRoot && _ShadowRoot.prototype, _Document && _Document.prototype],
          ["append", "prepend", "replaceChildren"],
          _q6
        );
        if (_Node && _Node.prototype) {
          if (_nodeAppendChild) {
            _pt(_Node.prototype, "appendChild", (origFn) => function psAppendChild(nd) {
              if (arguments.length < 1) return _ra(origFn, this, arguments);
              return _q6(origFn, this, arguments, [nd]);
            });
          }
          if (_nodeInsertBefore) {
            _pt(_Node.prototype, "insertBefore", (origFn) => function psInsertBefore(nd, ref) {
              if (arguments.length < 2) return _ra(origFn, this, arguments);
              return _q6(origFn, this, arguments, [nd]);
            });
          }
          if (_nodeReplaceChild) {
            _pt(_Node.prototype, "replaceChild", (origFn) => function psReplaceChild(nd, old) {
              if (arguments.length < 2) return _ra(origFn, this, arguments);
              return _q6(origFn, this, arguments, [nd]);
            });
          }
        }
        if (typeof Range === "function" && Range.prototype && typeof Range.prototype.insertNode === "function") {
          _pt(Range.prototype, "insertNode", (origFn) => function psRangeInsertNode(nd) {
            if (arguments.length < 1) return _ra(origFn, this, arguments);
            const sc = this && this.startContainer;
            const isCharData = Boolean(sc && (sc.nodeType === 3 || sc.nodeType === 4 || sc.nodeType === 7 || sc.nodeType === 8));
            const mutParent = isCharData ? sc.parentNode : sc;
            return _q6(origFn, this, arguments, [nd], mutParent, isCharData);
          });
        }
      } catch {}
    };
    const attachInlineScriptObserver = () => {
      if (_q2 || _q1 || !_q0 || !BLOCK_CONSOLE_EVAL || !_pk || !_moObserve || typeof document === "undefined") return;
      try {
        recordInitialInlineScripts();
        const obsRoot = (_docElGet ? _ra(_docElGet, document, []) : document.documentElement) || document;
        if (!obsRoot) return;
        const mo = new _pk(inspectInlineMutations);
        observeInlineRoot(mo, obsRoot);
        _py(obsRoot, (sr) => {
          try { observeInlineRoot(mo, sr); } catch {}
        });
        _q2 = mo;
        _installInlineDomHooks();
      } catch {}
    };
    if (BLOCK_CONSOLE_EVAL && _History && _History.prototype && _histPushState) {
      const wrapHistoryNav = (origNav) => function psGuardedPushState() {
        const isExt = !_q0 && !_q1 && domLoadedSeeded && isVerifiedExternalAppCaller();
        const res = _ra(origNav, this, arguments);
        if (isExt && !_q0) {
          scanInlineHandlers();
          if (_q0) {
            attachInlineScriptObserver();
          } else {
            // Brief 50ms window for Turbo Drive / HTMX swapping partial HTML immediately after pushState (auto-detaches on pure SPAs -> 0 permanent overhead!)
            _pb = monoNow() + 50;
            _installInlineDomHooks();
            if (_px !== null && _clearTimeout) {
              try { _ra(_clearTimeout, window, [_px]); } catch {}
            }
            if (_setTimeout) {
              _px = _ra(_setTimeout, window, [() => {
                _px = null;
                if (!_q0) {
                  _pb = 0;
                  _restoreInlineDomHooks();
                }
              }, 60]);
            }
          }
        }
        return res;
      };
      try {
        _History.prototype.pushState = wrapHistoryNav(_histPushState);
        if (_histReplaceState) _History.prototype.replaceState = wrapHistoryNav(_histReplaceState);
      } catch {}
    }
    const seedInitialScriptOrigins = () => {
      try {
        if (typeof document !== "undefined") {
          if (document.readyState === "loading") {
            const sLen = document.scripts ? document.scripts.length : -1;
            const nowS = monoNow();
            if (lastSeedTs >= 0 && sLen >= 0 && sLen === lastSeedScriptCount && nowS >= lastSeedTs && (nowS - lastSeedTs) < 100) {
              return;
            }
            lastSeedScriptCount = sLen;
            lastSeedTs = nowS;
          }
          if (typeof document.querySelectorAll === "function") {
            const initScripts = document.querySelectorAll('script[src], link[rel="modulepreload"][href], link[rel="preload"][as="script"][href]');
            for (let i = 0; i < initScripts.length; i++) {
              const attr = _readAttr(initScripts[i], "src") || _readAttr(initScripts[i], "href");
              if (attr) {
                try {
                  const u = new _URL(attr, baseHref());
                  _q4[u.origin] = 1;
                  const resolved = _p3(u.href);
                  if (resolved && !isControlEndpointUrl(resolved)) {
                    rememberVerifiedUrl(resolved, true);
                    rememberExactScriptUrl(u.href);
                  }
                } catch {}
              }
            }
            const preconnectLinks = document.querySelectorAll('link[rel="preconnect"][href], link[rel="dns-prefetch"][href]');
            for (let i = 0; i < preconnectLinks.length; i++) {
              const pHref = _readAttr(preconnectLinks[i], "href");
              if (pHref) {
                try {
                  _q4[new _URL(pHref, baseHref()).origin] = 1;
                } catch {}
              }
            }
            const importMaps = document.querySelectorAll('script[type="importmap"]');
            if (importMaps && importMaps.length > 0) {
              const seedImportTarget = (val) => {
                if (typeof val !== "string" || !val) return;
                try {
                  const u = new _URL(val, baseHref());
                  _q4[u.origin] = 1;
                  const resolved = _p3(u.href);
                  if (resolved && !isControlEndpointUrl(resolved) && !_ra(_strEndsWith, u.pathname, ["/"])) {
                    rememberVerifiedUrl(resolved, true);
                    rememberExactScriptUrl(u.href);
                  }
                } catch {}
              };
              for (let i = 0; i < importMaps.length; i++) {
                try {
                  const rawMap = importMaps[i] && importMaps[i].textContent;
                  if (!rawMap) continue;
                  const parsedMap = _ra(_jsonParse, JSON, [rawMap]);
                  if (parsedMap && typeof parsedMap === "object") {
                    if (parsedMap.imports && typeof parsedMap.imports === "object") {
                      const iKeys = _pe(parsedMap.imports);
                      for (let j = 0; j < iKeys.length; j++) seedImportTarget(parsedMap.imports[iKeys[j]]);
                    }
                    if (parsedMap.scopes && typeof parsedMap.scopes === "object") {
                      const sKeys = _pe(parsedMap.scopes);
                      for (let j = 0; j < sKeys.length; j++) {
                        const sc = parsedMap.scopes[sKeys[j]];
                        if (sc && typeof sc === "object") {
                          const scKeys = _pe(sc);
                          for (let k = 0; k < scKeys.length; k++) seedImportTarget(sc[scKeys[k]]);
                        }
                      }
                    }
                  }
                } catch {}
              }
            }
          }
          if (!_q0) {
            scanInlineHandlers();
          }
          if (document.readyState !== "loading") {
            domLoadedSeeded = true;
            attachInlineScriptObserver();
          }
        }
      } catch {}
    };

    const _needScriptUrlTracking = !ALLOW_DEVTOOLS || BLOCK_CONSOLE_EVAL || COLLECT_CE_TELEMETRY;
    const _needGateResourceTracking = REQUIRE_VB && !EMBEDDED_VB && !VB_BRIDGE_TOKEN;
    let _rtObserver = null;
    let _cachedNavLoadCutoff = -1;
    function getNavLoadCutoffMs() {
      if (_cachedNavLoadCutoff > 0) return _cachedNavLoadCutoff;
      try {
        if (typeof performance !== "undefined" && _pf) {
          const navs = _ra(_pf, performance, ["navigation"]);
          const nav = navs && navs.length > 0 ? navs[0] : null;
          if (nav) {
            const cutoff = (typeof nav.loadEventEnd === "number" && nav.loadEventEnd > 0)
              ? nav.loadEventEnd
              : ((typeof nav.loadEventStart === "number" && nav.loadEventStart > 0) ? nav.loadEventStart : 0);
            if (cutoff > 0) {
              _cachedNavLoadCutoff = cutoff;
              return cutoff;
            }
          }
        }
      } catch {}
      return 0;
    }
    const isTrustedResourceEntry = (ent) => Boolean(ent && (!_p2 || ent instanceof _p2));
    function isEntryPreComplete(entry, docPreComplete, navCutoff) {
      if (docPreComplete) return true;
      const st = entry ? entry.startTime : 0;
      return Boolean(navCutoff > 0 && typeof st === "number" && st > 0 && st <= navCutoff);
    }
    const ingestResourceEntries = (entries, isPreComplete) => {
      if (!entries || !entries.length) return false;
      const curOrigin = window.location && window.location.origin ? window.location.origin : "";
      const navCutoff = isPreComplete ? 0 : getNavLoadCutoffMs();
      let addedNew = false;
      for (let i = 0; i < entries.length; i++) {
        const ent = entries[i];
        if (!isTrustedResourceEntry(ent)) continue;
        if (_needGateResourceTracking && !_gateScriptVerified && isVerifiedGateResourceEntry(ent, curOrigin)) {
          _gateScriptVerified = true;
          if (!_needScriptUrlTracking) {
            try { if (_rtObserver) { if (_poDisconnect) _ra(_poDisconnect, _rtObserver, []); else _rtObserver.disconnect(); } } catch {}
            return false;
          }
        }
        if (!_needScriptUrlTracking) continue;
        const r = scanRtScriptEntry(ent, isPreComplete, navCutoff, false);
        if (!r || !r.isSc) continue;
        if (r.addedNew) addedNew = true;
        if (r.preC && (r.it === "script" || r.it === "link")) {
          try { _q4[new _URL(r.n).origin] = 1; } catch {}
        }
      }
      if (addedNew) clearUrlMissCaches();
      return addedNew;
    };
    // Passive buffered Resource Timing observer gated on active console-eval OR non-embedded VeilBreak gate.js verification
    if (_needScriptUrlTracking || _needGateResourceTracking) {
      try {
        if (_p9 && _poObserve) {
          const po = new _p9((list) => {
            try {
              const entries = _poListGetEntries ? _ra(_poListGetEntries, list, []) : list.getEntries();
              const isPreComplete = typeof document === "undefined" || document.readyState !== "complete";
              ingestResourceEntries(entries, isPreComplete);
            } catch {}
          });
          _rtObserver = po;
          const poOpts = _objCreate(null);
          poOpts.type = "resource";
          poOpts.buffered = true;
          _ra(_poObserve, po, [poOpts]);
        }
      } catch {}

      if (_needGateResourceTracking) {
        hasVerifiedGateScriptResource();
      }
      if (_needScriptUrlTracking) {
        // Seed load-time CDN script origins & inline-script snapshot now AND once at DOMContentLoaded (when guard.js is injected at top of <head>!)
        seedInitialScriptOrigins();
        if (typeof document !== "undefined" && document.readyState === "loading") {
          _listen(document, "DOMContentLoaded", seedInitialScriptOrigins, { once: true });
        }
      }
    }

    // Passive trusted user-gesture tracker (monotonic clock immune to Date.now spoofing; excludes DevTools shortcuts & latches CDP!)
    if (_addEventListener || typeof window.addEventListener === "function") {
      const isDevToolsKeyShortcut = (ev) => {
        const k = String(ev.key || "");
        const c = String(ev.code || "");
        if (k === "F12" || c === "F12") return true;
        if ((ev.ctrlKey || ev.metaKey) && (ev.shiftKey || (ev.metaKey && ev.altKey))) {
          return (
            k === "I" || k === "i" || k === "J" || k === "j" || k === "C" || k === "c" || k === "K" || k === "k" ||
            c === "KeyI" || c === "KeyJ" || c === "KeyC" || c === "KeyK"
          );
        }
        return false;
      };
      const markGesture = (ev) => {
        if (!ev || (_Event && !(ev instanceof _Event))) return;
        let isTrusted = false;
        try { isTrusted = _isTrustedGet ? _ra(_isTrustedGet, ev, []) === true : ev.isTrusted === true; } catch { isTrusted = false; }
        if (!isTrusted) return;
        if (ev.type === "keydown" || ev.type === "keyup") {
          if (isDevToolsKeyShortcut(ev)) {
            if (ev.repeat) return;
            if ((!ALLOW_DEVTOOLS || BLOCK_CONSOLE_EVAL) && !cdpEverDetected && ev.type === "keydown" && _setTimeout) {
              _ra(_setTimeout, window, [() => { try { detectCdpActive({ skipCache: true, allowFullScan: false, respectIframeThrottle: true }); } catch {} }, 150]);
              _ra(_setTimeout, window, [() => { try { detectCdpActive({ skipCache: true, allowFullScan: false, respectIframeThrottle: true }); } catch {} }, 600]);
            }
            return;
          }
        }
        _q5 = monoNow();
      };
      _gestureHandlerRef = markGesture;
      // When embedded VeilBreak is active, VeilBreak forwards the 10 overlapping gesture events via __PS_MARK_GESTURE__ (zero duplicate listeners!)
      const psGestureEvents = EMBEDDED_VB
        ? ["mousedown", "drop", "paste", "cut"]
        : ["pointerdown", "pointerup", "mousedown", "touchstart", "keydown", "keyup", "click", "change", "input", "submit", "drop", "paste", "cut", "compositionend"];
      for (const evt of psGestureEvents) {
        _listen(window, evt, markGesture, { capture: true, passive: true });
      }
      if ((!ALLOW_DEVTOOLS || BLOCK_CONSOLE_EVAL) && _consoleDebug) {
        let lastUiProbeMs = -1;
        const probeOnUiChange = () => {
          if (cdpEverDetected) return;
          const now = monoNow();
          if (lastUiProbeMs >= 0 && (now - lastUiProbeMs) < 500) return;
          lastUiProbeMs = now;
          try { detectCdpActive({ skipCache: true, allowFullScan: false, respectIframeThrottle: true }); } catch {}
        };
        _listen(window, "resize", probeOnUiChange, { passive: true });
        _listen(window, "blur", probeOnUiChange, { passive: true });
        _listen(window, "focus", probeOnUiChange, { passive: true });
        if (typeof document !== "undefined") {
          _listen(document, "visibilitychange", probeOnUiChange, { passive: true });
        }
      }
    }

    const mkAbortErr = (sig) =>
      (sig && "reason" in sig && sig.reason !== undefined)
        ? sig.reason
        : (typeof DOMException === "function"
            ? new DOMException("The operation was aborted.", "AbortError")
            : Object.assign(new _Error("The operation was aborted."), { name: "AbortError" }));

    function enqueueProtected(fn, signal = null) {
      if (signal && signal.aborted) {
        return _p6.reject(mkAbortErr(signal));
      }
      const prev = reqChain;
      let cancelWait = null;
      let cancelled = false;
      const waitReady = signal
        ? new _p6((resolve, reject) => {
            const onAbort = () => {
              cancelled = true;
              reject(mkAbortErr(signal));
            };
            cancelWait = () => signal.removeEventListener("abort", onAbort);
            signal.addEventListener("abort", onAbort, { once: true });
            _ra(_nativePromiseThen, prev, [() => { cancelWait(); resolve(); }, () => { cancelWait(); resolve(); }]);
          })
        : prev;
      const run = _ra(_nativePromiseThen, waitReady, [() => {
        if (cancelled || (signal && signal.aborted)) {
          throw mkAbortErr(signal);
        }
        return fn();
      }]);
      const settle = () => _ra(_nativePromiseThen, run, [() => {}, () => {}]);
      reqChain = _ra(_nativePromiseThen, prev, [settle, settle]);
      return run;
    }

    function toHex(buf) {
      const u = buf instanceof _Uint8Array ? buf : new _Uint8Array(buf);
      let out = "";
      for (let i = 0; i < u.length; i++) {
        const b = u[i];
        out += _HEX[b >>> 4] + _HEX[b & 15];
      }
      return out;
    }

    function isZoneJsActive() {
      const Z = typeof window !== "undefined" ? window.Zone : undefined;
      return Boolean(Z && (typeof Z === "function" || typeof Z === "object") && Z.current && typeof Z.current === "object");
    }

    function isZoneJsPatchedGlobal(prop, origFn) {
      if (!origFn || typeof window === "undefined" || !isZoneJsActive()) return false;
      const d = _p0(window, "__zone_symbol__" + prop);
      return Boolean(d && !d.get && !d.set && d.value === origFn);
    }

    function isZoneJsPatchedProto(proto, prop, origFn) {
      if (!proto || !origFn || !isZoneJsActive()) return false;
      const d = _p0(proto, "__zone_symbol__" + prop);
      return Boolean(d && !d.get && !d.set && d.value === origFn);
    }

    function isZoneJsNativeThenPatch(thenDesc) {
      if (!thenDesc || typeof thenDesc.value !== "function") return false;
      return isZoneJsPatchedProto(_p6.prototype, "then", _nativePromiseThen);
    }

    function isZoneJsMutationObserverCtor() {
      return isZoneJsPatchedGlobal("MutationObserver", _pk);
    }

    function isZoneJsPromiseCtor() {
      if (typeof window === "undefined" || !isZoneJsActive()) return false;
      const pDesc = _p0(window, "Promise");
      const liveP = pDesc && !pDesc.get && !pDesc.set ? pDesc.value : null;
      return _isZonePromFn(liveP) && isZoneJsPatchedGlobal("Promise", _p6);
    }

    function isPromiseIntegrityOk() {
      try {
        // Defeat mutable global constructor decoys (window.Object/Array/RegExp/Symbol/ArrayBuffer/CryptoKey/Response = decoy)
        if (
          Object !== _Object ||
          Array !== _Array ||
          RegExp !== _RegExp ||
          Function !== _Function ||
          Reflect !== _Reflect ||
          Date !== _Date ||
          Math !== _Math ||
          JSON !== _JSON ||
          String !== _String ||
          Uint8Array !== _Uint8Array ||
          Int32Array !== _Int32Array ||
          _Object.prototype !== _objProto ||
          _Array.prototype !== _arrProto ||
          _RegExp.prototype !== _regExpProto ||
          _Function.prototype !== _fnProto ||
          (_Symbol && (typeof Symbol !== "function" || Symbol !== _Symbol)) ||
          (_ArrayBuffer && (typeof ArrayBuffer !== "function" || ArrayBuffer !== _ArrayBuffer || ArrayBuffer.prototype !== _arrayBufferProto)) ||
          (_CryptoKey && (typeof CryptoKey !== "function" || CryptoKey !== _CryptoKey || CryptoKey.prototype !== _cryptoKeyProto)) ||
          (_Response && (typeof Response !== "function" || Response !== _Response || Response.prototype !== _RespProto)) ||
          (_TextEncoder && (typeof TextEncoder !== "function" || TextEncoder !== _TextEncoder || TextEncoder.prototype !== _TextEncoderProto)) ||
          (_encode && _TextEncoderProto && _TextEncoderProto.encode !== _encode) ||
          (_Headers && (typeof Headers !== "function" || Headers !== _Headers || Headers.prototype !== _HeadersProto)) ||
          (_WeakMap && (typeof WeakMap !== "function" || WeakMap !== _WeakMap || WeakMap.prototype !== _wmProto)) ||
          (_wmGet && _wmProto && _wmProto.get !== _wmGet) ||
          (_wmSet && _wmProto && _wmProto.set !== _wmSet) ||
          (_pk && (typeof MutationObserver !== "function" || (MutationObserver !== _pk && !isZoneJsMutationObserverCtor()))) ||
          (_MutationRecord && (typeof MutationRecord !== "function" || MutationRecord !== _MutationRecord)) ||
          (_p9 && (typeof PerformanceObserver !== "function" || PerformanceObserver !== _p9)) ||
          (_p2 && (typeof PerformanceResourceTiming !== "function" || PerformanceResourceTiming !== _p2)) ||
          (typeof URL !== "function" || URL !== _URL || URL.prototype !== _urlProto) ||
          (_urlOriginGet && _p0(_urlProto, "origin")?.get !== _urlOriginGet) ||
          (_urlPathnameGet && _p0(_urlProto, "pathname")?.get !== _urlPathnameGet)
        ) {
          return false;
        }
        const winPDesc = typeof window !== "undefined" ? _p0(window, "Promise") : null;
        const livePromiseOk =
          Promise === _p6 &&
          (!winPDesc || (!winPDesc.get && !winPDesc.set && winPDesc.value === _p6));
        if (!livePromiseOk && !isZoneJsPromiseCtor()) return false;
        const ctorDesc = _p0(_p6.prototype, "constructor");
        const thenDesc = _p0(_p6.prototype, "then");
        if (!ctorDesc || ctorDesc.value !== _p6) return false;
        // Allow Angular Zone.js's legitimate native-then bridge (all SubtleCrypto calls already execute strictly via captured _nativePromiseThen + null-prototype boxing!)
        if (!thenDesc || (thenDesc.value !== _nativePromiseThen && !isZoneJsNativeThenPatch(thenDesc))) return false;
        const reExecDesc = _p0(_regExpProto, "exec");
        if (!reExecDesc || reExecDesc.value !== _regexExec) return false;
        if (_symSpecies) {
          if (_Symbol.species !== _symSpecies) return false;
          const spDesc = _p0(_p6, _symSpecies);
          if (_promiseSpeciesGet) {
            if (!spDesc || spDesc.get !== _promiseSpeciesGet) return false;
          } else if (spDesc || (_symSpecies in _p6)) {
            return false;
          }
        }
        if (_arrayIter && _symIterator) {
          if (_Symbol.iterator !== _symIterator) return false;
          const aiDesc = _p0(_arrProto, _symIterator);
          if (!aiDesc || aiDesc.get || aiDesc.set || aiDesc.value !== _arrayIter) return false;
        }
        if (_arrayValues) {
          const avDesc = _p0(_arrProto, "values");
          if (!avDesc || avDesc.get || avDesc.set || avDesc.value !== _arrayValues) return false;
        }
        if (_arrIterProto && _arrIterNext) {
          const nextDesc = _p0(_arrIterProto, "next");
          if (!nextDesc || nextDesc.get || nextDesc.set || nextDesc.value !== _arrIterNext) return false;
        }
        if (_Object.create !== _objCreate || _Object.freeze !== _objFreeze || _Object.isFrozen !== _isFrozen) return false;
        if (_symSplit && (_Symbol.split !== _symSplit || (_symSplit in _strProto))) return false;
        if (_symReplace && (_Symbol.replace !== _symReplace || (_symReplace in _strProto))) return false;
        if (_symMatch && (_Symbol.match !== _symMatch || (_symMatch in _strProto))) return false;
        if ("then" in _objProto) return false;
        if (("get" in _objProto) || ("set" in _objProto) || ("value" in _objProto) || ("writable" in _objProto)) return false;
        if (_arrayBufferProto && ("then" in _arrayBufferProto)) return false;
        if (_cryptoKeyProto && ("then" in _cryptoKeyProto)) return false;
        if (_RespProto && ("then" in _RespProto)) return false;
        if (hasProtoIndexPollutionFast()) return false;
        return true;
      } catch {
        return false;
      }
    }

    function _pd() {
      if (!isPromiseIntegrityOk()) throw new _Error(${isStealthMode ? '"E_PT"' : '"PROXYSNARE_PROMISE_TAMPERED"'});
    }

    // Boxes resolved values inside a null-prototype object after re-checking Promise/iterator integrity on settlement
    // so ECMA-262 Promise Resolve Functions NEVER read .then on CryptoKey/ArrayBuffer/Object (defeats Symbol.species & iterator TOCTOU!).
    function _p5(p) {
      _pd();
      if (!p || (typeof p !== "object" && typeof p !== "function") || _ra(_hasOwn, p, ["constructor"]) || _ra(_hasOwn, p, ["then"])) {
        throw new _Error(${isStealthMode ? '"E_PT"' : '"PROXYSNARE_PROMISE_TAMPERED"'});
      }
      return new _p6((resolve, reject) => {
        _ra(_nativePromiseThen, p, [
          (val) => {
            try {
              _pd();
              const box = _objCreate(null);
              box.v = val;
              resolve(box);
            } catch (e) {
              reject(e);
            }
          },
          reject,
        ]);
      });
    }

    async function solvePow(challenge, difficulty, isCancelled = null) {
      if (!difficulty || difficulty <= 0 || !challenge) return "0";
      if (isCancelled && isCancelled()) return null;
      const yieldTask = () => new _p6((res) => {
        if (_setTimeout) { try { _ra(_setTimeout, window, [res, 0]); return; } catch {} }
        setTimeout(res, 0);
      });
      const prefix = _POW_PFX + "|" + challenge + "|";
      const prefixBytes = _encodeUtf8(prefix);
      const useScratch = difficulty <= 32 && prefixBytes.length <= 96;
      let batchStart = monoNow();
      if (useScratch) {
        const scratch = new _Uint8Array(128);
        const b36Tmp = new _Uint8Array(12);
        scratch.set(prefixBytes, 0);
        const pLen = prefixBytes.length;
        for (let i = 0; i < 5_000_000; i++) {
          if (i > 0 && (((i & 4095) === 0 && (monoNow() - batchStart) >= 8) || (i & 65535) === 0)) {
            if (isCancelled && isCancelled()) return null;
            await yieldTask();
            if (isCancelled && isCancelled()) return null;
            batchStart = monoNow();
          }
          let n = i;
          let nLen = 0;
          if (n === 0) {
            scratch[pLen] = 48;
            nLen = 1;
          } else {
            while (n > 0) {
              const q = (n / 36) | 0;
              b36Tmp[nLen++] = _B36_CODES[n - q * 36];
              n = q;
            }
            for (let j = 0; j < nLen; j++) scratch[pLen + j] = b36Tmp[nLen - 1 - j];
          }
          const padLen = padSha256Into(scratch, pLen + nLen);
          const h0 = sha256CompressPadded(scratch, padLen)[0] >>> 0;
          if (_MathClz32(h0) >= difficulty) return i.toString(36);
        }
      } else {
        for (let i = 0; i < 5_000_000; i++) {
          if (i > 0 && (((i & 4095) === 0 && (monoNow() - batchStart) >= 8) || (i & 65535) === 0)) {
            if (isCancelled && isCancelled()) return null;
            await yieldTask();
            if (isCancelled && isCancelled()) return null;
            batchStart = monoNow();
          }
          const nonce = i.toString(36);
          const words = sha256Words(prefix + nonce);
          let rem = difficulty;
          let ok = true;
          for (let k = 0; k < words.length && rem > 0; k++) {
            const w = words[k] >>> 0;
            if (rem >= 32) { if (w !== 0) { ok = false; break; } rem -= 32; }
            else { ok = _MathClz32(w) >= rem; break; }
          }
          if (ok) return nonce;
        }
      }
      throw new _Error(${isStealthMode ? '"E_PW"' : '"PROXYSNARE_POW_TIMEOUT"'});
    }

    function hasSameOriginGateScriptEl(origin) {
      try {
        if (!origin || typeof document === "undefined" || typeof document.querySelectorAll !== "function") return false;
        const els = document.querySelectorAll("script[src]");
        const base = baseHref();
        for (let i = 0; i < els.length; i++) {
          const rawSrc = _readAttr(els[i], "src");
          if (!rawSrc) continue;
          try {
            const cu = _p3(new _URL(rawSrc, base).href);
            if (_ra(_p1, cu, [origin + "/"]) && _ra(_strEndsWith, cu, ["/gate.js"])) return true;
          } catch {}
        }
      } catch {}
      return false;
    }

    function isVerifiedGateResourceEntry(ent, origin) {
      if (!isTrustedResourceEntry(ent)) return false;
      const rawName = _readPeName(ent);
      if (typeof rawName !== "string") return false;
      const rawIt = _readPrtInit(ent);
      const it = typeof rawIt === "string" ? rawIt : "";
      if (it && it !== "script" && it !== "link" && it !== "other") return false;
      const clean = _p3(rawName);
      if (!_ra(_strEndsWith, clean, ["/gate.js"])) return false;
      const sameOrig = Boolean(origin && _ra(_p1, clean, [origin + "/"]));
      if (!sameOrig) return false;
      if (it === "link" && !hasSameOriginGateScriptEl(origin)) return false;
      const respStatus = _readPrtStatus(ent);
      const statusOk = typeof respStatus === "number" ? ((respStatus >= 200 && respStatus < 300) || respStatus === 304) : true;
      if (!statusOk) return false;
      const decSz = _readPrtDecoded(ent);
      const trSz = _readPrtTransfer(ent);
      const encSz = _readPrtEncoded(ent);
      const respEnd = _readPrtRespEnd(ent);
      const dur = _readPeDur(ent);
      return (
        typeof decSz !== "number" ||
        decSz > 0 ||
        trSz > 0 ||
        encSz > 0 ||
        respStatus === 200 ||
        respStatus === 304 ||
        (typeof respStatus !== "number" && typeof respEnd === "number" && respEnd > 0 && typeof dur === "number" && dur >= 0)
      );
    }

    function hasVerifiedGateScriptResource() {
      if (_gateScriptVerified) return true;
      try {
        if (typeof performance === "undefined" || !_pf) return false;
        const entries = _ra(_pf, performance, ["resource"]) || [];
        const origin = window.location && window.location.origin ? window.location.origin : "";
        for (let i = 0; i < entries.length; i++) {
          if (isVerifiedGateResourceEntry(entries[i], origin)) {
            _gateScriptVerified = true;
            return true;
          }
        }
        return false;
      } catch {
        return false;
      }
    }

    function getTrustedVeilBreak() {
      if (EMBEDDED_VB) return _privateVbApi;${isStealthMode && hasEmbeddedVb ? `
      return null;` : `
      // Fail closed if VB_TAMPER_SYM is present on window with ANY value (prevents pre-defining { value: false, configurable: false }!)
      if (VB_TAMPER_SYM && (_ra(_hasOwn, window, [VB_TAMPER_SYM]) || window[VB_TAMPER_SYM] !== undefined)) return null;
      const sym = VB_BRIDGE_TOKEN ? VB_BRIDGE_SYM : VB_INTERNAL_SYM;
      if (!sym) return null;
      try {
        const desc = _p0(window, sym);
        if (!desc || desc.configurable !== false || desc.writable !== false || !desc.value || !_isFrozen(desc.value)) return null;
        // Without a server-stamped per-HTML data-vb-bridge token, require Resource Timing proof that gate.js actually loaded
        // (defeats Playwright page.route("**/gate.js*", r => r.abort()) + addInitScript(Symbol.for("__VEILBREAK_INTERNAL__"))!)
        if (!VB_BRIDGE_TOKEN && REQUIRE_VB) {
          const pubDesc = _p0(window, "VeilBreak");
          if (!pubDesc || pubDesc.configurable !== false || pubDesc.writable !== false || pubDesc.value !== desc.value) return null;
          if (!hasVerifiedGateScriptResource()) return null;
        }
        return desc.value;
      } catch {
        return null;
      }`}
    }

    function rememberVerifiedUrl(u, pinned = false) {
      if (pinned) {
        if (!_ra(_hasOwn, _q9, [u]) && pinnedVerifiedCount < VERIFIED_URL_CAP) {
          _q9[u] = 1;
          pinnedVerifiedCount += 1;
        }
        return true;
      }
      if (_ra(_hasOwn, _q9, [u]) || _ra(_hasOwn, verifiedUrlCache, [u])) return true;
      if (verifiedUrlRingCount >= VERIFIED_URL_CAP) {
        const evicted = verifiedUrlRing[verifiedUrlRingIdx];
        if (evicted !== undefined) delete verifiedUrlCache[evicted];
      } else {
        verifiedUrlRingCount += 1;
      }
      verifiedUrlRing[verifiedUrlRingIdx] = u;
      verifiedUrlRingIdx = (verifiedUrlRingIdx + 1) % VERIFIED_URL_CAP;
      verifiedUrlCache[u] = 1;
      return true;
    }

    function rememberRtMiss(u) {
      if (_ra(_hasOwn, rtMissUrlCache, [u])) return;
      if (rtMissUrlCount >= 256) {
        rtMissUrlCache = _objCreate(null);
        rtMissUrlCount = 0;
      }
      rtMissUrlCache[u] = 1;
      rtMissUrlCount += 1;
    }

    function rememberRedirectVerified(u) {
      if (!cdpEverDetected && !_ra(_hasOwn, preCdpRedirectUrlCache, [u])) {
        if (preCdpRedirectUrlCount >= 256) {
          preCdpRedirectUrlCache = _objCreate(null);
          preCdpRedirectUrlCount = 0;
        }
        preCdpRedirectUrlCache[u] = 1;
        preCdpRedirectUrlCount += 1;
      }
      if (_ra(_hasOwn, _p12, [u])) return true;
      if (_p13 >= 256) {
        _p12 = _objCreate(null);
        _p13 = 0;
      }
      _p12[u] = 1;
      _p13 += 1;
      return true;
    }

    function getCurrentSameOriginDocUrl() {
      try {
        const raw = _String((typeof document !== "undefined" && document.location && document.location.href) || (window.location && window.location.href) || "");
        const clean = _p3(raw);
        if (!clean || isControlEndpointUrl(clean)) return "";
        const curOrigin = window.location && window.location.origin ? window.location.origin : "";
        if (curOrigin && !_ra(_p1, clean, [curOrigin + "/"]) && clean !== curOrigin) return "";
        return clean;
      } catch {
        return "";
      }
    }

    function isKnownPageScriptUrl(urlCandidate, allowTrustedOriginRedirect = false, _pi = false, crossOriginPolicy = 0, preStrippedClean = "", allowSameOriginRedirV8 = false) {
      try {
        const clean = preStrippedClean || _p3(urlCandidate);
        if (!clean) return false;
        // O(1) verified-URL caches already exclude control endpoints on insertion -> skip isControlEndpointUrl / new URL() on hot cache hits!
        if (_ra(_hasOwn, _q9, [clean])) return true;
        if (_ra(_hasOwn, verifiedUrlCache, [clean])) return true;
        if (_ra(_hasOwn, preCdpRedirectUrlCache, [clean])) return true;
        const allowHeuristicNow = allowTrustedOriginRedirect || (_pi && (_q3 || hasTaoCrossOriginScript));
        if (allowHeuristicNow && _ra(_hasOwn, _p12, [clean])) return true;
        if (isControlEndpointUrl(clean)) return false;
        // Match INITIAL_DOC_URL or live same-origin pushed document URL (HTMX/Turbo pushState partials) ONLY when initial DOM had inline
        // scripts/handlers and no post-load inline <script> or inline attribute mutation occurred (NEVER pin document URLs in _q9!).
        // Never short-circuit false before scanning Resource Timing, because a verified script (e.g. /app?asset=js) may share a queryless path with a pushState doc URL (/app?view=home)!
        const liveDocUrl = getCurrentSameOriginDocUrl();
        if ((INITIAL_DOC_URL && clean === INITIAL_DOC_URL) || (liveDocUrl && clean === liveDocUrl)) {
          if (!domLoadedSeeded && !_q0) scanInlineHandlers();
          if (!domLoadedSeeded || (_q0 && !_q1)) return true;
        }
        // Drain pending buffered PerformanceObserver records synchronously so lazy dynamic import() chunks past the 250-entry RT buffer cap are seen immediately!
        const isPreCompleteNow = typeof document === "undefined" || document.readyState !== "complete";
        if (_rtObserver && (_poTakeRecords || typeof _rtObserver.takeRecords === "function")) {
          try {
            const pending = _poTakeRecords ? _ra(_poTakeRecords, _rtObserver, []) : _rtObserver.takeRecords();
            if (pending && pending.length) {
              ingestResourceEntries(pending, isPreCompleteNow);
              if (_ra(_hasOwn, _q9, [clean]) || _ra(_hasOwn, verifiedUrlCache, [clean])) {
                return true;
              }
            }
          } catch {}
        }
        const knownRtMiss = _ra(_hasOwn, rtMissUrlCache, [clean]);
        if (knownRtMiss && !allowTrustedOriginRedirect && !_pi) return false;
        if (!knownRtMiss && typeof performance !== "undefined" && _pf) {
          const entries = _ra(_pf, performance, ["resource"]) || [];
          const navCutoff = isPreCompleteNow ? 0 : getNavLoadCutoffMs();
          for (let i = 0; i < entries.length; i++) {
            const r = scanRtScriptEntry(entries[i], isPreCompleteNow, navCutoff, true, false);
            if (r && r.isSc && r.n === clean) {
              rememberVerifiedUrl(clean, false);
              return true;
            }
          }
          // Record RT miss so subsequent closed-DevTools fetches stay O(1) without rescanning Resource Timing!
          rememberRtMiss(clean);
        }
        // Never accept a post-load dynamically injected untrusted <script> entry via redirect heuristics!
        if (_ra(_hasOwn, rejectedScriptUrls, [clean])) return false;
        // Strictly enforce _q4 on redirects whenever DevTools/CDP is open; only allow cross-origin
        // destinations on proven redirect evidence (policy 2: DevTools closed + any redirect; policy 1: !strictCdpMode + TAO-masked cross-origin 302, or V8 unspoofable CallSite + same-origin 302)!
        if (allowTrustedOriginRedirect || _pi) {
          const parsed = new _URL(clean);
          if (rxTest(_SCRIPT_EXT_RE, parsed.pathname)) {
            const originTrusted = _ra(_hasOwn, _q4, [parsed.origin]);
            const originTaoRedirectable = originTrusted && _ra(_hasOwn, taoCrossScriptOrigins, [parsed.origin]);
            // Under BLOCK_CONSOLE_EVAL, never accept unverified fabricated .js URLs on trusted origins without actual redirect evidence (closes Firefox/Safari //# sourceURL= spoofing)!
            const trustedAllowed =
              originTrusted &&
              (_q3 || originTaoRedirectable || (!BLOCK_CONSOLE_EVAL && allowTrustedOriginRedirect));
            const crossOrigAllowed =
              (crossOriginPolicy === 2 && (_ps || _q3)) ||
              (crossOriginPolicy === 1 && (_ps || (allowSameOriginRedirV8 && hasSameOriginScriptRedirect)));
            if (trustedAllowed || crossOrigAllowed) {
              return rememberRedirectVerified(clean);
            }
          }
        }
      } catch {}
      return false;
    }

    function extractTrailingParen(s) {
      if (!s || _ra(_p11, s, [s.length - 1]) !== 41) return "";
      let depth = 0;
      for (let i = s.length - 1; i >= 0; i--) {
        const c = _ra(_p11, s, [i]);
        if (c === 41) depth++;
        else if (c === 40) {
          depth--;
          if (depth === 0) return _ra(_strSlice, s, [i + 1, s.length - 1]);
        }
      }
      return "";
    }

    let rtExactSyncedCount = -1;
    function syncExactScriptUrlsFromRt() {
      const isPreCompleteNow = typeof document === "undefined" || document.readyState !== "complete";
      if (_rtObserver && (_poTakeRecords || typeof _rtObserver.takeRecords === "function")) {
        try {
          const pending = _poTakeRecords ? _ra(_poTakeRecords, _rtObserver, []) : _rtObserver.takeRecords();
          if (pending && pending.length) ingestResourceEntries(pending, isPreCompleteNow);
        } catch {}
      }
      if (typeof performance !== "undefined" && _pf) {
        try {
          const entries = _ra(_pf, performance, ["resource"]) || [];
          if (entries.length !== rtExactSyncedCount) {
            rtExactSyncedCount = entries.length;
            const navCutoff = isPreCompleteNow ? 0 : getNavLoadCutoffMs();
            for (let i = 0; i < entries.length; i++) {
              scanRtScriptEntry(entries[i], isPreCompleteNow, navCutoff, true, false);
            }
          }
        } catch {}
      }
    }

    function isExactKnownUrl(rawLoc, scriptOnly = false) {
      const spLine = _ra(_p7, rawLoc, [" line "]);
      const cand = spLine >= 0 ? _ra(_strSlice, rawLoc, [0, spLine]) : rawLoc;
      const bareNoPos = _pa
        ? _ra(_pa, _p10, [cand, ""])
        : _ra(_strReplace, cand, [_p10, ""]);
      const curHref = _String((typeof document !== "undefined" && document.location && document.location.href) || (window.location && window.location.href) || "");
      const curHashIdx = _ra(_p7, curHref, ["#"]);
      const curHashlessHref = curHashIdx >= 0 ? _ra(_strSlice, curHref, [0, curHashIdx]) : curHref;
      const checkMatch = () => {
        if (
          (!scriptOnly && (
            bareNoPos === INITIAL_DOC_FULL_HREF ||
            (curHref && bareNoPos === curHref) ||
            (curHashlessHref && bareNoPos === curHashlessHref) ||
            bareNoPos === INITIAL_DOC_HASHLESS_HREF
          )) ||
          _ra(_hasOwn, exactScriptUrls, [bareNoPos])
        ) {
          return true;
        }
        const bHi = _ra(_p7, bareNoPos, ["#"]);
        if (bHi >= 0) {
          const bareNoHash = _ra(_strSlice, bareNoPos, [0, bHi]);
          const frag = _ra(_strSlice, bareNoPos, [bHi + 1]);
          if (
            _ra(_p7, frag, ["@"]) < 0 &&
            ((!scriptOnly && (bareNoHash === INITIAL_DOC_HASHLESS_HREF || (curHashlessHref && bareNoHash === curHashlessHref))) || _ra(_hasOwn, exactScriptUrls, [bareNoHash]))
          ) {
            return true;
          }
        }
        return false;
      };
      if (checkMatch()) return true;
      syncExactScriptUrlsFromRt();
      return checkMatch();
    }

    function isRedirectedAtScriptUrl(cand, relAt) {
      if (!(_q3 || hasTaoCrossOriginScript)) syncExactScriptUrlsFromRt();
      if (!(_q3 || hasTaoCrossOriginScript)) return false;
      const spLine = _ra(_p7, cand, [" line "]);
      const urlHead = spLine >= 0 ? _ra(_strSlice, cand, [0, spLine]) : cand;
      if (relAt >= urlHead.length) return false;
      const beforeAt = _ra(_strSlice, urlHead, [0, relAt]);
      if (rxTest(_WS_RE, beforeAt) || _ra(_p7, beforeAt, ["?"]) >= 0 || _ra(_p7, beforeAt, ["#"]) >= 0) return false;
      const afterAt = _ra(_strSlice, urlHead, [relAt + 1]);
      if (_ra(_p7, afterAt, ["/"]) < 0) return false;
      const bareNoPos = _pa
        ? _ra(_pa, _p10, [urlHead, ""])
        : _ra(_strReplace, urlHead, [_p10, ""]);
      const cleanBare = _p3(bareNoPos);
      if (!rxTest(_SCRIPT_EXT_RE, cleanBare)) return false;
      if (_q3) return true;
      try {
        return Boolean(_ra(_hasOwn, taoCrossScriptOrigins, [new _URL(cleanBare).origin]));
      } catch {
        return false;
      }
    }

    // Structurally extracts ONLY the trailing source location of a V8/Gecko/WebKit stack frame (never attacker-controlled function name!)
    function extractFrameLocation(ln) {
      if (!ln) return "";
      if (_p4 && _ra(_p1, ln, ["at "])) {
        const tail = extractTrailingParen(ln);
        if (tail) return tail;
        let rest = _ra(_strTrim, _ra(_strSlice, ln, [3]), []);
        if (_ra(_p1, rest, ["async "])) {
          rest = _ra(_strTrim, _ra(_strSlice, rest, [6]), []);
        }
        return rest;
      }
      // SpiderMonkey / JavaScriptCore: <fnName>@<location> — scan backward for last @ followed by a valid location prefix.
      // Any split before lastAt (URL containing '@') MUST match an exact known document/script URL or proven redirected versioned CDN script (defeats "a@https://site/@x.js:1:1"!).
      let pos = ln.length;
      let lastAt = -1;
      while (pos > 0) {
        const idx = _ra(_strLastIndexOf, ln, ["@", pos - 1]);
        if (idx < 0) break;
        if (lastAt < 0) lastAt = idx;
        const after = _ra(_strSlice, ln, [idx + 1]);
        if (rxTest(_LOC_PREFIX_RE, after)) {
          if (idx === lastAt) return after;
          const relLastAt = lastAt - idx - 1;
          const beforeLastAt = _ra(_strSlice, after, [0, relLastAt]);
          if (!rxTest(_WS_RE, beforeLastAt) && (isExactKnownUrl(after) || isRedirectedAtScriptUrl(after, relLastAt))) return after;
        }
        pos = idx;
      }
      // Preserve Safari/JSC bare-URL anonymous frames containing '@' ONLY when the full URL matches an exact known document/script URL
      // or a proven redirected versioned CDN script (0-FP on /@vite/client, alpinejs@3.14.1/dist/cdn.min.js, ?email=a@b.com; blocks "https://site/@x.js:1:1"!).
      if (lastAt >= 0 && rxTest(_BARE_URL_LOC_RE, ln)) {
        if (isExactKnownUrl(ln) || isRedirectedAtScriptUrl(ln, lastAt)) return ln;
      }
      return lastAt >= 0 ? _ra(_strSlice, ln, [lastAt + 1]) : ln;
    }

    // Recursively unwraps V8 eval-at parent location chains in strictly O(L) linear time (zero ReDoS backtracking!)
    function unwrapEvalOrigin(loc) {
      let cur = loc;
      for (let step = 0; step < 16; step++) {
        if (!_ra(_p1, cur, ["eval at "])) break;
        let noTail = _ra(_strTrim, cur, []);
        const mTail = _ra(_regexExec, _EVAL_TAIL_ANON_RE, [noTail]);
        if (mTail) {
          const prevCh = mTail.index > 0 ? _ra(_p11, noTail, [mTail.index - 1]) : 44;
          if (mTail.index === 0 || prevCh <= 32 || prevCh === 44) {
            noTail = _ra(_strTrim, _ra(_strSlice, noTail, [0, mTail.index]), []);
            if (noTail.length > 0 && _ra(_p11, noTail, [noTail.length - 1]) === 44) {
              noTail = _ra(_strTrim, _ra(_strSlice, noTail, [0, -1]), []);
            }
          }
        }
        const inner = extractTrailingParen(noTail);
        if (!inner) return _ra(_strTrim, _ra(_strSlice, noTail, [8]), []);
        cur = inner;
      }
      return cur;
    }

    // Extracts all http(s) URLs from a stack frame location in strictly O(L) time without truncating interior ')' in /(auth)/page.js or interior ',' in CDN combo URLs
    function extractFrameUrls(loc) {
      const urls = _objCreate(null);
      let n = 0;
      _HTTP_URL_TOKEN_RE.lastIndex = 0;
      let m;
      while ((m = _ra(_regexExec, _HTTP_URL_TOKEN_RE, [loc])) !== null) {
        let tok = m[0];
        if (tok.length > 0 && _ra(_p11, tok, [tok.length - 1]) === 44) {
          tok = _ra(_strSlice, tok, [0, -1]);
        }
        if (tok.length > 0 && _ra(_p11, tok, [tok.length - 1]) === 41) {
          let open = 0, close = 0;
          for (let j = 0; j < tok.length; j++) {
            const ch = _ra(_p11, tok, [j]);
            if (ch === 40) open++;
            else if (ch === 41) close++;
          }
          while (tok.length > 0 && _ra(_p11, tok, [tok.length - 1]) === 41) {
            if (close > open || rxTest(_LINE_COL_PAREN_RE, tok)) {
              tok = _ra(_strSlice, tok, [0, -1]);
              close--;
            } else {
              break;
            }
          }
        }
        const stripped = _pa
          ? _ra(_pa, _p10, [tok, ""])
          : _ra(_strReplace, tok, [_p10, ""]);
        if (stripped) urls[n++] = stripped;
      }
      urls.length = n;
      return urls;
    }

    // Minimal 6-intrinsic fresh iframe helper isolated inside a closed ShadowRoot (defeats synchronous Chromium/WebKit
    // about:blank capture-phase 'load' listeners because load has composed:false, and avoids unverified frame.style access!)
    function openBaseFreshRealm() {
      let host = null;
      let frame = null;
      const cleanup = () => {
        if (host) {
          try { if (_elRemove) _ra(_elRemove, host, []); else host.remove(); } catch {}
          host = null;
        }
        if (frame) {
          try { if (_elRemove) _ra(_elRemove, frame, []); else frame.remove(); } catch {}
          frame = null;
        }
      };
      try {
        if (!isPromiseIntegrityOk()) {
          return { ok: false, frame: null, host: null, win: null, fToStr: null, fExec: null, createElFn: null, appendFn: null, cwGet: null, cleanup };
        }
        const parent = typeof document !== "undefined" && document
          ? (_docElGet ? (_ra(_docElGet, document, []) || document.body) : (document.documentElement || document.body))
          : null;
        const createElFn = _docCreateElement || (typeof document !== "undefined" && document ? document.createElement : null);
        const appendFn = _nodeAppendChild || (parent && parent.appendChild);
        if (!parent || typeof createElFn !== "function" || typeof appendFn !== "function") {
          return { ok: false, frame: null, host: null, win: null, fToStr: null, fExec: null, createElFn: null, appendFn: null, cwGet: null, cleanup };
        }
        // Pre-verify captured DOM intrinsics BEFORE creating iframe via RegExp.prototype.exec (immune to RegExp.prototype.test -> exec dispatch!)
        if (
          !isNativeNamed(createElFn, "createElement") ||
          !isNativeNamed(appendFn, "appendChild") ||
          (_elAttachShadow && !isNativeNamed(_elAttachShadow, "attachShadow"))
        ) {
          return { ok: false, frame: null, host: null, win: null, fToStr: null, fExec: null, createElFn, appendFn, cwGet: null, cleanup };
        }
        frame = _ra(createElFn, document, ["iframe"]);
        if (_elSetAttr && isNativeNamed(_elSetAttr, "setAttribute")) {
          _ra(_elSetAttr, frame, ["sandbox", "allow-same-origin"]);
        }
        if (_elAttachShadow) {
          host = _ra(createElFn, document, ["div"]);
          const sd = _objCreate(null);
          sd.mode = "closed";
          const shadow = _ra(_elAttachShadow, host, [sd]);
          if (!shadow || host.shadowRoot) {
            return { ok: false, frame, host, win: null, fToStr: null, fExec: null, createElFn, appendFn, cwGet: null, cleanup };
          }
          _ra(appendFn, parent, [host]);
          _ra(appendFn, shadow, [frame]);
        } else {
          _ra(appendFn, parent, [frame]);
        }
        if (_ra(_hasOwn, frame, ["contentWindow"])) {
          return { ok: false, frame, host, win: null, fToStr: null, fExec: null, createElFn, appendFn, cwGet: null, cleanup };
        }
        if (
          (_Document && (typeof Document !== "function" || Document !== _Document)) ||
          (_Node && (typeof Node !== "function" || Node !== _Node)) ||
          (_Element && (typeof Element !== "function" || Element !== _Element)) ||
          (_HTMLIFrameElement && (typeof HTMLIFrameElement !== "function" || HTMLIFrameElement !== _HTMLIFrameElement))
        ) {
          return { ok: false, frame, host, win: null, fToStr: null, fExec: null, createElFn, appendFn, cwGet: null, cleanup };
        }
        const frameProto = _getProto(frame);
        if (_iframeProto && frameProto !== _iframeProto) {
          return { ok: false, frame, host, win: null, fToStr: null, fExec: null, createElFn, appendFn, cwGet: null, cleanup };
        }
        const cwDesc = frameProto ? _p0(frameProto, "contentWindow") : null;
        const cwGet = _iframeCwGet || (cwDesc && cwDesc.get) || null;
        if (typeof cwGet !== "function" || !cwDesc || cwDesc.get !== cwGet) {
          return { ok: false, frame, host, win: null, fToStr: null, fExec: null, createElFn, appendFn, cwGet: null, cleanup };
        }
        const fWin = _ra(cwGet, frame, []);
        const fToStr = fWin && fWin.Function && fWin.Function.prototype && fWin.Function.prototype.toString;
        const fExec = fWin && fWin.RegExp && fWin.RegExp.prototype && fWin.RegExp.prototype.exec;
        if (!fWin || fWin === window || typeof fToStr !== "function" || typeof fExec !== "function" || fToStr === _fnToString || fExec === _regexExec) {
          return { ok: false, frame, host, win: fWin, fToStr: null, fExec: null, createElFn, appendFn, cwGet, cleanup };
        }
        // Fail closed if DOM/WebIDL constructors were deleted or replaced before load!
        if (
          (fWin.HTMLIFrameElement && (!_HTMLIFrameElement || typeof HTMLIFrameElement !== "function")) ||
          (fWin.Element && (!_Element || typeof Element !== "function")) ||
          (fWin.Document && (!_Document || typeof Document !== "function")) ||
          (fWin.Node && (!_Node || typeof Node !== "function")) ||
          (fWin.Response && (!_Response || typeof Response !== "function")) ||
          (fWin.ArrayBuffer && (!_ArrayBuffer || typeof ArrayBuffer !== "function")) ||
          (fWin.CryptoKey && (!_CryptoKey || typeof CryptoKey !== "function")) ||
          (fWin.Element && fWin.Element.prototype && typeof fWin.Element.prototype.attachShadow === "function" && !_elAttachShadow)
        ) {
          return { ok: false, frame, host, win: fWin, fToStr: null, fExec: null, createElFn, appendFn, cwGet, cleanup };
        }
        if (!_elAttachShadow) {
          const probeDiv = _ra(createElFn, document, ["div"]);
          if (probeDiv && typeof probeDiv.attachShadow === "function") {
            return { ok: false, frame, host, win: fWin, fToStr: null, fExec: null, createElFn, appendFn, cwGet, cleanup };
          }
        }
        if (!isNativeNamed(fToStr, "toString") || !isNativeNamed(fExec, "exec")) {
          return { ok: false, frame, host, win: fWin, fToStr, fExec, createElFn, appendFn, cwGet, cleanup };
        }
        return { ok: true, tampered: false, frame, host, win: fWin, fToStr, fExec, createElFn, appendFn, cwGet, cleanup };
      } catch {
        return { ok: false, tampered: true, frame, host, win: null, fToStr: null, fExec: null, createElFn: null, appendFn: null, cwGet: null, cleanup };
      }
    }

    function verifyAllIntrinsicsWithRealm(fToStr, fExec, createElFn, appendFn, cwGet, fWin = null, skipSharedCore = false) {
      // Use untouched fresh-realm Reflect.apply whenever fWin is available so a hooked main-realm _reflectApply cannot spoof its own verification!
      const fApply = fWin && fWin.Reflect && typeof fWin.Reflect.apply === "function" ? fWin.Reflect.apply : _reflectApply;
      if (fWin && fWin.Reflect && typeof fWin.Reflect.apply === "function") {
        if (fApply === _reflectApply || !isNativeNamed(fApply, "apply", fToStr, fExec, fApply)) return false;
      }
      if (fWin) {
        if (
          (fWin.Document && (!_Document || typeof Document !== "function")) ||
          (fWin.Node && (!_Node || typeof Node !== "function")) ||
          (fWin.Response && (!_Response || typeof Response !== "function")) ||
          (fWin.ArrayBuffer && (!_ArrayBuffer || typeof ArrayBuffer !== "function")) ||
          (fWin.CryptoKey && (!_CryptoKey || typeof CryptoKey !== "function")) ||
          (fWin.TextEncoder && (!_TextEncoder || typeof TextEncoder !== "function" || TextEncoder !== _TextEncoder || !_encode)) ||
          (fWin.Headers && (!_Headers || typeof Headers !== "function" || Headers !== _Headers || !_hdrSet || !_hdrGet || !_hdrHas)) ||
          (fWin.Element && fWin.Element.prototype && typeof fWin.Element.prototype.getAttribute === "function" && !_elGetAttr) ||
          (fWin.WeakMap && (!_WeakMap || typeof WeakMap !== "function" || WeakMap !== _WeakMap || !_wmGet || !_wmSet)) ||
          (fWin.MutationObserver && (!_pk || typeof MutationObserver !== "function" || (MutationObserver !== _pk && !isZoneJsMutationObserverCtor()) || !_moObserve || !_moTakeRecords || !_moDisconnect)) ||
          (fWin.MutationRecord && (!_MutationRecord || typeof MutationRecord !== "function" || MutationRecord !== _MutationRecord || !_mrTypeGet || !_mrAddedGet || !_mrTargetGet || !_mrAttrGet)) ||
          (fWin.PerformanceObserver && (!_p9 || typeof PerformanceObserver !== "function" || PerformanceObserver !== _p9 || !_poObserve || !_poTakeRecords || !_poDisconnect)) ||
          (fWin.PerformanceObserverEntryList && (!_PerfObsEntryList || !_poListGetEntries)) ||
          (fWin.PerformanceResourceTiming && (!_p2 || typeof PerformanceResourceTiming !== "function" || PerformanceResourceTiming !== _p2)) ||
          (fWin.Event && (!_Event || typeof Event !== "function" || Event !== _Event)) ||
          (REQUIRE_GUARD_INTEGRITY && fWin.XMLHttpRequest && (!OrigXHR || typeof XMLHttpRequest !== "function"))
        ) {
          return false;
        }
        if (fWin.Response && fWin.Response.prototype) {
          const frp = fWin.Response.prototype;
          if (
            (typeof frp.json === "function" && !_ResponseJson) ||
            (typeof frp.clone === "function" && !_respClone) ||
            (typeof frp.arrayBuffer === "function" && !_respArrayBuffer) ||
            (_p0(frp, "status")?.get && !_respStatusGet) ||
            (_p0(frp, "headers")?.get && !_respHeadersGet)
          ) {
            return false;
          }
        }
      }
      if (hasProtoIndexPollution(_pe, fExec, fApply)) return false;
      // When skipSharedCore is true (called from embedded VeilBreak's openVerifiedFreshRealm), NEVER blindly trust ProxySnare's separately-captured closures:
      // verify O(1) strict === identity between every skipped ProxySnare closure and the live global/prototype already proven native by VeilBreak!
      if (skipSharedCore) {
        if (
          _reflectApply !== Reflect.apply ||
          _String !== String ||
          _Uint8Array !== Uint8Array ||
          _Int32Array !== Int32Array ||
          _MathRound !== Math.round ||
          _MathMax !== Math.max ||
          _MathFloor !== Math.floor ||
          _MathClz32 !== Math.clz32 ||
          _fnCall !== Function.prototype.call ||
          _fnApply !== Function.prototype.apply ||
          _fnBind !== Function.prototype.bind ||
          _fnToString !== Function.prototype.toString ||
          _regexExec !== RegExp.prototype.exec ||
          _regexTest !== RegExp.prototype.test ||
          _strReplace !== String.prototype.replace ||
          _strTrim !== String.prototype.trim ||
          _strSplit !== String.prototype.split ||
          _strIncludes !== String.prototype.includes ||
          _p1 !== String.prototype.startsWith ||
          _strEndsWith !== String.prototype.endsWith ||
          _pv !== String.prototype.toLowerCase ||
          _pz !== String.prototype.toUpperCase ||
          _rawDateNow !== Date.now ||
          _p11 !== String.prototype.charCodeAt ||
          _strCharAt !== String.prototype.charAt ||
          _strSlice !== String.prototype.slice ||
          _p7 !== String.prototype.indexOf ||
          _p8 !== Object.defineProperty ||
          _objCreate !== Object.create ||
          _objFreeze !== Object.freeze ||
          _isFrozen !== Object.isFrozen ||
          _pe !== Object.getOwnPropertyNames ||
          _p0 !== Object.getOwnPropertyDescriptor ||
          _hasOwn !== Object.prototype.hasOwnProperty ||
          _getProto !== Object.getPrototypeOf ||
          _jsonStringify !== JSON.stringify ||
          !_TextEncoder || typeof TextEncoder !== "function" || _TextEncoder !== TextEncoder || !_encode || !TextEncoder.prototype || _encode !== TextEncoder.prototype.encode ||
          !_Headers || typeof Headers !== "function" || _Headers !== Headers || !_hdrSet || !_hdrGet || !_hdrHas ||
          !_WeakMap || typeof WeakMap !== "function" || _WeakMap !== WeakMap || !_wmGet || !_wmSet || !WeakMap.prototype || _wmGet !== WeakMap.prototype.get || _wmSet !== WeakMap.prototype.set ||
          (_pa && typeof Symbol === "function" && Symbol.replace && _pa !== RegExp.prototype[Symbol.replace]) ||
          (_rawPerfNow && typeof Performance !== "undefined" && Performance.prototype && typeof Performance.prototype.now === "function" && _rawPerfNow !== Performance.prototype.now)
        ) {
          return false;
        }
      }
      // Entries: [fn, expectedName] copied into null-prototype tables (immune to Array.prototype index setters/getters!)
      const baseNative = skipSharedCore ? [
        [_Error, "Error"],
        [_p6, "Promise"],
        [_nativePromiseThen, "then"],
        [_isArray, "isArray"],
        [Array.isArray, "isArray"],
        [_MathMin, "min"],
        [Math.min, "min"],
        [_strLastIndexOf, "lastIndexOf"],
        [String.prototype.lastIndexOf, "lastIndexOf"],
        [_jsonParse, "parse"],
        [JSON.parse, "parse"],
      ] : [
        [_reflectApply, "apply"],
        [Reflect.apply, "apply"],
        [_Error, "Error"],
        [_String, "String"],
        [String, "String"],
        [_p6, "Promise"],
        [_nativePromiseThen, "then"],
        [_isArray, "isArray"],
        [Array.isArray, "isArray"],
        [_Uint8Array, "Uint8Array"],
        [Uint8Array, "Uint8Array"],
        [_Int32Array, "Int32Array"],
        [_MathRound, "round"],
        [Math.round, "round"],
        [_MathMin, "min"],
        [Math.min, "min"],
        [_MathMax, "max"],
        [Math.max, "max"],
        [_MathFloor, "floor"],
        [_MathClz32, "clz32"],
        [_fnCall, "call"],
        [Function.prototype.call, "call"],
        [_fnApply, "apply"],
        [Function.prototype.apply, "apply"],
        [_fnBind, "bind"],
        [Function.prototype.bind, "bind"],
        [_fnToString, "toString"],
        [Function.prototype.toString, "toString"],
        [_regexExec, "exec"],
        [RegExp.prototype.exec, "exec"],
        [_regexTest, "test"],
        [RegExp.prototype.test, "test"],
        [_strReplace, "replace"],
        [String.prototype.replace, "replace"],
        [_strTrim, "trim"],
        [String.prototype.trim, "trim"],
        [_strSplit, "split"],
        [String.prototype.split, "split"],
        [_strIncludes, "includes"],
        [String.prototype.includes, "includes"],
        [_p1, "startsWith"],
        [String.prototype.startsWith, "startsWith"],
        [_strEndsWith, "endsWith"],
        [String.prototype.endsWith, "endsWith"],
        [_pv, "toLowerCase"],
        [String.prototype.toLowerCase, "toLowerCase"],
        [_pz, "toUpperCase"],
        [String.prototype.toUpperCase, "toUpperCase"],
        [_rawDateNow, "now"],
        [Date.now, "now"],
        [_p11, "charCodeAt"],
        [String.prototype.charCodeAt, "charCodeAt"],
        [_strCharAt, "charAt"],
        [String.prototype.charAt, "charAt"],
        [_strSlice, "slice"],
        [String.prototype.slice, "slice"],
        [_p7, "indexOf"],
        [String.prototype.indexOf, "indexOf"],
        [_strLastIndexOf, "lastIndexOf"],
        [String.prototype.lastIndexOf, "lastIndexOf"],
        [_p8, "defineProperty"],
        [Object.defineProperty, "defineProperty"],
        [_objCreate, "create"],
        [Object.create, "create"],
        [_objFreeze, "freeze"],
        [Object.freeze, "freeze"],
        [_isFrozen, "isFrozen"],
        [Object.isFrozen, "isFrozen"],
        [_pe, "getOwnPropertyNames"],
        [Object.getOwnPropertyNames, "getOwnPropertyNames"],
        [_p0, "getOwnPropertyDescriptor"],
        [Object.getOwnPropertyDescriptor, "getOwnPropertyDescriptor"],
        [_hasOwn, "hasOwnProperty"],
        [Object.prototype.hasOwnProperty, "hasOwnProperty"],
        [_getProto, "getPrototypeOf"],
        [Object.getPrototypeOf, "getPrototypeOf"],
        [_jsonStringify, "stringify"],
        [JSON.stringify, "stringify"],
        [_jsonParse, "parse"],
        [JSON.parse, "parse"],
      ];
      const mnF = _objCreate(null);
      const mnN = _objCreate(null);
      const mnG = _objCreate(null);
      let mnLen = 0;
      const addNative = (fn, name, isGet = false) => {
        mnF[mnLen] = fn;
        mnN[mnLen] = name;
        mnG[mnLen] = Boolean(isGet);
        mnLen += 1;
      };
      for (let i = 0; i < baseNative.length; i++) {
        addNative(baseNative[i][0], baseNative[i][1], false);
      }
      if (!isZoneJsPromiseCtor()) addNative(Promise, "Promise");
      if (createElFn) addNative(createElFn, "createElement");
      if (appendFn) addNative(appendFn, "appendChild");
      if (_promiseSpeciesGet) {
        addNative(_promiseSpeciesGet, "[Symbol.species]", true);
        const liveSpGet = _symSpecies ? _p0(_p6, _symSpecies)?.get : null;
        addNative(liveSpGet, "[Symbol.species]", true);
      }
      if (_arrayIter) {
        addNative(_arrayIter, "values");
        if (_symIterator) {
          const aiDesc = _p0(_arrProto, _symIterator);
          if (!aiDesc || aiDesc.get || aiDesc.set) return false;
          addNative(aiDesc.value, "values");
        }
      }
      if (_arrayValues) {
        addNative(_arrayValues, "values");
        const avDesc = _p0(_arrProto, "values");
        if (!avDesc || avDesc.get || avDesc.set) return false;
        addNative(avDesc.value, "values");
      }
      if (_arrIterNext && _arrIterProto) {
        addNative(_arrIterNext, "next");
        const anDesc = _p0(_arrIterProto, "next");
        if (!anDesc || anDesc.get || anDesc.set) return false;
        addNative(anDesc.value, "next");
      }
      if (!skipSharedCore && _pa) {
        addNative(_pa, "[Symbol.replace]");
        if (_symReplace) addNative(_regExpProto[_symReplace], "[Symbol.replace]");
      }
      // Check load-time captured I/O & crypto/timing intrinsics (catches pre-load hooks while staying 0-FP on post-load RUM/APM wrappers!)
      if (_ResponseJson) addNative(_ResponseJson, "json");
      if (_respClone) addNative(_respClone, "clone");
      if (_respArrayBuffer) addNative(_respArrayBuffer, "arrayBuffer");
      if (_respStatusGet) addNative(_respStatusGet, "status", true);
      if (_respHeadersGet) addNative(_respHeadersGet, "headers", true);
      if (_respRedirectedGet) addNative(_respRedirectedGet, "redirected", true);
      if (_respUrlGet) addNative(_respUrlGet, "url", true);
      if (_respTypeGet) addNative(_respTypeGet, "type", true);
      // Gate pre-load fetch/XHR native-code checks on REQUIRE_GUARD_INTEGRITY so balanced/requireGuardIntegrity:false
      // tolerates pre-loaded Sentry/Datadog RUM while keeping Promise, SubtleCrypto, crypto, JSON & core JS intrinsics strict!
      if (REQUIRE_GUARD_INTEGRITY) {
        if (_rawFetch) addNative(_rawFetch, "fetch");
        if (OrigXHR) addNative(OrigXHR, "XMLHttpRequest");
        if (origOpen) addNative(origOpen, "open");
        if (origSend) addNative(origSend, "send");
        if (origSetHdr) addNative(origSetHdr, "setRequestHeader");
        if (fWin && typeof fWin.setTimeout === "function" && isNativeNamed(fWin.setTimeout, "setTimeout", fToStr, fExec, fApply)) {
          if (!_setTimeout) return false;
          addNative(_setTimeout, "setTimeout");
        }
        if (fWin && typeof fWin.clearTimeout === "function" && isNativeNamed(fWin.clearTimeout, "clearTimeout", fToStr, fExec, fApply)) {
          if (!_clearTimeout) return false;
          addNative(_clearTimeout, "clearTimeout");
        }
        if (
          fWin && fWin.EventTarget && fWin.EventTarget.prototype &&
          typeof fWin.EventTarget.prototype.addEventListener === "function" &&
          isNativeNamed(fWin.EventTarget.prototype.addEventListener, "addEventListener", fToStr, fExec, fApply)
        ) {
          if (!_addEventListener) return false;
          addNative(_addEventListener, "addEventListener");
        }
      }
      if (_getRandomValues) addNative(_getRandomValues, "getRandomValues");
      if (_pf) addNative(_pf, "getEntriesByType");
      if (!skipSharedCore && _rawPerfNow) {
        addNative(_rawPerfNow, "now");
        if (typeof performance !== "undefined" && typeof performance.now === "function") addNative(performance.now, "now");
        if (typeof Performance !== "undefined" && Performance.prototype && typeof Performance.prototype.now === "function") addNative(Performance.prototype.now, "now");
      }
      if (_xhrReadyStateGet) addNative(_xhrReadyStateGet, "readyState", true);
      if (_xhrStatusGet) addNative(_xhrStatusGet, "status", true);
      if (_xhrResponseUrlGet) addNative(_xhrResponseUrlGet, "responseURL", true);
      if (_xhrGetRespHdr) addNative(_xhrGetRespHdr, "getResponseHeader");
      if (!_TextEncoder || typeof TextEncoder !== "function" || !_encode || !_TextEncoderProto) return false;
      if (!skipSharedCore) {
        addNative(_TextEncoder, "TextEncoder");
        addNative(TextEncoder, "TextEncoder");
        addNative(_encode, "encode");
        addNative(_TextEncoderProto.encode, "encode");
      }
      // Unconditionally verify Headers & WeakMap intrinsics (never silently skip prototype-stripped wrappers!)
      if (!_Headers || typeof Headers !== "function" || !_hdrSet || !_hdrGet || !_hdrHas) return false;
      addNative(_Headers, "Headers");
      addNative(Headers, "Headers");
      addNative(_hdrSet, "set");
      addNative(_hdrGet, "get");
      addNative(_hdrHas, "has");
      if (!_WeakMap || typeof WeakMap !== "function" || !_wmGet || !_wmSet || !_wmProto) return false;
      if (!skipSharedCore) {
        addNative(_WeakMap, "WeakMap");
        addNative(WeakMap, "WeakMap");
        addNative(_wmGet, "get");
        addNative(_wmProto.get, "get");
        addNative(_wmSet, "set");
        addNative(_wmProto.set, "set");
      }
      if (_pk) {
        if (typeof MutationObserver !== "function" || !_moObserve || !_moTakeRecords || !_moDisconnect) return false;
        addNative(_pk, "MutationObserver");
        if (!isZoneJsMutationObserverCtor()) addNative(MutationObserver, "MutationObserver");
        addNative(_moObserve, "observe");
        addNative(_moTakeRecords, "takeRecords");
        addNative(_moDisconnect, "disconnect");
      }
      if (_MutationRecord) {
        if (!_mrTypeGet || !_mrAddedGet || !_mrTargetGet || !_mrAttrGet) return false;
        addNative(_mrTypeGet, "type", true);
        addNative(_mrAddedGet, "addedNodes", true);
        addNative(_mrTargetGet, "target", true);
        addNative(_mrAttrGet, "attributeName", true);
      }
      if (_p9) {
        if (typeof PerformanceObserver !== "function" || PerformanceObserver !== _p9 || !_poObserve || !_poTakeRecords || !_poDisconnect) return false;
        addNative(_p9, "PerformanceObserver");
        addNative(PerformanceObserver, "PerformanceObserver");
        addNative(_poObserve, "observe");
        addNative(_poTakeRecords, "takeRecords");
        addNative(_poDisconnect, "disconnect");
        if (_poListGetEntries) addNative(_poListGetEntries, "getEntries");
      }
      if (_p2) {
        if (typeof PerformanceResourceTiming !== "function" || PerformanceResourceTiming !== _p2) return false;
        addNative(_p2, "PerformanceResourceTiming");
      }
      if (_Event) {
        if (typeof Event !== "function" || Event !== _Event) return false;
        addNative(_Event, "Event");
        if (_isTrustedGet) addNative(_isTrustedGet, "isTrusted", true);
      }
      if (!cwGet) return false;
      addNative(cwGet, "contentWindow", true);
      if (_docElGet) addNative(_docElGet, "documentElement", true);
      if (_Element && _Element.prototype && !_elGetAttr) return false;
      if (_elGetAttr) addNative(_elGetAttr, "getAttribute");
      if (_elAttachShadow) addNative(_elAttachShadow, "attachShadow");
      addNative(_URL, "URL");
      addNative(URL, "URL");
      if (_urlOriginGet) addNative(_urlOriginGet, "origin", true);
      if (_urlPathnameGet) addNative(_urlPathnameGet, "pathname", true);
      if (_callSiteCaptureTampered) return false;
      let fWinHasV8CallSites = _p4;
      if (!fWinHasV8CallSites && fWin && fWin.Error && fWin.Error.prototype && !_p0(fWin.Error.prototype, "stack")) {
        try {
          const prevFPst = fWin.Error.prepareStackTrace;
          fWin.Error.prepareStackTrace = _capSites;
          const fSites = new fWin.Error().stack;
          fWin.Error.prepareStackTrace = prevFPst;
          if (_isArray(fSites) && fSites.length > 0 && fSites[0] && typeof fSites[0].getFileName === "function" && typeof fSites[0].isEval === "function") {
            fWinHasV8CallSites = true;
          }
        } catch {}
      }
      if (fWinHasV8CallSites && (!_callSiteProto || !_csGetFileName || !_csIsEval)) return false;
      if (_callSiteProto) {
        if (_csGetFileName) addNative(_csGetFileName, "getFileName");
        if (_csGetSrcUrl) addNative(_csGetSrcUrl, "getScriptNameOrSourceURL");
        if (_csIsEval) addNative(_csIsEval, "isEval");
        if (_csIsNative) addNative(_csIsNative, "isNative");
        if (_csIsPromiseAll) addNative(_csIsPromiseAll, "isPromiseAll");
        if (_csGetFnName) addNative(_csGetFnName, "getFunctionName");
        if (_csGetLineNumber) addNative(_csGetLineNumber, "getLineNumber");
        if (_csToString) addNative(_csToString, "toString");
      }
      let checkInstStackGet = null;
      if (fWin && fWin.Error && fWin.Error.prototype) {
        const freshErrProtoHasStack = Boolean(_p0(fWin.Error.prototype, "stack"));
        if (freshErrProtoHasStack) {
          // Gecko/WebKit: Error.prototype MUST have native named 'stack' getter (catches pre-load delete Error.prototype.stack & .bind(null)!)
          const curProtoGet = _p0(_Error.prototype, "stack")?.get;
          if (!_pg || curProtoGet !== _pg) return false;
          addNative(_pg, "stack", true);
        } else {
          // V8: Error.prototype has NO own 'stack' accessor natively (catches pre-load/post-load Object.defineProperty(Error.prototype, 'stack', ...))
          if (_pg || _p0(_Error.prototype, "stack")) return false;
          const freshInstHasStack = Boolean(_p0(new fWin.Error(), "stack")?.get);
          if (freshInstHasStack) {
            const curInstGet = _p0(new _Error(), "stack")?.get;
            if (!_errInstStackGet || curInstGet !== _errInstStackGet) return false;
            checkInstStackGet = _errInstStackGet;
          }
        }
      } else if (_errStackGet) {
        if (_pg) {
          const curProtoGet = _p0(_Error.prototype, "stack")?.get;
          if (curProtoGet !== _pg) return false;
          addNative(_pg, "stack", true);
        } else {
          const curInstGet = _p0(new _Error(), "stack")?.get;
          if (curInstGet !== _errInstStackGet) return false;
          checkInstStackGet = _errInstStackGet;
        }
      }
      if (checkInstStackGet && (typeof checkInstStackGet !== "function" || fApply(fExec, _ERR_INST_STACK_GET_RE, [fApply(fToStr, checkInstStackGet, [])]) === null)) {
        return false;
      }
      for (let i = 0; i < mnLen; i++) {
        if (!isNativeNamed(mnF[i], mnN[i], fToStr, fExec, fApply, mnG[i])) {
          return false;
        }
      }
      return true;
    }

    function openVerifiedFreshRealm() {
      const base = openBaseFreshRealm();
      if (!base.ok) return base;
      try {
        if (!verifyAllIntrinsicsWithRealm(base.fToStr, base.fExec, base.createElFn, base.appendFn, base.cwGet, base.win)) {
          return { ok: false, frame: base.frame, host: base.host, win: base.win, fToStr: base.fToStr, fExec: base.fExec, cleanup: base.cleanup };
        }
        return base;
      } catch {
        return { ok: false, frame: base.frame, host: base.host, win: null, fToStr: null, fExec: null, cleanup: base.cleanup };
      }
    }

    let lastIframeConsoleProbeTs = -1;
    let lastIframeConsoleRes = { tripped: false, ok: false };
    function probeCdpWithNativeConsole(bypassIframeThrottle = false) {
      const runCdpProbes = (dbgFn, dbgCtx) => {
        let tripped = false;
        const e = new _Error();
        _defGet(e, "stack", () => { tripped = true; return ""; });
        _ra(dbgFn, dbgCtx, [e]);
        if (!tripped) {
          const pDesc = _p0(_Error, "prepareStackTrace");
          if (pDesc && !pDesc.configurable && (!pDesc.writable || pDesc.get || pDesc.set)) {
            return { tripped: true, ok: false };
          }
          if (!pDesc || (!pDesc.get && !pDesc.set && pDesc.writable)) {
            const prev = pDesc ? _Error.prepareStackTrace : undefined;
            try {
              const e2 = new _Error("p");
              _Error.prepareStackTrace = () => { tripped = true; return ""; };
              _ra(dbgFn, dbgCtx, [e2]);
            } finally {
              try { if (pDesc) _Error.prepareStackTrace = prev; else delete _Error.prepareStackTrace; } catch {}
            }
          }
        }
        return { tripped, ok: true };
      };
      if (_consoleDebug) {
        try {
          return runCdpProbes(_consoleDebug, console);
        } catch {
          return { tripped: false, ok: false };
        }
      }
      // Check throttle cache BEFORE allocating Error() (zero wasted allocations when Sentry wraps console.debug!)
      const now = monoNow();
      const iframeThrottleMs = ALLOW_DEVTOOLS ? 30_000 : 2_500;
      if (!bypassIframeThrottle && lastIframeConsoleRes.ok && lastIframeConsoleProbeTs >= 0 && (now - lastIframeConsoleProbeTs) < iframeThrottleMs) {
        return lastIframeConsoleRes;
      }
      // Minimal 6-intrinsic iframe verification for periodic RUM-wrapped console.debug probes!
      const realm = openBaseFreshRealm();
      try {
        if (realm.ok && realm.win && realm.win.console && typeof realm.win.console.debug === "function") {
          const fDbg = realm.win.console.debug;
          if (fDbg.name === "debug" && isNativeNamed(fDbg, "debug", realm.fToStr, realm.fExec)) {
            const res = runCdpProbes(fDbg, realm.win.console);
            lastIframeConsoleProbeTs = now;
            lastIframeConsoleRes = res;
            return lastIframeConsoleRes;
          }
        }
      } catch {
      } finally {
        if (realm && realm.cleanup) realm.cleanup();
      }
      return { tripped: false, ok: false };
    }

    function hasAutomationGlobals(fullScan) {
      for (let i = 0; i < _FAST_AUTOMATION_KEYS.length; i++) {
        const k = _FAST_AUTOMATION_KEYS[i];
        if (k in window) return true;
        if (typeof document !== "undefined" && document && (k in document)) return true;
      }
      if (!fullScan) return false;
      const keys = _pe(window);
      for (let i = 0; i < keys.length; i++) {
        if (rxTest(_SUS_AUTOMATION_RE, keys[i])) return true;
      }
      if (typeof document !== "undefined" && document) {
        const dKeys = _pe(document);
        for (let i = 0; i < dKeys.length; i++) {
          if (rxTest(_SUS_AUTOMATION_RE, dKeys[i])) return true;
        }
      }
      return false;
    }

    function detectCdpActive(opts = false) {
      const isObj = opts && typeof opts === "object";
      const skipCache = isObj ? Boolean(opts.skipCache) : Boolean(opts);
      const allowFullScan = isObj ? Boolean(opts.allowFullScan) : Boolean(opts);
      const bypassIframeThrottle = isObj ? !Boolean(opts.respectIframeThrottle) : Boolean(opts);
      const now = monoNow();
      const ttl = cachedCdp.active || ALLOW_DEVTOOLS ? 15_000 : 2_000;
      if (!skipCache && cachedCdp.ts >= 0 && now >= cachedCdp.ts && (now - cachedCdp.ts) < ttl) return cachedCdp.active;
      let active = false;
      try {
        const probe = probeCdpWithNativeConsole(bypassIframeThrottle);
        // If console.debug / Error.stack defineProperty failed even in a clean iframe realm, fail closed when !ALLOW_DEVTOOLS || BLOCK_CONSOLE_EVAL!
        if (probe.tripped || (!probe.ok && (!ALLOW_DEVTOOLS || BLOCK_CONSOLE_EVAL))) active = true;
      } catch {
        if (!ALLOW_DEVTOOLS || BLOCK_CONSOLE_EVAL) active = true;
      }
      if (!active) {
        try {
          if (Boolean(navigator && navigator.webdriver)) active = true;
        } catch {}
      }
      if (!active) {
        try {
          const needFull = allowFullScan || lastFullScanTs < 0 || (now - lastFullScanTs) >= 30_000;
          if (needFull) lastFullScanTs = now;
          if (hasAutomationGlobals(needFull)) active = true;
        } catch {}
      }
      if (active) cdpEverDetected = true;
      cachedCdp = { ts: now, active };
      return active;
    }

    function _q7() {
      if (ALLOW_DEVTOOLS && !BLOCK_CONSOLE_EVAL && !COLLECT_CE_TELEMETRY) return 0;
      try {
        // Lazily discover <script> tags & inline scripts parsed up to this point before DOMContentLoaded/complete (100ms throttled; locks once readyState !== "loading"!)
        if (_needScriptUrlTracking && !domLoadedSeeded) {
          seedInitialScriptOrigins();
        }
        // Synchronously drain pending post-load inline <script>/attribute mutation records before evaluating stack provenance!
        drainInlineMutations();
        const strictCdpMode = BLOCK_CDP_ACTIVE && !ALLOW_DEVTOOLS;
        // Coalesce native main-realm CDP probes over 250ms & honor ALLOW_DEVTOOLS 15s TTL (zero Promise.all burst spam!)
        const needFreshCdp =
          (!ALLOW_DEVTOOLS || BLOCK_CONSOLE_EVAL) &&
          Boolean(_consoleDebug) &&
          !cachedCdp.active &&
          !(strictCdpMode && cdpEverDetected) &&
          (cachedCdp.ts < 0 || (monoNow() - cachedCdp.ts) >= 250);
        let cdpNow = (ALLOW_DEVTOOLS && !BLOCK_CONSOLE_EVAL)
          ? cachedCdp.active
          : (needFreshCdp
              ? detectCdpActive({ skipCache: true, allowFullScan: false, respectIframeThrottle: true })
              : detectCdpActive(false));
        const cdpFlaggedInitial = cdpNow || (strictCdpMode && cdpEverDetected);
        // Check Error.prototype.stack (Gecko/WebKit) OR V8 instance Error.stack getter, AND detect locked/inherited/accessor Error.prepareStackTrace & Error.stackTraceLimit!
        const pstDesc = _p0(_Error, "prepareStackTrace");
        const pstInherited = !pstDesc && ("prepareStackTrace" in _Error);
        const pstLocked = Boolean(
          pstInherited ||
          (pstDesc && !pstDesc.configurable && (!pstDesc.writable || pstDesc.get || pstDesc.set))
        );
        const stlDesc = _p0(_Error, "stackTraceLimit");
        const stlInherited = _hasInitialStackTraceLimit && !stlDesc && ("stackTraceLimit" in _Error);
        const stlIsAccessor = Boolean(stlDesc && (stlDesc.get || stlDesc.set));
        const stlVal = typeof _Error.stackTraceLimit === "number" ? _Error.stackTraceLimit : NaN;
        const stlLockedLow = Boolean(
          stlInherited ||
          (stlDesc && !stlDesc.configurable && (stlIsAccessor || (!stlDesc.writable && !(stlVal >= 64))))
        );
        const errStackTampered = Boolean(
          (_pg && _p0(_Error.prototype, "stack")?.get !== _pg) ||
          (!_pg && _p0(_Error.prototype, "stack")) ||
          pstLocked ||
          stlLockedLow ||
          stlIsAccessor
        );
        const stlInvalid = (stlVal !== Infinity && !Number.isFinite(stlVal)) || !(stlVal >= 4);
        const stackTampered =
          errStackTampered ||
          (_hasInitialStackTraceLimit && stlInvalid) ||
          (stlDesc && stlInvalid);
        if (stackTampered && !cdpNow) {
          cdpNow = detectCdpActive({ skipCache: true, allowFullScan: false, respectIframeThrottle: false });
        }
        if (stackTampered && (cdpNow || cdpEverDetected || errStackTampered)) return 1;
        // On V8, use structured CallSite.prototype.getFileName()/isEval() via temporary Error.prepareStackTrace so //# sourceURL=<verified_url>
        // CANNOT spoof Console / Runtime.evaluate / eval() provenance; fall back to formatted stack parsing on Gecko/WebKit!
        const useV8CallSites = Boolean(_p4 && _callSiteProto && _csGetFileName && _csIsEval && !pstLocked);
        let rawStack = "";
        let rawSites = null;
        let instStackBad = false;
        let clearedByDefProp = false;
        let clearedByAssign = false;
        let savedPst;
        const hadOwnPst = Boolean(pstDesc);
        let raisedStlDefProp = false;
        let raisedStlAssign = false;
        let savedStl;
        try {
          if (useV8CallSites) {
            if (!pstDesc || (pstDesc.writable && !pstDesc.get && !pstDesc.set)) {
              savedPst = _Error.prepareStackTrace;
              _Error.prepareStackTrace = _capSites;
              clearedByAssign = true;
            } else if (pstDesc.configurable) {
              _defData(_Error, "prepareStackTrace", _capSites, true, true);
              clearedByDefProp = true;
            }
          } else if (pstDesc && !pstLocked) {
            if (pstDesc.writable && !pstDesc.get && !pstDesc.set) {
              savedPst = _Error.prepareStackTrace;
              _Error.prepareStackTrace = undefined;
              clearedByAssign = true;
            } else if (pstDesc.configurable) {
              _defData(_Error, "prepareStackTrace", undefined, true, true);
              clearedByDefProp = true;
            }
          }
          if (_hasInitialStackTraceLimit && (!(stlVal >= 64) || stlIsAccessor)) {
            if (!stlDesc || (stlDesc.writable && !stlIsAccessor)) {
              savedStl = _Error.stackTraceLimit;
              _Error.stackTraceLimit = 64;
              raisedStlAssign = true;
            } else if (stlDesc.configurable) {
              _defData(_Error, "stackTraceLimit", 64, true, true);
              raisedStlDefProp = true;
            }
          }
          const errObj = new _Error();
          // Pin own name/message ONLY on formatted-string stacks (V8 CallSite prepareStackTrace never reads errObj.name/message!)
          if (!useV8CallSites) {
            _defData(errObj, "name", "Error", true, true);
            _defData(errObj, "message", "", true, true);
          }
          if (_errInstStackGet) {
            const instGet = _p0(errObj, "stack")?.get;
            if (instGet !== _errInstStackGet) instStackBad = true;
          }
          const stVal = _errStackGet ? _ra(_errStackGet, errObj, []) : errObj.stack;
          if (useV8CallSites) rawSites = stVal;
          else rawStack = stVal;
        } finally {
          if (raisedStlAssign) {
            try { _Error.stackTraceLimit = savedStl; } catch {}
          } else if (raisedStlDefProp) {
            try { _p8(_Error, "stackTraceLimit", _copyNullDesc(stlDesc)); } catch {}
          }
          if (clearedByAssign) {
            // Assign undefined instead of delete to keep Error out of V8 dictionary mode on hot API paths!
            try { _Error.prepareStackTrace = hadOwnPst ? savedPst : undefined; } catch {}
          } else if (clearedByDefProp) {
            try { _p8(_Error, "prepareStackTrace", _copyNullDesc(pstDesc)); } catch {}
          }
        }
        if (instStackBad) return 1;
        const guardMarker = BASE + "/guard.js";
        const curOrigin = window.location && window.location.origin ? window.location.origin : "";
        const guardExactUrl = curOrigin ? (curOrigin + guardMarker) : "";
        // Gate standalone webpack:// exemptions strictly on ALLOW_DEVTOOLS && !BLOCK_CONSOLE_EVAL so
        // //# sourceURL=webpack:// can NEVER bypass blockConsoleEval:true (real app-parented Webpack eval still passes via parent http(s) script!).
        const allowWebpackDev = ALLOW_DEVTOOLS && !BLOCK_CONSOLE_EVAL;
        let hasAnyAnon = false;
        let hasEval = false;
        let hasWebpackDev = false;
        let hasDisallowedWebpack = false;
        let bottomIsBareTop = false;
        let hasVerifiedAppUrl = false;
        let hasVerifiedNonDocScript = false;
        let _pl = false;
        let allEvalLinesAppParented = true;
        let _pu = false;
        const liveDocUrlForStack = getCurrentSameOriginDocUrl();
        const liveDocHrefRaw = _String((typeof document !== "undefined" && document.location && document.location.href) || (window.location && window.location.href) || "");
        const liveDocHashIdx = _ra(_p7, liveDocHrefRaw, ["#"]);
        const liveDocHashlessForStack = liveDocHashIdx >= 0 ? _ra(_strSlice, liveDocHrefRaw, [0, liveDocHashIdx]) : liveDocHrefRaw;
        const isNonDocVerifiedScript = (rawUrl, cleanUrl) => {
          if ((!INITIAL_DOC_URL || cleanUrl !== INITIAL_DOC_URL) && (!liveDocUrlForStack || cleanUrl !== liveDocUrlForStack)) {
            return true;
          }
          const hi = _ra(_p7, rawUrl, ["#"]);
          const exactUrl = hi >= 0 ? _ra(_strSlice, rawUrl, [0, hi]) : rawUrl;
          // Keep verified script provenance independent of pushState live document URL collisions:
          // exactScriptUrls only tracks verified script URLs (<script src> / RT initiatorType==="script"),
          // never plain document navigations, while INITIAL_DOC_HASHLESS_HREF stays reserved for initial HTML.
          if (!exactUrl || exactUrl === INITIAL_DOC_HASHLESS_HREF) {
            return false;
          }
          if (_ra(_hasOwn, exactScriptUrls, [exactUrl])) return true;
          syncExactScriptUrlsFromRt();
          return Boolean(_ra(_hasOwn, exactScriptUrls, [exactUrl]));
        };

        if (useV8CallSites) {
          // Direct structured V8 CallSite evaluation: zero fake-string round-tripping, lazy toString/getFunctionName,
          // null-prototype indexed containers (immune to Array.prototype/Object.prototype setters!), and NEVER trusts spoofable getEvalOrigin()!
          if (!_isArray(rawSites)) return 1;
          const callerSites = _objCreate(null);
          let cLen = 0;
          let seenTop = 0;
          let sawInternalTop = false;
          let inLeadingGuard = true;
          for (let i = 0; i < rawSites.length; i++) {
            if (!_ra(_hasOwn, rawSites, [i])) return 1;
            const s = rawSites[i];
            if (!s || typeof s !== "object" || _getProto(s) !== _callSiteProto) return 1;
            const file = _ra(_csGetFileName, s, []);
            let isGuardFrame = false;
            if (inLeadingGuard && seenTop < 2) {
              if (typeof file === "string" && file.length > 0) {
                const cleanTop = _p3(file);
                if ((guardExactUrl && cleanTop === guardExactUrl) || (!guardExactUrl && _ra(_strIncludes, cleanTop, [guardMarker]))) {
                  isGuardFrame = true;
                }
              }
              if (!isGuardFrame) {
                const topFn = _csGetFnName ? _ra(_csGetFnName, s, []) : null;
                if (topFn === "_q7" || topFn === proxySnareFetch.name || topFn === proxySnareXhrSend.name) {
                  isGuardFrame = true;
                }
              }
            }
            seenTop += 1;
            if (isGuardFrame) {
              sawInternalTop = true;
              continue;
            }
            inLeadingGuard = false;
            const isEv = Boolean(_ra(_csIsEval, s, []));
            const isNat = Boolean(_csIsNative && _ra(_csIsNative, s, []));
            const isPa = Boolean(_csIsPromiseAll && _ra(_csIsPromiseAll, s, []));
            const rec = _objCreate(null);
            rec.s = s;
            rec.file = file;
            rec.isEv = isEv;
            rec.isNat = isNat;
            rec.isPa = isPa;
            rec.isWp = false;
            rec.isExt = false;
            rec.isV8AsyncComb = false;
            rec.isV8Builtin = false;
            rec.isAnon = false;
            callerSites[cLen++] = rec;
          }
          if (!sawInternalTop && (cdpNow || cdpEverDetected || !ALLOW_DEVTOOLS || BLOCK_CONSOLE_EVAL)) return 1;
          if (cLen === 0) {
            // Fail closed on zero-caller-frame console callbacks (e.g. Promise.resolve(url).then(fetch), setTimeout(fetch, ...))!
            if (BLOCK_CONSOLE_EVAL) return 1;
            if (!cdpNow) cdpNow = detectCdpActive({ skipCache: true, allowFullScan: false, respectIframeThrottle: false });
            return (cdpNow || cdpEverDetected || stackTampered) ? 1 : 0;
          }
          let prevCleanFile = "";
          for (let i = 0; i < cLen; i++) {
            const rec = callerSites[i];
            const f = rec.file;
            if (!rec.isEv && !rec.isNat && !rec.isPa && typeof f === "string" && f.length > 0 && f === prevCleanFile) {
              continue;
            }
            if (typeof f === "string" && f.length > 0) {
              if (rxTest(_EXPLICIT_EVAL_RE, f)) return 1;
            }
            if (rec.isEv) {
              hasEval = true;
              const su = _csGetSrcUrl ? _ra(_csGetSrcUrl, rec.s, []) : null;
              if (typeof su === "string" && su.length > 0) {
                if (rxTest(_EXPLICIT_EVAL_RE, su)) return 1;
                if (rxTest(_WEBPACK_DEV_RE, su) && allowWebpackDev) {
                  rec.isWp = true;
                  hasWebpackDev = true;
                }
              }
            } else if (rec.isPa) {
              rec.isV8AsyncComb = true;
            } else if (rec.isNat) {
              // Native C++ host frame
            } else if (typeof f === "string" && f.length > 0) {
              if (rxTest(_WEBPACK_DEV_RE, f)) {
                if (allowWebpackDev) { rec.isWp = true; hasWebpackDev = true; }
                else hasDisallowedWebpack = true;
              } else if (rxTest(_EXT_SCHEME_RE, f)) {
                rec.isExt = true;
              } else if (f === "<anonymous>" || f === "evalmachine.<anonymous>" || rxTest(_ANON_FRAME_RE, f)) {
                rec.isAnon = true;
                hasAnyAnon = true;
              } else if (
                !rec.isEv &&
                _isGuardFileUrl(_p3(f)) &&
                _isGuardStackWrapper(
                  _csGetFnName ? _ra(_csGetFnName, rec.s, []) : null,
                  _pc.length > 0 && _pr > 0
                )
              ) {
                rec.isNat = true;
              } else {
                prevCleanFile = f;
              }
            } else {
              // Empty/null/undefined file on non-eval frame: NEVER classify as webpack (Console/Runtime.evaluate only!).
              const su = _csGetSrcUrl ? _ra(_csGetSrcUrl, rec.s, []) : null;
              if (typeof su === "string" && su.length > 0) {
                if (rxTest(_EXPLICIT_EVAL_RE, su)) return 1;
                if (rxTest(_WEBPACK_DEV_RE, su) && !allowWebpackDev) hasDisallowedWebpack = true;
                rec.isAnon = true;
                hasAnyAnon = true;
              } else if (f === null && su === null && _csToString) {
                const sStr = "at " + _String(_ra(_csToString, rec.s, []));
                const lnNum = _csGetLineNumber ? _ra(_csGetLineNumber, rec.s, []) : null;
                if (rxTest(_V8_ASYNC_PROMISE_COMB_RE, sStr)) {
                  rec.isV8AsyncComb = true;
                } else if (i < cLen - 1 && lnNum === null && rxTest(_V8_NATIVE_BUILTIN_FRAME_RE, sStr)) {
                  rec.isV8Builtin = true;
                } else {
                  rec.isAnon = true;
                  hasAnyAnon = true;
                }
              } else {
                rec.isAnon = true;
                hasAnyAnon = true;
              }
            }
          }
          if (!cdpFlaggedInitial && !hasAnyAnon && !hasEval && ALLOW_DEVTOOLS && !BLOCK_CONSOLE_EVAL) return 0;

          const isBareTopSite = (rec) => {
            if (rec.isEv || rec.isNat || rec.isExt || rec.isV8AsyncComb || rec.isV8Builtin || rec.isAnon) return false;
            const hasUrlFile = (typeof rec.file === "string" && rxTest(_HTTP_URL_PREFIX_RE, rec.file)) || rec.isWp;
            if (!hasUrlFile) return false;
            const fnName = _csGetFnName ? _ra(_csGetFnName, rec.s, []) : null;
            return !fnName;
          };
          bottomIsBareTop = isBareTopSite(callerSites[cLen - 1]);
          _pl = hasDisallowedWebpack;
          let lastVerifiedNonEvalIdx = -1;
          let maxEvalIdx = -1;
          let maxV8NativeAnonIdx = -1;
          let maxExtIdx = -1;
          let lastVerifiedClean = "";
          const allowRedirectHeuristic = !cdpFlaggedInitial;
          const _pi = !cdpFlaggedInitial || !strictCdpMode;
          const crossOriginPolicy = !cdpFlaggedInitial
            ? 2
            : (!strictCdpMode && !hasAnyAnon && !hasEval ? 1 : 0);
          for (let i = 0; i < cLen; i++) {
            const rec = callerSites[i];
            if (rec.isWp || rec.isNat || rec.isV8AsyncComb) continue;
            if (rec.isEv) {
              maxEvalIdx = i;
              continue;
            }
            if (rec.isExt) {
              maxExtIdx = i;
              continue;
            }
            if (rec.isV8Builtin) {
              maxV8NativeAnonIdx = i;
              continue;
            }
            if (rec.isAnon) {
              _pu = true;
              continue;
            }
            const f = rec.file;
            if (typeof f === "string" && rxTest(_HTTP_URL_PREFIX_RE, f)) {
              const cleanPart = _p3(f);
              const isVer =
                (lastVerifiedClean && cleanPart === lastVerifiedClean) ||
                isKnownPageScriptUrl(f, allowRedirectHeuristic, _pi, crossOriginPolicy, cleanPart, true);
              if (isVer) {
                lastVerifiedClean = cleanPart;
                hasVerifiedAppUrl = true;
                lastVerifiedNonEvalIdx = i;
                if (isNonDocVerifiedScript(f, cleanPart)) {
                  hasVerifiedNonDocScript = true;
                }
              } else {
                _pl = true;
              }
            } else {
              _pl = true;
            }
          }
          // Every V8 isEval() frame MUST have a real non-eval verified app frame strictly below it on the call stack!
          // (Defeats nested eval(//# sourceURL=...) -> new Function() -> Promise.then/setTimeout AND stays 0-FP on Alpine/Vue new Function with //# sourceURL=!)
          if (maxEvalIdx >= 0 && maxEvalIdx >= lastVerifiedNonEvalIdx) {
            allEvalLinesAppParented = false;
            _pu = true;
          }
          // V8 native built-in intermediate frames (Array.map/forEach/reduce, new Promise) require a verified non-eval caller strictly below them!
          if (maxV8NativeAnonIdx >= 0 && maxV8NativeAnonIdx >= lastVerifiedNonEvalIdx) {
            _pu = true;
          }
          // Browser extension wrapper frames (chrome-extension:// etc.) are permitted ONLY when parented by a verified app frame strictly below them!
          if (maxExtIdx >= 0 && maxExtIdx >= lastVerifiedNonEvalIdx) {
            _pl = true;
          }
        } else {
          if (typeof rawStack !== "string" || !rawStack) {
            if (BLOCK_CONSOLE_EVAL) return 1;
            if (!cdpNow) cdpNow = detectCdpActive({ skipCache: true, allowFullScan: false, respectIframeThrottle: false });
            return (cdpNow || cdpEverDetected || stackTampered) ? 1 : 0;
          }
          const rawLines = splitByChar(rawStack, "\\n");
          if (_p4 && rawLines.length > 0 && _ra(_strTrim, rawLines[0], []) !== "Error") {
            return 1;
          }
          const callerLines = _objCreate(null);
          let cLen = 0;
          let seenNonError = 0;
          let sawInternalTop = false;
          let inLeadingGuard = true;
          for (let i = 0; i < rawLines.length; i++) {
            const ln = _ra(_strTrim, rawLines[i], []);
            if (!ln || ln === "Error" || _ra(_p1, ln, ["Error:"])) continue;
            let isGuardFrame = false;
            // Cap leading guard-frame stripping strictly at depth < 2 (_q7 + proxySnareFetch/proxySnareXhrSend)
            // so //# sourceURL=<origin>/__proxysnare/guard.js cannot strip caller frames!
            if (inLeadingGuard && seenNonError < 2) {
              const locTop = extractFrameLocation(ln);
              const locUrls = extractFrameUrls(locTop);
              for (let uIdx = 0; uIdx < locUrls.length; uIdx++) {
                const cleanTop = _p3(locUrls[uIdx]);
                if ((guardExactUrl && cleanTop === guardExactUrl) || (!guardExactUrl && _ra(_strIncludes, cleanTop, [guardMarker]))) {
                  isGuardFrame = true;
                  break;
                }
              }
              if (!isGuardFrame) {
                const _fnF = proxySnareFetch.name;
                const _fnX = proxySnareXhrSend.name;
                if (
                  (_p4 &&
                    (_ra(_p1, ln, ["at _q7 ("]) ||
                      _ra(_p1, ln, ["at " + _fnF + " ("]) ||
                      _ra(_p1, ln, ["at Window." + _fnF + " ("]) ||
                      _ra(_p1, ln, ["at " + _fnX + " ("]) ||
                      _ra(_p1, ln, ["at XMLHttpRequest." + _fnX + " ("]))) ||
                  (!_p4 &&
                    (_ra(_p1, ln, ["_q7@"]) ||
                      _ra(_p1, ln, [_fnF + "@"]) ||
                      _ra(_p1, ln, [_fnX + "@"])))
                ) {
                  isGuardFrame = true;
                }
              }
            }
            seenNonError += 1;
            if (isGuardFrame) {
              sawInternalTop = true;
              continue;
            }
            inLeadingGuard = false;
            callerLines[cLen++] = ln;
          }
          // If top frames lacked our own _q7/guardMarker frame completely, stack was forged!
          if (!sawInternalTop && (cdpNow || cdpEverDetected || !ALLOW_DEVTOOLS || BLOCK_CONSOLE_EVAL)) return 1;
          if (cLen === 0) {
            if (BLOCK_CONSOLE_EVAL) return 1;
            if (!cdpNow) cdpNow = detectCdpActive({ skipCache: true, allowFullScan: false, respectIframeThrottle: false });
            return (cdpNow || cdpEverDetected || stackTampered) ? 1 : 0;
          }
          // Pre-scan Safari/JSC eval markers so nested arrow/named helpers ("@", "foo@") strictly above "eval code@"/"anonymous@" stay 0-FP when app-parented!
          let deepestJscEvalMarkerIdx = -1;
          if (!_p4) {
            for (let i = cLen - 2; i >= 0; i--) {
              const lnM = callerLines[i];
              if (lnM === "anonymous@" || lnM === "eval code@") {
                deepestJscEvalMarkerIdx = i;
                break;
              }
            }
          }
          const callerLocs = _objCreate(null);
          const callerIsV8Builtin = _objCreate(null);
          const callerIsV8AsyncComb = _objCreate(null);
          const callerIsJscEval = _objCreate(null);
          const callerIsDisallowedWp = _objCreate(null);
          const callerIsExt = _objCreate(null);
          for (let i = 0; i < cLen; i++) {
            const ln = callerLines[i];
            const loc = extractFrameLocation(ln);
            callerLocs[i] = loc;
            if (rxTest(_EXPLICIT_EVAL_RE, loc)) return 1;
            const isV8AsyncComb = _p4 && rxTest(_V8_ASYNC_PROMISE_COMB_RE, ln);
            callerIsV8AsyncComb[i] = isV8AsyncComb;
            const isV8Builtin = _p4 && !isV8AsyncComb && loc === "<anonymous>" && i < cLen - 1 && rxTest(_V8_NATIVE_BUILTIN_FRAME_RE, ln);
            callerIsV8Builtin[i] = isV8Builtin;
            const isJscEval = !_p4 && i < cLen - 1 && (
              ln === "anonymous@" ||
              ln === "eval code@" ||
              (deepestJscEvalMarkerIdx >= 0 && i < deepestJscEvalMarkerIdx && !loc && _ra(_strEndsWith, ln, ["@"]))
            );
            callerIsJscEval[i] = isJscEval;
            if (!isV8Builtin && !isV8AsyncComb && !isJscEval && (!loc || rxTest(_ANON_FRAME_RE, loc))) hasAnyAnon = true;
            if (isJscEval || (_p4 && rxTest(_AT_EVAL_PREFIX_RE, ln)) || rxTest(_EVAL_FRAME_RE, loc)) hasEval = true;
            const isWpLoc = rxTest(_WEBPACK_DEV_RE, loc);
            if (isWpLoc && allowWebpackDev) hasWebpackDev = true;
            callerIsDisallowedWp[i] = isWpLoc && !allowWebpackDev;
            callerIsExt[i] = rxTest(_EXT_SCHEME_RE, loc);
          }
          if (!cdpFlaggedInitial && !hasAnyAnon && !hasEval && ALLOW_DEVTOOLS && !BLOCK_CONSOLE_EVAL) return 0;

          const bottomFrame = callerLines[cLen - 1];
          bottomIsBareTop = rxTest(_BARE_TOP_FRAME_RE, bottomFrame);
          _pl = false;
          let lastVerifiedIdx = -1;
          let maxV8NativeAnonIdx = -1;
          let maxJscEvalIdx = -1;
          let maxDisallowedWpIdx = -1;
          let maxExtIdx = -1;
          let lastVerifiedClean = "";
          const allowRedirectHeuristic = !cdpFlaggedInitial;
          const _pi = !cdpFlaggedInitial || !strictCdpMode;
          const crossOriginPolicy = !cdpFlaggedInitial
            ? 2
            : (!strictCdpMode && !hasAnyAnon && !hasEval ? 1 : 0);
          for (let i = 0; i < cLen; i++) {
            const ln = callerLines[i];
            const loc = callerLocs[i];
            const originLoc = unwrapEvalOrigin(loc);
            const isV8Builtin = callerIsV8Builtin[i];
            const isV8AsyncComb = callerIsV8AsyncComb[i];
            const isJscEval = callerIsJscEval[i];
            const isDisallowedWp = callerIsDisallowedWp[i];
            const isExtLn = callerIsExt[i];
            const isAnonLn = isV8Builtin || (hasAnyAnon && (!loc || rxTest(_ANON_FRAME_RE, loc)));
            const isWpLn = allowWebpackDev && rxTest(_WEBPACK_DEV_RE, originLoc);
            const isPrelimEvalLn = isJscEval || (hasEval && ((_p4 && rxTest(_AT_EVAL_PREFIX_RE, ln)) || rxTest(_EVAL_FRAME_RE, loc)));
            const isGuardDomFrameLn =
              _pc.length > 0 &&
              !isPrelimEvalLn &&
              !isAnonLn &&
              originLoc === loc &&
              _isGuardFileUrl(_p3(_stripLineCol(loc))) &&
              _isGuardStackWrapper(_extractFrameFnName(ln, loc), _pr > 0);
            const isNativeCodeLoc = originLoc === "[native code]" || isV8AsyncComb || isGuardDomFrameLn;
            const urls = isNativeCodeLoc || isJscEval || isExtLn ? null : extractFrameUrls(originLoc);
            let lineHasVerified = false;
            if (urls) {
              for (let j = 0; j < urls.length; j++) {
                const urlPart = urls[j];
                if (urlPart) {
                  const cleanPart = _p3(urlPart);
                  const isVer =
                    (lastVerifiedClean && cleanPart === lastVerifiedClean) ||
                    isKnownPageScriptUrl(urlPart, allowRedirectHeuristic, _pi, crossOriginPolicy, cleanPart);
                  if (isVer) {
                    lastVerifiedClean = cleanPart;
                    hasVerifiedAppUrl = true;
                    lineHasVerified = true;
                    lastVerifiedIdx = i;
                    if (isNonDocVerifiedScript(urlPart, cleanPart)) {
                      hasVerifiedNonDocScript = true;
                    }
                  }
                }
              }
            }
            const isAppParentedEvalLn = _p4 && lineHasVerified && originLoc !== loc && _ra(_p1, loc, ["eval at "]);
            const isEvalLn = isAppParentedEvalLn || isPrelimEvalLn;
            if (isEvalLn) hasEval = true;
            if (!lineHasVerified) {
              if (isJscEval) {
                maxJscEvalIdx = i;
              } else if (isExtLn) {
                maxExtIdx = i;
              } else if (isDisallowedWp) {
                // Allow app-parented Webpack eval/sourceURL frames strictly above a verified http(s) parent; block unparented Console webpack://!
                maxDisallowedWpIdx = i;
              } else {
                if (isEvalLn && !isWpLn) allEvalLinesAppParented = false;
                if (isAnonLn && !isWpLn) {
                  if (isV8Builtin) maxV8NativeAnonIdx = i;
                  else _pu = true;
                } else if (!isWpLn && !isNativeCodeLoc && originLoc) {
                  _pl = true;
                }
              }
            } else if (isAnonLn && !isEvalLn) {
              _pu = true;
            }
          }
          if (maxV8NativeAnonIdx >= 0 && maxV8NativeAnonIdx >= lastVerifiedIdx) {
            _pu = true;
          }
          if (maxJscEvalIdx >= 0 && maxJscEvalIdx >= lastVerifiedIdx) {
            allEvalLinesAppParented = false;
            _pu = true;
          }
          if (maxDisallowedWpIdx >= 0 && maxDisallowedWpIdx >= lastVerifiedIdx) {
            _pl = true;
          }
          if (maxExtIdx >= 0 && maxExtIdx >= lastVerifiedIdx) {
            _pl = true;
          }
        }

        const cdpFlagged = cdpNow || (strictCdpMode && cdpEverDetected);
        // Webpack 5 devtool:'eval'/'eval-source-map' & Vue/Alpine runtime compilers
        const appParentedEval = hasEval && (hasVerifiedAppUrl || hasWebpackDev) && allEvalLinesAppParented;
        const benignWebpackOnly = hasWebpackDev && !_pu && !_pl && (!hasEval || appParentedEval);
        // Catch //# sourceURL=<docUrl> or post-load dynamically injected inline <script>/handler spoofing (even on pages with initial inline scripts!)
        if ((cdpFlagged || BLOCK_CONSOLE_EVAL) && hasVerifiedAppUrl && !hasVerifiedNonDocScript && (!_q0 || _q1)) {
          return 1;
        }
        if (cdpFlagged) {
          // Only when CDP blocking is enforced (strictCdpMode) and page finished loading, flag bare top-level frames
          // (avoids 403-blocking legitimate SPA Promise.then/setTimeout/addEventListener arrow callbacks under strict+blockCdpActive:false!)
          if (strictCdpMode && typeof document !== "undefined" && document.readyState === "complete" && bottomIsBareTop) {
            return 1;
          }
          // With DevTools/CDP active, flag ANY unparented anonymous Console frame, non-app-parented eval, or unverified script/sourceURL frame!
          if (_pu || (hasEval && !appParentedEval) || _pl || (!hasVerifiedAppUrl && !benignWebpackOnly)) return 1;
          return 0;
        }
        // Even when !cdpFlagged (stealth CDP Runtime.evaluate without Runtime.enable, Firefox/Safari Console, or injected scripts),
        // enforce unparented anonymous, non-app-parented eval, and unverified frames unconditionally whenever BLOCK_CONSOLE_EVAL is enabled!
        if (BLOCK_CONSOLE_EVAL && (_pu || (hasEval && !appParentedEval) || _pl)) {
          return 1;
        }
        // When !cdpFlagged and ZERO verified app frames exist on the stack (including combinator-only Promise.all([p.then(fetch)]) and [native code]-only stacks!):
        // fail closed whenever BLOCK_CONSOLE_EVAL is enabled; otherwise re-probe CDP live!
        if (!hasVerifiedAppUrl && !benignWebpackOnly) {
          if (BLOCK_CONSOLE_EVAL) return 1;
          cdpNow = detectCdpActive({ skipCache: true, allowFullScan: false, respectIframeThrottle: false });
          return (cdpNow || cdpEverDetected) ? 1 : 0;
        }
        return 0;
      } catch {
        return 1;
      }
    }

    function buildRuntimeContextHeader(consoleEvalFlag, gestureAgeAtCall = null, reqMethod = "GET", interactionSnap = undefined, callMonoAtCall = null) {
      const upperM = _ra(_pz, _String(reqMethod || "GET"), []);
      // Skip periodic CDP polling/window scans/fallback iframes in balanced/monitor modes where server ignores cdp!
      let cdp = 0;
      if (!ALLOW_DEVTOOLS || BLOCK_CDP_ACTIVE) {
        const needFresh =
          !ALLOW_DEVTOOLS &&
          Boolean(_consoleDebug) &&
          !cachedCdp.active &&
          !cdpEverDetected &&
          (cachedCdp.ts < 0 || (monoNow() - cachedCdp.ts) >= 250);
        const cdpLive = detectCdpActive(
          needFresh
            ? { skipCache: true, allowFullScan: false, respectIframeThrottle: true }
            : false
        );
        // When !ALLOW_DEVTOOLS, active CDP is sticky for the tab lifecycle (stops deferred setTimeout after closing DevTools!)
        cdp = (cdpLive || (!ALLOW_DEVTOOLS && cdpEverDetected)) ? 1 : 0;
      } else {
        cdp = cachedCdp.active ? 1 : 0;
      }
      const now = monoNow();
      const evalMono = typeof callMonoAtCall === "number" && Number.isFinite(callMonoAtCall) ? callMonoAtCall : now;
      const hasGesture =
        typeof gestureAgeAtCall === "number"
          ? (Number.isFinite(gestureAgeAtCall) && gestureAgeAtCall >= 0)
          : (_q5 >= 0 && now >= _q5);
      const ga = hasGesture
        ? _MathMax(0, _MathMin(999_999, _MathRound(typeof gestureAgeAtCall === "number" ? gestureAgeAtCall : (now - _q5))))
        : 999_999;
      const ug = hasGesture && ga <= USER_GESTURE_WINDOW_MS ? 1 : 0;
      let ikPart = "";
      if (upperM !== "GET" && upperM !== "HEAD") {
        try {
          const vb = getTrustedVeilBreak();
          const last = interactionSnap !== undefined ? interactionSnap : (vb && typeof vb.getLastInteraction === "function" ? vb.getLastInteraction() : null);
          if (last) {
            const pType = _ra(_pv, _String(last.pointerType || "mouse"), []);
            const isBal = Boolean(vb && vb.mode === "balanced");
            // Evaluate passive programmatic .click() 250ms correlation against callMonoAtCall (frozen BEFORE handshake/queue RTT!)
            const untrustedFresh = !last.passive || (evalMono >= (last.ts || 0) && (evalMono - (last.ts || 0)) <= 250);
            const allowTeleport = !last.passive || (!isBal && (last.consecutiveTeleports || 0) >= 2 && last.dwellMs > 0);
            const bad =
              (last.isTrusted === false && untrustedFresh) ||
              (allowTeleport &&
                last.isTrusted === true &&
                last.detail >= 1 &&
                pType !== "touch" &&
                pType !== "pen" &&
                last.hitExactCenter &&
                last.pointerMoves <= 3 &&
                last.dwellMs > 0 &&
                last.dwellMs < 12);
            ikPart = ";ik=" + (bad ? "1" : "0");
          }
        } catch {}
      }
      return "ce=" + (consoleEvalFlag ? "1" : "0") + ";cdp=" + cdp + ";ug=" + ug + ";ga=" + ga + ikPart;
    }

    function checkGuardIdentityFast() {
      if (_initTampered || !isPromiseIntegrityOk()) return "TAMPERED_GUARD";
      if (_Math.round !== _MathRound || _Math.min !== _MathMin || _Math.max !== _MathMax) return "TAMPERED_GUARD";
      if (_Date.now !== _rawDateNow) return "TAMPERED_GUARD";
      if (
        _rawPerfNow &&
        typeof performance !== "undefined" &&
        (performance.now !== _rawPerfNow ||
          (typeof Performance !== "undefined" && Performance.prototype && Performance.prototype.now !== _rawPerfNow))
      ) {
        return "TAMPERED_GUARD";
      }
      if (_pa && _symReplace && _regExpProto[_symReplace] !== _pa) {
        return "TAMPERED_GUARD";
      }
      return "";
    }

    function checkSubtleIdentityFast() {
      if (!_subtle || typeof crypto === "undefined" || crypto.subtle !== _subtle || _getProto(_subtle) !== _subtleProto) {
        return "TAMPERED_SUBTLE";
      }
      if (typeof window.SubtleCrypto !== "function" || window.SubtleCrypto.prototype !== _subtleProto) {
        return "TAMPERED_SUBTLE";
      }
      for (let i = 0; i < _SUBTLE_METHODS.length; i++) {
        const m = _SUBTLE_METHODS[i];
        const cap = _pp[m];
        const cur = _subtle[m];
        if (typeof cap !== "function" || cur !== cap || _ra(_hasOwn, _subtle, [m]) || _subtleProto[m] !== cap) {
          return "TAMPERED_SUBTLE";
        }
      }
      for (let i = 0; i < _EXTRA_SUBTLE_METHODS.length; i++) {
        const m = _EXTRA_SUBTLE_METHODS[i];
        const cap = _ppe[m];
        const cur = _subtle[m];
        if (cap) {
          if (cur !== cap || _ra(_hasOwn, _subtle, [m]) || (_subtleProto && _subtleProto[m] !== cap)) {
            return "TAMPERED_SUBTLE";
          }
        } else if (typeof cur === "function") {
          return "TAMPERED_SUBTLE";
        }
      }
      return "";
    }

    function checkExtraNativeMethods(checkToStr, checkExec, fApply, fWin) {
      if (!fWin) return true;
      const cl = [
        [typeof Response === "function" && Response.prototype, fWin.Response && fWin.Response.prototype, ["arrayBuffer","text","json","blob","clone"]],
        [typeof TextDecoder === "function" && TextDecoder.prototype, fWin.TextDecoder && fWin.TextDecoder.prototype, ["decode"]],
        [typeof JSON !== "undefined" && JSON, fWin.JSON, ["parse","stringify"]],
        [typeof URL === "function" && URL, fWin.URL, ["createObjectURL","revokeObjectURL"]],
        [typeof DOMParser === "function" && DOMParser.prototype, fWin.DOMParser && fWin.DOMParser.prototype, ["parseFromString"]],
        [typeof WebAssembly !== "undefined" && WebAssembly, fWin.WebAssembly, ["instantiate","instantiateStreaming","compile"]],
        [typeof Worker === "function" && Worker.prototype, fWin.Worker && fWin.Worker.prototype, ["postMessage","terminate"]],
      ];
      for (let g = 0; g < cl.length; g++) {
        const o = cl[g][0], fo = cl[g][1], ns = cl[g][2];
        if (!o || !fo) continue;
        for (let j = 0; j < ns.length; j++) {
          const n = ns[j], f = o[n], ff = fo[n];
          if (typeof ff === "function" && (("prototype" in ff) || !isNativeNamed(ff, n, checkToStr, checkExec, fApply) || typeof f !== "function" || ("prototype" in f) || !isNativeNamed(f, n, checkToStr, checkExec, fApply))) return false;
        }
      }
      return true;
    }

    function finalizeGuardHashWithRealm(checkToStr, checkExec, hashSource, fWin = null) {
      const fApply = fWin && fWin.Reflect && typeof fWin.Reflect.apply === "function" ? fWin.Reflect.apply : _reflectApply;
      if (!_SymbolFor || !isNativeNamed(_SymbolFor, "for", checkToStr, checkExec, fApply)) {
        return "TAMPERED_GUARD";
      }
      const subtleErr = checkSubtleIdentityFast();
      if (subtleErr) return subtleErr;
      const fSubtleProto = fWin && fWin.SubtleCrypto ? fWin.SubtleCrypto.prototype : null;
      const isRealBrowserRealm = Boolean(fWin && typeof fWin.Document === "function" && isNativeNamed(fWin.Document, "Document", checkToStr, checkExec, fApply));
      for (let i = 0; i < _SUBTLE_METHODS.length; i++) {
        const m = _SUBTLE_METHODS[i];
        if (!isNativeNamed(_pp[m], m, checkToStr, checkExec, fApply)) {
          return "TAMPERED_SUBTLE";
        }
        if (isRealBrowserRealm && fSubtleProto && typeof fSubtleProto[m] === "function" && (("prototype" in fSubtleProto[m]) || ("prototype" in _pp[m]))) {
          return "TAMPERED_SUBTLE";
        }
      }
      if (isRealBrowserRealm) {
        for (let i = 0; i < _EXTRA_SUBTLE_METHODS.length; i++) {
          const m = _EXTRA_SUBTLE_METHODS[i];
          const cap = _ppe[m];
          const fFn = fSubtleProto ? fSubtleProto[m] : null;
          if (typeof fFn === "function") {
            if (
              ("prototype" in fFn) ||
              !isNativeNamed(fFn, m, checkToStr, checkExec, fApply) ||
              !cap ||
              ("prototype" in cap) ||
              !isNativeNamed(cap, m, checkToStr, checkExec, fApply)
            ) {
              return "TAMPERED_SUBTLE";
            }
          }
        }
        if (!checkExtraNativeMethods(checkToStr, checkExec, fApply, fWin)) {
          return "TAMPERED_GUARD";
        }
      }
      if (!hashSource) return "UNPINNED_OK";
      // __psGuardMain is a private immutable lexical function: reuse cached digest once verified via a fresh cross-realm iframe (eliminates redundant pure-JS SHA-256 after 5s!)
      if (_verifiedSourceHash !== null && checkToStr !== _fnToString) return _verifiedSourceHash;
      const digest = sha256WsHexSync(fApply(checkToStr, __psGuardMain, []));
      if (checkToStr !== _fnToString) _verifiedSourceHash = digest;
      return digest;
    }

    function computeGuardHashWithRealm(checkToStr, checkExec, hashSource = true, fWin = null, skipSharedCore = false) {
      const guardErr = checkGuardIdentityFast();
      if (guardErr) return guardErr;
      if (!verifyAllIntrinsicsWithRealm(checkToStr, checkExec, _docCreateElement, _nodeAppendChild, _iframeCwGet, fWin, skipSharedCore)) {
        return "TAMPERED_GUARD";
      }
      return finalizeGuardHashWithRealm(checkToStr, checkExec, hashSource, fWin);
    }

    function computeRuntimeGuardHash(forceFresh = true) {
      let realm = null;
      try {
        const guardErr = checkGuardIdentityFast();
        if (guardErr) return guardErr;
        // Reuse startup verification computed inside embedded VeilBreak's single iframe (eliminates duplicate iframe on cold unified handshake!)
        if (!forceFresh && _pm !== null && _startupRealmTs >= 0 && (monoNow() - _startupRealmTs) < 5_000) {
          if (_pm === "TAMPERED_GUARD" || _pm === "TAMPERED_SUBTLE") return _pm;
          const subtleErr = checkSubtleIdentityFast();
          if (subtleErr) return subtleErr;
          return _pm;
        }
        const needSourceHash = forceFresh || REQUIRE_GUARD_INTEGRITY;
        let checkToStr = _fnToString;
        let checkExec = _regexExec;
        let realmWin = null;
        if (typeof document !== "undefined") {
          realm = openVerifiedFreshRealm();
          if (!realm.ok) {
            return "TAMPERED_GUARD";
          }
          checkToStr = realm.fToStr;
          checkExec = realm.fExec;
          realmWin = realm.win;
        }
        const resHash = finalizeGuardHashWithRealm(checkToStr, checkExec, needSourceHash, realmWin);
        if (!forceFresh && resHash && resHash !== "TAMPERED_GUARD" && resHash !== "TAMPERED_SUBTLE") {
          _pm = resHash;
          _startupRealmTs = monoNow();
        }
        return resHash;
      } catch {
        return "TAMPERED_GUARD";
      } finally {
        if (realm && realm.cleanup) realm.cleanup();
      }
    }

    function copyNullProtoProof(raw) {
      if (!raw || typeof raw !== "object") return null;
      const out = _objCreate(null);
      out.v = raw.v;
      out.ch = raw.ch;
      out.s = raw.s;
      out.f = raw.f;
      out.p = raw.p;
      out.cdp = raw.cdp;
      out.wr = raw.wr;
      out.wk = raw.wk;
      out.ms = raw.ms;
      if (raw.wc !== undefined) out.wc = raw.wc;
      if (raw.wa !== undefined) out.wa = raw.wa;
      if (raw.wg !== undefined) out.wg = raw.wg;
      if (raw.wd !== undefined) out.wd = raw.wd;
      out.d = raw.d;
      return out;
    }

    async function collectVeilBreakProof(challenge, signal = null) {
      if (signal && signal.aborted) return null;
      const invokeVb = async (vb) => {
        _pd();
        const rawP = ${isStealthMode ? "vb._hp(challenge)" : "vb.collectHandshakeProof(challenge)"};
        let resVal;
        if (rawP && rawP instanceof _p6) {
          const box = await _p5(signal ? raceSignal(rawP, signal) : rawP);
          resVal = box ? box.v : null;
        } else if (rawP && typeof rawP === "object" && !("then" in rawP)) {
          resVal = rawP;
        } else {
          const box = await _p5(signal ? raceSignal(rawP, signal) : rawP);
          resVal = box ? box.v : null;
        }
        if (signal && signal.aborted) return null;
        _pd();
        return copyNullProtoProof(resVal);
      };
      const vb0 = getTrustedVeilBreak();
      if (vb0 && typeof ${isStealthMode ? "vb0._hp" : "vb0.collectHandshakeProof"} === "function") {
        try { return await invokeVb(vb0); } catch { return null; }
      }
      if (!REQUIRE_VB) return null;
      if (!EMBEDDED_VB && VB_TAMPER_SYM && _ra(_hasOwn, window, [VB_TAMPER_SYM])) return null;
      const deadline = monoNow() + 4000;
      while (monoNow() < deadline) {
        if (signal && signal.aborted) return null;
        if (!EMBEDDED_VB && VB_TAMPER_SYM && _ra(_hasOwn, window, [VB_TAMPER_SYM])) return null;
        const vb = getTrustedVeilBreak();
        if (vb && typeof ${isStealthMode ? "vb._hp" : "vb.collectHandshakeProof"} === "function") {
          try { return await invokeVb(vb); } catch { return null; }
        }
        await new _p6((r) => {
          if (signal && signal.aborted) { r(); return; }
          let tid = null;
          let done = false;
          const finish = () => {
            if (done) return;
            done = true;
            if (tid !== null) {
              try {
                if (_clearTimeout) _ra(_clearTimeout, window, [tid]);
                else clearTimeout(tid);
              } catch {}
              tid = null;
            }
            if (signal) {
              try { signal.removeEventListener("abort", finish); } catch {}
            }
            r();
          };
          if (signal) {
            try { signal.addEventListener("abort", finish, { once: true }); } catch {}
          }
          tid = _setTimeout ? _ra(_setTimeout, window, [finish, 25]) : setTimeout(finish, 25);
        });
      }
      return null;
    }

    function hexNib(c) {
      if (c >= 48 && c <= 57) return c - 48;
      if (c >= 65 && c <= 70) return c - 55;
      if (c >= 97 && c <= 102) return c - 87;
      return -1;
    }
    function hexByte(s, idx) {
      return (hexNib(s.charCodeAt(idx + 1)) << 4) | hexNib(s.charCodeAt(idx + 2));
    }
    function decodePercentSafe(s) {
      if (s.indexOf("%") < 0) return s;
      return s.replace(/(?:%[0-9a-fA-F]{2})+/g, (run) => {
        let out = "";
        let i = 0;
        const len = run.length;
        while (i < len) {
          const b = hexByte(run, i);
          if (b === 0) { out += "\\0"; i += 3; continue; }
          if (b <= 0x7f) { out += String.fromCharCode(b); i += 3; continue; }
          if (b >= 0xc2 && b <= 0xdf && i + 6 <= len) {
            const b2 = hexByte(run, i + 3);
            if ((b2 & 0xc0) === 0x80) { out += String.fromCharCode(((b & 0x1f) << 6) | (b2 & 0x3f)); i += 6; continue; }
          } else if (b >= 0xe0 && b <= 0xef && i + 9 <= len) {
            const b2 = hexByte(run, i + 3);
            const b3 = hexByte(run, i + 6);
            const ok2 = b === 0xe0 ? (b2 >= 0xa0 && b2 <= 0xbf) : b === 0xed ? (b2 >= 0x80 && b2 <= 0x9f) : ((b2 & 0xc0) === 0x80);
            if (ok2 && (b3 & 0xc0) === 0x80) { out += String.fromCharCode(((b & 0x0f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f)); i += 9; continue; }
          } else if (b >= 0xf0 && b <= 0xf4 && i + 12 <= len) {
            const b2 = hexByte(run, i + 3);
            const b3 = hexByte(run, i + 6);
            const b4 = hexByte(run, i + 9);
            const ok2 = b === 0xf0 ? (b2 >= 0x90 && b2 <= 0xbf) : b === 0xf4 ? (b2 >= 0x80 && b2 <= 0x8f) : ((b2 & 0xc0) === 0x80);
            if (ok2 && (b3 & 0xc0) === 0x80 && (b4 & 0xc0) === 0x80) {
              out += String.fromCodePoint(((b & 0x07) << 18) | ((b2 & 0x3f) << 12) | ((b3 & 0x3f) << 6) | (b4 & 0x3f));
              i += 12;
              continue;
            }
          }
          out += run.slice(i, i + 3);
          i += 3;
        }
        return out;
      });
    }

    function normalizeClientPath(raw) {
      const rawStr = _String(raw || "/");
      const qIdx = _ra(_p7, rawStr, ["?"]);
      let s = qIdx >= 0 ? _ra(_strSlice, rawStr, [0, qIdx]) : rawStr;
      for (let pass = 0; pass < 2; pass++) {
        const next = decodePercentSafe(s);
        if (next === s) break;
        s = next;
      }
      s = s.replace(/\\0/g, "").replace(/\\\\/g, "/");
      if (!_ra(_p1, s, ["/"])) s = "/" + s;
      const rawSegs = splitByChar(s, "/");
      const stack = _objCreate(null);
      let stackLen = 0;
      for (let i = 0; i < rawSegs.length; i++) {
        const segRaw = rawSegs[i];
        const scIdx = _ra(_p7, segRaw, [";"]);
        const seg = scIdx >= 0 ? _ra(_strSlice, segRaw, [0, scIdx]) : segRaw;
        if (!seg || seg === ".") continue;
        if (seg === "..") { if (stackLen > 0) stackLen -= 1; }
        else stack[stackLen++] = seg;
      }
      let joined = "/";
      for (let i = 0; i < stackLen; i++) {
        if (i > 0) joined += "/";
        joined += stack[i];
      }
      return joined;
    }

    const BASE_SLASH = BASE + "/";
    function isGuardControlPath(pathname) {
      const raw = _String(pathname || "/");
      if (
        !_ra(_p1, raw, [BASE_SLASH]) &&
        _ra(_p7, raw, ["%"]) < 0 &&
        _ra(_p7, raw, [".."]) < 0 &&
        _ra(_p7, raw, ["\\\\"]) < 0 &&
        _ra(_p7, raw, ["//"]) < 0 &&
        _ra(_p7, raw, ["/."]) < 0 &&
        _ra(_p7, raw, [";"]) < 0
      ) {
        return false;
      }
      const norm = normalizeClientPath(raw);
      return (
        norm === BASE + "/handshake" ||${disableBootEndpoint ? "" : `
        norm === BASE + "/boot" ||`}
        norm === BASE + "/guard.js" ||
        norm === BASE + "/health"
      );
    }

    const _CLEAN_CLIENT_PATH_RE = /^\\/(?:[A-Za-z0-9_~:@!$&'()*+,=-]+(?:\\.[A-Za-z0-9_~:@!$&'()*+,=-]+)*(?:\\/[A-Za-z0-9_~:@!$&'()*+,=-]+(?:\\.[A-Za-z0-9_~:@!$&'()*+,=-]+)*)*\\/?)?$/;
    function matchClientRules(cand) {
      const lower = _ra(_pv, cand, []);
      for (let i = 0; i < RULES.length; i++) {
        const rule = RULES[i];
        if (rule instanceof RegExp) {
          rule.lastIndex = 0;
          if (_ra(_regexExec, rule, [cand]) !== null) return true;
        } else if (
          rule === "*" ||
          rule === "/" ||
          lower === rule ||
          _ra(_p1, lower, [_ra(_strEndsWith, rule, ["/"]) ? rule : rule + "/"])
        ) {
          return true;
        }
      }
      return false;
    }

    function isProtectedPath(pathname) {
      const rawFull = String(pathname || "/");
      const qRaw = _ra(_p7, rawFull, ["?"]);
      const raw = qRaw >= 0 ? _ra(_strSlice, rawFull, [0, qRaw]) : rawFull;
      if (rxTest(_CLEAN_CLIENT_PATH_RE, raw)) {
        const clean = raw.length > 1 && raw[raw.length - 1] === "/" ? _ra(_strSlice, raw, [0, -1]) : (raw || "/");
        return matchClientRules(clean);
      }
      const candidates = _objCreate(null);
      candidates[normalizeClientPath(raw)] = 1;
      let dec = raw;
      for (let pass = 0; pass < 2; pass++) {
        const next = decodePercentSafe(dec);
        if (next === dec) break;
        dec = next;
      }
      if (dec !== raw) candidates[normalizeClientPath(dec)] = 1;
      const q = _ra(_p7, dec, ["?"]);
      if (q >= 0) candidates[normalizeClientPath(_ra(_strSlice, dec, [0, q]))] = 1;
      const h = _ra(_p7, dec, ["#"]);
      if (h >= 0) candidates[normalizeClientPath(_ra(_strSlice, dec, [0, h]))] = 1;

      const candKeys = _pe(candidates);
      for (let i = 0; i < candKeys.length; i++) {
        if (matchClientRules(candKeys[i])) return true;
      }
      return false;
    }

    function assertSecureWebCrypto() {
      if (!_subtle) {
        throw new Error(${isStealthMode ? '"E_SC"' : '"PROXYSNARE_REQUIRES_SECURE_CONTEXT: WebCrypto (crypto.subtle) requires HTTPS or localhost."'});
      }
    }

    function baseHref() {
      return (typeof document !== "undefined" && document.baseURI) || window.location.href;
    }

    function resolveInputUrl(input) {
      const b = baseHref();
      if (typeof input === "string") return new _URL(input, b);
      if (input instanceof _URL) return new _URL(input.href, b);
      if (input && typeof input.url === "string") return new _URL(input.url, b);
      return new _URL(String(input), b);
    }

    const raceSignal = (p, sig) => {
      if (!sig) return p;
      if (sig.aborted) {
        try { _ra(_nativePromiseThen, p, [() => {}, () => {}]); } catch {}
        return _p6.reject(mkAbortErr(sig));
      }
      return new _p6((res, rej) => {
        let done = false;
        const onAb = () => {
          if (done) return;
          done = true;
          rej(mkAbortErr(sig));
        };
        const off = () => { try { sig.removeEventListener("abort", onAb); } catch {} };
        try { sig.addEventListener("abort", onAb, { once: true }); } catch {}
        _ra(_nativePromiseThen, p, [
          (v) => { if (!done) { done = true; off(); res(v); } },
          (e) => { if (!done) { done = true; off(); rej(e); } },
        ]);
      });
    };

    async function acquireBootChallenge(signal = null) {
      _pd();
      if (pendingBoot && pendingBoot.bootToken && (!pendingBoot.exp || pendingBoot.exp > _dateNow() + 2000)) {
        const b = pendingBoot;
        pendingBoot = null;
        const out = _objCreate(null);
        out.boot = b;
        out.fromStamped = true;
        return out;
      }
      pendingBoot = null;${disableBootEndpoint ? `
      try {
        const _bAttr = ${isStealthMode ? `_dx(${escapeInlineJson(encodeXorAscii("data-ps-boot", `ba2|${mangleSeed}`).a)},${escapeInlineJson(encodeXorAscii("data-ps-boot", `ba2|${mangleSeed}`).b)})` : '"data-ps-boot"'};
        const domEl = typeof document !== "undefined" && document && typeof document.querySelector === "function"
          ? document.querySelector("[" + _bAttr + "]")
          : null;
        const domBoot = domEl ? parseBootAttr(domEl) : null;
        if (domBoot && domBoot.bootToken && (!domBoot.exp || domBoot.exp > _dateNow() + 2000)) {
          const out = _objCreate(null);
          out.boot = domBoot;
          out.fromStamped = true;
          return out;
        }
      } catch {}
      if (origFetch && typeof location !== "undefined" && location && typeof location.href === "string") {
        try {
          const docInit = _objCreate(null);
          docInit.method = "GET";
          docInit.credentials = "same-origin";
          docInit.cache = "no-store";
          const docHdrs = _objCreate(null);
          docHdrs["Accept"] = "text/html";
          docInit.headers = docHdrs;
          if (signal) docInit.signal = signal;
          const docResp = (await _p5(origFetch(location.href, docInit))).v;
          if (readRespStatus(docResp) >= 200 && readRespStatus(docResp) < 300) {
            const docTxt = (await _p5(docResp.text())).v;
            const _bAttr = ${isStealthMode ? `_dx(${escapeInlineJson(encodeXorAscii("data-ps-boot", `ba3|${mangleSeed}`).a)},${escapeInlineJson(encodeXorAscii("data-ps-boot", `ba3|${mangleSeed}`).b)})` : '"data-ps-boot"'};
            const idx = typeof docTxt === "string" ? docTxt.indexOf(_bAttr + '="') : -1;
            if (idx >= 0) {
              const s = idx + _bAttr.length + 2;
              const e = docTxt.indexOf('"', s);
              const parsed = e > s ? decodeBootB64(docTxt.slice(s, e)) : null;
              if (parsed && parsed.bootToken && (!parsed.exp || parsed.exp > _dateNow() + 2000)) {
                const out = _objCreate(null);
                out.boot = parsed;
                out.fromStamped = true;
                return out;
              }
            }
          }
        } catch {}
      }
      throw new _Error(${isStealthMode ? '"E_INIT"' : '"PROXYSNARE_BOOT_DISABLED"'});` : `
      if (!origFetch) throw new _Error("PROXYSNARE_FETCH_UNAVAILABLE");
      const bootInit = _objCreate(null);
      bootInit.method = "GET";
      bootInit.credentials = "same-origin";
      bootInit.cache = "no-store";
      if (signal) bootInit.signal = signal;
      const resp = (await _p5(origFetch(BASE + "/boot", bootInit))).v;
      const bootStatus = readRespStatus(resp);
      if (!(bootStatus >= 200 && bootStatus < 300)) throw new _Error("PROXYSNARE_BOOT_FAILED_" + bootStatus);
      const bootJsonObj = _ResponseJson
        ? (await _p5(_ra(_ResponseJson, resp, []))).v
        : (await _p5(resp.json())).v;
      const out = _objCreate(null);
      out.boot = bootJsonObj;
      out.fromStamped = false;
      return out;`}
    }

    async function ensureSession(forceNew = false, signal = null) {
      assertSecureWebCrypto();
      _pd();
      if (!origFetch) throw new _Error(${isStealthMode ? '"E_FU"' : '"PROXYSNARE_FETCH_UNAVAILABLE"'});
      if (signal && signal.aborted) throw mkAbortErr(signal);
      if (state && !forceNew) return true;
      if (forceNew) {
        sessionGen += 1;
        state = null;
        if (initRec) {
          initRec.cancelled = true;
          if (initRec.ac) { try { initRec.ac.abort(); } catch {} }
        }
        initPromise = null;
        initRec = null;
      } else if (initRec && initRec.abortRequested) {
        const prevRec = initRec;
        try {
          const raced = raceSignal(prevRec.promise, signal);
          const waitPrev = _setTimeout
            ? new _p6((res, rej) => {
                let done = false;
                let tid = null;
                try { tid = _ra(_setTimeout, window, [() => { if (!done) { done = true; res(); } }, 50]); } catch {}
                const clr = () => { if (tid !== null && _clearTimeout) { try { _ra(_clearTimeout, window, [tid]); } catch {} tid = null; } };
                _ra(_nativePromiseThen, raced, [
                  () => { if (!done) { done = true; clr(); res(); } },
                  (e) => { if (!done) { done = true; clr(); rej(e); } },
                ]);
              })
            : raced;
          await _p5(waitPrev);
        } catch {
          if (signal && signal.aborted) throw mkAbortErr(signal);
        }
        if (initRec === prevRec) {
          prevRec.cancelled = true;
          initPromise = null;
          initRec = null;
        }
        if (state) return true;
      }
      if (!initPromise || !initRec) {
        const myGen = sessionGen;
        const hsAc = typeof AbortController === "function" ? new AbortController() : null;
        const hsSig = hsAc ? hsAc.signal : null;
        const rec = { promise: null, ac: hsAc, waiters: 0, cancelled: false, abortRequested: false, phase: "boot" };
        const p = (async () => {
          let bootRes = await acquireBootChallenge(hsSig);
          let boot = bootRes.boot;
          const fromStamped = bootRes.fromStamped;
          let hsDispatched = false;
          try {
          _pd();
          if (FAIL_CLOSED_ON_TAMPER && checkSubtleIdentityFast()) {
            throw new _Error(${isStealthMode ? '"E_GT"' : '"PROXYSNARE_GUARD_TAMPERED"'});
          }
          const kp = (await _p5(_ra(_pp.generateKey, _subtle, [
            { name: "ECDH", namedCurve: "P-256" },
            false,
            ["deriveBits"],
          ]))).v;
          if (rec.cancelled || (hsSig && hsSig.aborted)) throw mkAbortErr(hsSig);
          const clientPubRaw = new _Uint8Array((await _p5(_ra(_pp.exportKey, _subtle, ["raw", kp.publicKey]))).v);
          const clientPubB64 = toBase64(clientPubRaw);
          let guardHash = null;

          const postHandshake = async (activeBoot) => {
            if (rec.cancelled || (hsSig && hsSig.aborted)) throw mkAbortErr(hsSig);
            const powNonce = await solvePow(activeBoot.challenge, activeBoot.difficulty || 0, () => Boolean(rec.cancelled || (hsSig && hsSig.aborted)));
            if (rec.cancelled || (hsSig && hsSig.aborted) || powNonce === null) throw mkAbortErr(hsSig);
            const browserProof = await collectVeilBreakProof(activeBoot.challenge || "", hsSig);
            if (rec.cancelled || (hsSig && hsSig.aborted)) throw mkAbortErr(hsSig);
            if (guardHash === null) guardHash = computeRuntimeGuardHash(forceNew);
            const trustedEmbeddedCdp = Boolean(EMBEDDED_VB && _privateVbApi && _privateVbApi.antiCdp && browserProof && (browserProof.cdp === 0 || browserProof.cdp === 1));
            const skipHandshakeCdp = Boolean(EMBEDDED_VB && _privateVbApi && _privateVbApi.antiCdp === false && !BLOCK_CDP_ACTIVE);
            const nowHs = monoNow();
            const cdpSyncedFresh = trustedEmbeddedCdp && cachedCdp.ts >= 0 && nowHs >= cachedCdp.ts && (nowHs - cachedCdp.ts) < 250;
            let psAutoActive = false;
            try {
              const needFullHsScan = !trustedEmbeddedCdp && (lastFullScanTs < 0 || (nowHs - lastFullScanTs) >= 30_000);
              if (needFullHsScan) lastFullScanTs = nowHs;
              if (Boolean(navigator && navigator.webdriver) || hasAutomationGlobals(needFullHsScan)) psAutoActive = true;
            } catch {}
            let cdpActive = Boolean((browserProof && browserProof.cdp === 1) || psAutoActive || (!ALLOW_DEVTOOLS && cdpEverDetected));
            if (!cdpActive && !skipHandshakeCdp && !cdpSyncedFresh) {
              if (!trustedEmbeddedCdp || Boolean(_consoleDebug)) {
                cdpActive = detectCdpActive({ skipCache: true, allowFullScan: false, respectIframeThrottle: Boolean(trustedEmbeddedCdp) });
              }
            }
            if (cdpActive) cdpEverDetected = true;
            cachedCdp = { ts: monoNow(), active: cdpActive || (!ALLOW_DEVTOOLS && cdpEverDetected) };
            const hsBind = sha256HexSync(
              guardHash + "|" + (cdpActive ? "1" : "0") + "|" + ((browserProof && typeof browserProof.d === "string") ? browserProof.d : "")
            );
            const t0 = _dateNow();
            const hsPayload = _objCreate(null);
            hsPayload.protocol = ${isStealthMode ? '_dx([112, 83, 95, 69, 67, 68, 72, 95, 86, 50], [32, 0, 0, 0, 0, 0, 0, 0, 0, 0])' : '"PS_ECDH_V2"'};
            hsPayload.clientPubB64 = clientPubB64;
            hsPayload.bootToken = activeBoot.bootToken;
            hsPayload.powNonce = powNonce;
            hsPayload.guardHash = guardHash;
            hsPayload.cdpActive = cdpActive;
            if (browserProof) hsPayload.browserProof = browserProof;
            hsPayload.t = t0;
            const hsHdrs = _objCreate(null);
            hsHdrs["Content-Type"] = "application/json";
            const hsInit = _objCreate(null);
            hsInit.method = "POST";
            hsInit.credentials = "same-origin";
            hsInit.cache = "no-store";
            hsInit.headers = hsHdrs;
            hsInit.body = _ra(_jsonStringify, JSON, [hsPayload]);
            if (hsSig) hsInit.signal = hsSig;
            rec.phase = "hs";
            hsDispatched = true;
            const resp = (await _p5(origFetch(BASE + "/handshake", hsInit))).v;
            const resObj = _objCreate(null);
            resObj.resp = resp;
            resObj.hsBind = hsBind;
            resObj.t0 = t0;
            resObj.t1 = _dateNow();
            return resObj;
          };

          let { resp, hsBind, t0, t1 } = await postHandshake(boot);
          if (readRespStatus(resp) === 403) {
            let errJson = null;
            const errCt = _ra(_pv, _String(readHdr(readRespHeaders(resp), "content-type") || ""), []);
            if (_ra(_strIncludes, errCt, ["json"])) {
              try { errJson = (await _p5(readRespCloneJson(resp))).v; } catch {}
            }
            const errCode = errJson && typeof errJson.error === "string" ? errJson.error : "";
            const shouldRetryBoot =
              errCode === "BOOT_TOKEN_IP_MISMATCH" ||
              errCode === "BOOT_TOKEN_EXPIRED" ||
              (fromStamped && (!errCode || _ra(_p1, errCode, ["BOOT_TOKEN_"])));
            if (shouldRetryBoot) {
              rec.phase = "boot";
              const fresh = await acquireBootChallenge(hsSig);
              boot = fresh.boot;
              ({ resp, hsBind, t0, t1 } = await postHandshake(boot));
            }
          }
          const finalHsStatus = readRespStatus(resp);
          if (!(finalHsStatus >= 200 && finalHsStatus < 300)) throw new _Error((${isStealthMode ? '"E_SH_"' : '"PROXYSNARE_HANDSHAKE_FAILED_"'}) + finalHsStatus);
          if (FAIL_CLOSED_ON_TAMPER && (guardHash === "TAMPERED_SUBTLE" || guardHash === "TAMPERED_GUARD")) {
            throw new _Error(${isStealthMode ? '"E_GT"' : '"PROXYSNARE_GUARD_TAMPERED"'});
          }
          _pd();
          const data = _ResponseJson
            ? (await _p5(_ra(_ResponseJson, resp, []))).v
            : (await _p5(resp.json())).v;
          if (data && data.nextBoot && typeof data.nextBoot === "object" && typeof data.nextBoot.bootToken === "string") {
            pendingBoot = data.nextBoot;
          }
          const isCleanHsField = (v) => typeof v === "string" && v.length > 0 && _ra(_p7, v, ["|"]) < 0;
          if (
            !data ||
            !isCleanHsField(data.serverPubB64) ||
            !isCleanHsField(data.saltB64) ||
            !isCleanHsField(data.sessionId) ||
            !isCleanHsField(data.canary) ||
            (data.serverNowMs !== undefined && (typeof data.serverNowMs !== "number" || !Number.isFinite(data.serverNowMs)))
          ) {
            throw new _Error(${isStealthMode ? '"E_HM"' : '"PROXYSNARE_HANDSHAKE_MALFORMED"'});
          }

          if (SERVER_ECDSA_PUB) {
            if (typeof data.serverSigB64 !== "string" || !data.serverSigB64) {
              throw new _Error(${isStealthMode ? '"E_ME"' : '"PROXYSNARE_MITM_ECDH_SUBSTITUTION"'});
            }
            const verifyKey = (await _p5(_ra(_pp.importKey, _subtle, [
              "raw",
              fromBase64(SERVER_ECDSA_PUB),
              { name: "ECDSA", namedCurve: "P-256" },
              false,
              ["verify"],
            ]))).v;
            const authTranscript =
              ${authEnc ? `_dx(${escapeInlineJson(authEnc.a)},${escapeInlineJson(authEnc.b)})` : '"PS_HS_AUTH_V1|"'} +
              data.sessionId + "|" +
              clientPubB64 + "|" +
              data.serverPubB64 + "|" +
              data.saltB64 + "|" +
              _String(boot.bootToken || "") + "|" +
              _String(data.serverNowMs ?? "") + "|" +
              _String(data.canary || "") + "|" +
              hsBind;
            const sigValid = (await _p5(_ra(_pp.verify, _subtle, [
              { name: "ECDSA", hash: "SHA-256" },
              verifyKey,
              fromBase64(data.serverSigB64),
              _encodeUtf8(authTranscript),
            ]))).v;
            if (!sigValid) {
              throw new _Error(${isStealthMode ? '"E_ME"' : '"PROXYSNARE_MITM_ECDH_SUBSTITUTION"'});
            }
          }

          const infoBytes = _encodeUtf8(_HKDF_PFX + "|" + data.sessionId + "|" + clientPubB64 + "|" + data.serverPubB64 + "|" + hsBind);
          const saltBytes = fromBase64(data.saltB64);
          const serverPubBytes = fromBase64(data.serverPubB64);
          const keyBox = await new _p6((resolveKey, rejectKey) => {
            try {
              const chainStep = (p, fn) => {
                _pd();
                _ra(_nativePromiseThen, p, [(v) => { try { _pd(); fn(v); } catch (e) { rejectKey(e); } }, rejectKey]);
              };
              chainStep(
                _ra(_pp.importKey, _subtle, ["raw", serverPubBytes, { name: "ECDH", namedCurve: "P-256" }, false, []]),
                (serverPubKey) => chainStep(
                  _ra(_pp.deriveBits, _subtle, [{ name: "ECDH", public: serverPubKey }, kp.privateKey, 256]),
                  (sharedBits) => chainStep(
                    _ra(_pp.importKey, _subtle, ["raw", sharedBits, "HKDF", false, ["deriveKey"]]),
                    (hkdfKey) => chainStep(
                      _ra(_pp.deriveKey, _subtle, [
                        { name: "HKDF", hash: "SHA-256", salt: saltBytes, info: infoBytes },
                        hkdfKey,
                        { name: "HMAC", hash: "SHA-256", length: 256 },
                        false,
                        ["sign"],
                      ]),
                      (hmacKey) => {
                        const box = _objCreate(null);
                        box.k = hmacKey;
                        resolveKey(box);
                      }
                    )
                  )
                )
              );
            } catch (e) {
              rejectKey(e);
            }
          });
          const cryptoKey = keyBox.k;

          let nextClockOffsetMs = 0;
          if (typeof data.serverNowMs === "number" && Number.isFinite(data.serverNowMs)) {
            const midpoint = t0 + _MathMax(0, t1 - t0) / 2;
            nextClockOffsetMs = _MathRound(data.serverNowMs - midpoint);
          }

          const nextState = _objCreate(null);
          nextState.sessionId = data.sessionId;
          nextState.cryptoKey = cryptoKey;
          nextState.canary = data.canary;
          if (myGen === sessionGen && !rec.cancelled && (!rec.abortRequested || !state)) {
            clockOffsetMs = nextClockOffsetMs;
            seq = 0;
            state = nextState;
          }
          return true;
          } catch (initErr) {
            if (!hsDispatched && fromStamped && boot && (!boot.exp || boot.exp > _dateNow() + 2000) && !pendingBoot) {
              pendingBoot = boot;
            }
            throw initErr;
          }
        })();
        rec.promise = p;
        initPromise = p;
        initRec = rec;
        _ra(_nativePromiseThen, p, [
          () => { if (initPromise === p) { initPromise = null; initRec = null; } },
          () => { if (initPromise === p) { initPromise = null; initRec = null; } },
        ]);
      }
      const activeRec = initRec;
      activeRec.waiters += 1;
      let counted = true;
      const leaveWaiter = (byAbort) => {
        if (!counted) return;
        counted = false;
        activeRec.waiters = _MathMax(0, activeRec.waiters - 1);
        if (byAbort && activeRec.waiters === 0) {
          activeRec.abortRequested = true;
          if (activeRec.phase === "boot" && initRec === activeRec) {
            activeRec.cancelled = true;
            initPromise = null;
            initRec = null;
          }
          if (activeRec.ac) { try { activeRec.ac.abort(); } catch {} }
        }
      };
      const onCallerAbort = () => leaveWaiter(true);
      if (signal && typeof signal.addEventListener === "function") {
        try { signal.addEventListener("abort", onCallerAbort, { once: true }); } catch {}
      }
      try {
        await _p5(raceSignal(activeRec.promise, signal));
        return true;
      } catch (err) {
        leaveWaiter(Boolean(signal && signal.aborted));
        throw err;
      } finally {
        if (signal && typeof signal.removeEventListener === "function") {
          try { signal.removeEventListener("abort", onCallerAbort); } catch {}
        }
        leaveWaiter(false);
      }
    }

    async function signRequestFields(method, pathWithQuery, bodyBytes, consoleEvalFlag = 0, gestureAgeAtCall = null, interactionSnap = undefined, callMonoAtCall = null, signal = null) {
      await ensureSession(false, signal);
      if (signal && signal.aborted) throw mkAbortErr(signal);
      const st = state;
      if (!st) throw new _Error(${isStealthMode ? '"E_SU"' : '"PROXYSNARE_SESSION_UNAVAILABLE"'});
      const bodyHash =
        bodyBytes.byteLength === 0
          ? _EMPTY_SHA256_HEX
          : toHex((await raceSignal(_p5(_ra(_pp.digest, _subtle, ["SHA-256", bodyBytes])), signal)).v);
      if (signal && signal.aborted) throw mkAbortErr(signal);
      const mySeq = seq + 1;
      const ts = _MathMax(0, _MathRound(_dateNow() + clockOffsetMs));
      const nonceBytes = new _Uint8Array(12);
      if (_getRandomValues) _ra(_getRandomValues, crypto, [nonceBytes]);
      else crypto.getRandomValues(nonceBytes);
      const nonce = toHex(nonceBytes);
      const canary = st.canary;
      const upperMethod = _ra(_pz, _String(method || "GET"), []);
      const ctx = buildRuntimeContextHeader(consoleEvalFlag, gestureAgeAtCall, upperMethod, interactionSnap, callMonoAtCall);
      const canonical =
        _SIGN_PFX + "|" + upperMethod + "|" + pathWithQuery + "|" + bodyHash + "|" +
        mySeq + "|" + ts + "|" + nonce + "|" + canary + "|" + ctx;
      const sigBuf = (await raceSignal(_p5(_ra(_pp.sign, _subtle, ["HMAC", st.cryptoKey, _encodeUtf8(canonical)])), signal)).v;
      if (signal && signal.aborted) throw mkAbortErr(signal);
      if (state === st && mySeq > seq) seq = mySeq;
      const outHdrs = _objCreate(null);
      outHdrs["X-PS-Session"] = st.sessionId;
      outHdrs["X-PS-Seq"] = _String(mySeq);
      outHdrs["X-PS-Ts"] = _String(ts);
      outHdrs["X-PS-Nonce"] = nonce;
      outHdrs["X-PS-Canary"] = canary;
      outHdrs["X-PS-Ctx"] = ctx;
      outHdrs["X-PS-Proof"] = toHex(sigBuf);
      const out = _objCreate(null);
      out.sessionId = st.sessionId;
      out.seq = mySeq;
      out.headers = outHdrs;
      return out;
    }

    function snapshotBodySync(body) {
      if (body == null) return { sync: true, bytes: _EMPTY_U8, contentType: null };
      if (typeof body === "string") return { sync: true, bytes: _encodeUtf8(body), contentType: "text/plain;charset=UTF-8" };
      if (_ArrayBuffer && body instanceof _ArrayBuffer) {
        const copy = new _Uint8Array(body.byteLength);
        copy.set(new _Uint8Array(body));
        return { sync: true, bytes: copy, contentType: null };
      }
      if (_ArrayBuffer && _ArrayBuffer.isView(body)) {
        const copy = new _Uint8Array(body.byteLength);
        copy.set(new _Uint8Array(body.buffer, body.byteOffset, body.byteLength));
        return { sync: true, bytes: copy, contentType: null };
      }
      if (body instanceof URLSearchParams) {
        return { sync: true, bytes: _encodeUtf8(body.toString()), contentType: "application/x-www-form-urlencoded;charset=UTF-8" };
      }
      if (_Document && body instanceof _Document) {
        const xml = new XMLSerializer().serializeToString(body);
        const isHtml = typeof HTMLDocument !== "undefined" && body instanceof HTMLDocument;
        return { sync: true, bytes: _encodeUtf8(xml), contentType: (isHtml ? "text/html" : "application/xml") + ";charset=UTF-8" };
      }
      return { sync: false, raw: body };
    }

    async function readStreamAbortable(stream, sig = null) {
      if (sig && sig.aborted) {
        try { if (typeof stream.cancel === "function") stream.cancel(sig.reason).catch(() => {}); } catch {}
        throw mkAbortErr(sig);
      }
      const reader = stream.getReader();
      let aborted = false;
      const onAb = () => {
        aborted = true;
        try { reader.cancel(sig ? sig.reason : undefined).catch(() => {}); } catch {}
      };
      if (sig && typeof sig.addEventListener === "function") {
        try { sig.addEventListener("abort", onAb, { once: true }); } catch {}
      }
      const chunks = [];
      let total = 0;
      try {
        for (;;) {
          if (aborted || (sig && sig.aborted)) {
            onAb();
            throw mkAbortErr(sig);
          }
          const step = await raceSignal(reader.read(), sig);
          if (aborted || (sig && sig.aborted)) {
            onAb();
            throw mkAbortErr(sig);
          }
          if (!step || step.done) break;
          const v = step.value;
          const isU8 = Boolean(
            v &&
            (v instanceof _Uint8Array ||
              (_taToStringTagGet && _ra(_taToStringTagGet, v, []) === "Uint8Array"))
          );
          if (!isU8) {
            const te = new _TypeError("ReadableStream chunk must be a Uint8Array");
            try { reader.cancel(te).catch(() => {}); } catch {}
            throw te;
          }
          const len = _taByteLenGet ? _ra(_taByteLenGet, v, []) : v.byteLength;
          const copy = new _Uint8Array(len);
          if (len > 0) {
            if (_u8Set) _ra(_u8Set, copy, [v, 0]);
            else copy.set(v, 0);
          }
          chunks.push(copy);
          total += len;
        }
        const out = new _Uint8Array(total);
        let off = 0;
        for (let i = 0; i < chunks.length; i++) {
          out.set(chunks[i], off);
          off += chunks[i].byteLength;
        }
        return out;
      } finally {
        if (sig && typeof sig.removeEventListener === "function") {
          try { sig.removeEventListener("abort", onAb); } catch {}
        }
        try { if (typeof reader.releaseLock === "function") reader.releaseLock(); } catch {}
      }
    }

    const _rsL=_p0(typeof ReadableStream!=="undefined"&&ReadableStream.prototype||{},"locked"),_rsG=_rsL&&typeof _rsL.get==="function"?_rsL.get:null,_oTS=Object.prototype.toString;
    const isRs=(v)=>{if(!v||typeof v!=="object")return false;if(typeof ReadableStream!=="undefined"&&v instanceof ReadableStream)return true;if(_rsG){try{_ra(_rsG,v,[]);return true;}catch{}}try{return _ra(_oTS,v,[])==="[object ReadableStream]"&&typeof v.getReader==="function"&&typeof v.cancel==="function"&&typeof v.tee==="function"&&typeof v.locked==="boolean";}catch{return false;}};
    async function finalizeBody(snap, sig = null) {
      const boxBody=(b,c)=>{const o=_objCreate(null);o.bytes=b;o.contentType=c;return o;};
      if(snap.sync)return boxBody(snap.bytes,snap.contentType);
      const body=snap.raw;
      if(typeof Blob!=="undefined"&&body instanceof Blob)return boxBody(new _Uint8Array(await raceSignal(body.arrayBuffer(),sig)),body.type||null);
      if(isRs(body)){
        if(typeof body.getReader==="function")return boxBody(await readStreamAbortable(body,sig),null);
        const tmp=new _Response(body),ab=await raceSignal(_respArrayBuffer?_ra(_respArrayBuffer,tmp,[]):tmp.arrayBuffer(),sig);
        return boxBody(new _Uint8Array(ab),null);
      }
      if (typeof FormData !== "undefined" && body instanceof FormData) {
        const tmp = new _Response(body);
        const ct = readHdr(readRespHeaders(tmp), "content-type");
        if (tmp.body && typeof tmp.body.getReader === "function") {
          return boxBody(await readStreamAbortable(tmp.body, sig), ct);
        }
        const ab = await raceSignal(_respArrayBuffer ? _ra(_respArrayBuffer, tmp, []) : tmp.arrayBuffer(), sig);
        return boxBody(new _Uint8Array(ab), ct);
      }
      return boxBody(_encodeUtf8(body), "text/plain;charset=UTF-8");
    }

    function shouldRehandshake(resp, cloneBody) {
      if (!resp || readRespStatus(resp) !== 403) return false;
      if (readHdr(readRespHeaders(resp), "X-PS-Rehandshake") === "1") return true;
      return Boolean(
        cloneBody &&
        Array.isArray(cloneBody.reasons) &&
        cloneBody.reasons.includes("REPEATER_UNKNOWN_OR_EXPIRED_SESSION")
      );
    }

    function applyRotatedCanary(usedSessionId, usedSeq, rotated, ack, rehs, invalidRes) {
      if (!usedSessionId || !state || state.sessionId !== usedSessionId) return;
      if (rehs) {
        state = null;
        return;
      }
      if (rotated) {
        const sidPref = _ra(_strSlice, usedSessionId, [0, 8]) + ":";
        let ackOk = false;
        let ackSeq = usedSeq;
        if (ack && _ra(_p1, ack, [sidPref])) {
          const parsedSeq = Number(_ra(_strSlice, ack, [sidPref.length]));
          if (Number.isSafeInteger(parsedSeq) && parsedSeq >= usedSeq && parsedSeq >= (state.ackSeq || 0)) {
            ackOk = true;
            ackSeq = parsedSeq;
          }
        }
        // Ignore stale cached X-PS-Next-Canary headers whose ack doesn't match the session or regresses below usedSeq/ackSeq!
        if (ackOk) {
          state.canary = rotated;
          if (ackSeq > (state.ackSeq || 0)) state.ackSeq = ackSeq;
        }
      } else if (invalidRes) {
        state = null;
      }
    }

    function snapshotInteractionSync(method) {
      const upperM = _ra(_pz, _String(method || "GET"), []);
      if (upperM === "GET" || upperM === "HEAD") return null;
      try {
        const vb = getTrustedVeilBreak();
        return vb && typeof vb.getLastInteraction === "function" ? vb.getLastInteraction() : null;
      } catch {
        return null;
      }
    }

    const _reqUrlG=_gp(typeof Request!=="undefined"&&Request.prototype,"url"),_RIK=["cache","credentials","duplex","integrity","keepalive","mode","priority","referrer","referrerPolicy","window"];
    const isReqObj=(v)=>{if(!v||typeof v!=="object")return false;if(typeof Request!=="undefined"&&v instanceof Request)return true;if(_reqUrlG){try{_ra(_reqUrlG,v,[]);return true;}catch{}}try{return _ra(_oTS,v,[])==="[object Request]"&&typeof v.url==="string"&&typeof v.method==="string"&&v.headers!=null;}catch{return false;}};
    function proxySnareFetch(input, init) {
      const sI=init&&typeof init==="object"?init:null;
      let reqUrl;
      try{reqUrl=resolveInputUrl(input);}catch{return origFetch(input,init);}
      if(reqUrl.origin!==window.location.origin||isGuardControlPath(reqUrl.pathname)||!isProtectedPath(reqUrl.pathname))return origFetch(input,init);
      const isReq=isReqObj(input),method=_ra(_pz,_String((sI&&sI.method)||(isReq?input.method:"GET")||"GET"),[]);
      const rawIB=sI?sI.body:undefined,hasEB=rawIB!==undefined&&rawIB!==null;
      if((method==="GET"||method==="HEAD")&&(rawIB!=null||(!hasEB&&isReq&&input.body!==null&&input.body!==undefined))){
        return _p6.reject(new _TypeError("Request with GET/HEAD method cannot have body."));
      }
      const ceF=_q7(),cM=monoNow(),gaC=_q5>=0&&cM>=_q5?_MathMax(0,_MathMin(999_999,_MathRound(cM-_q5))):-1,iSn=snapshotInteractionSync(method);
      const rSig=sI&&"signal" in sI?sI.signal:undefined,hasIS=rSig!==undefined,_pj=hasIS?rSig:(isReq?input.signal:null),eSn=hasEB?snapshotBodySync(rawIB):null;
      return enqueueProtected(async()=>{
        if(_pj&&_pj.aborted)throw mkAbortErr(_pj);
        let bBy,infCt=null;
        if(method==="GET"||method==="HEAD")bBy=_EMPTY_U8;
        else if(hasEB){const fin=await finalizeBody(eSn,_pj);bBy=fin.bytes;infCt=fin.contentType;}
        else if(isReq){
          if(input.bodyUsed)throw new _TypeError("Body is unusable: Body has already been used");
          if(input.body&&typeof input.body.getReader==="function")bBy=await readStreamAbortable(input.body,_pj);
          else if(typeof input.arrayBuffer==="function")bBy=new _Uint8Array(await raceSignal(input.arrayBuffer(),_pj));
          else bBy=_EMPTY_U8;
        }else bBy=_EMPTY_U8;
        const reqRedir=(sI&&sI.redirect)||(isReq?input.redirect:"follow")||"follow";
        const sendOnce=async(tUrl,tMd,tBy,tCt,fRh,preNs=null)=>{
          if(fRh){try{await ensureSession(true,_pj);}catch(e){if(!IS_MONITOR_MODE||(_pj&&_pj.aborted))throw e;}}
          const iH=sI?sI.headers:undefined,_ph=new _Headers(iH!==undefined?iH:(isReq?input.headers:undefined));
          if(tCt&&!(_hdrHas?_ra(_hdrHas,_ph,["content-type"]):_ph.has("content-type"))){
            if(_hdrSet)_ra(_hdrSet,_ph,["content-type",tCt]);else _ph.set("content-type",tCt);
          }
          const needsSign=preNs!==null?preNs:(tUrl.origin===window.location.origin&&!isGuardControlPath(tUrl.pathname)&&isProtectedPath(tUrl.pathname));
          let uSid=null,uSeq=0,monFo=false;
          if(needsSign){
            if(_pj&&_pj.aborted)throw mkAbortErr(_pj);
            try{
              const sg=await signRequestFields(tMd,tUrl.pathname+tUrl.search,tBy,ceF,gaC,iSn,cM,_pj);
              uSid=sg.sessionId;uSeq=sg.seq;const sh=sg.headers;
              for(const hn of["X-PS-Session","X-PS-Seq","X-PS-Ts","X-PS-Nonce","X-PS-Canary","X-PS-Ctx","X-PS-Proof"]){
                if(_hdrSet)_ra(_hdrSet,_ph,[hn,sh[hn]]);else _ph.set(hn,sh[hn]);
              }
            }catch(se){if(IS_MONITOR_MODE&&!(_pj&&_pj.aborted))monFo=true;else throw se;}
          }
          const nI=_objCreate(null);
          if(isReq){
            for(const rk of["credentials","cache","referrer","referrerPolicy","integrity","keepalive","signal"])nI[rk]=input[rk];
            if(input.mode&&input.mode!=="navigate")nI.mode=input.mode;
          }
          let iCa;
          if(sI){
            for(let i=0;i<_RIK.length;i++){
              const k=_RIK[i];
              if(k in sI){const v=sI[k];if(k==="cache")iCa=v;if(v!==undefined)nI[k]=v;}
            }
            const iKs=_pe(sI);
            for(let i=0;i<iKs.length;i++){
              const k=iKs[i];
              if(k!=="__proto__"&&k!=="signal"&&k!=="body"&&k!=="headers"&&k!=="method"&&k!=="redirect"){
                let std=false;for(let j=0;j<_RIK.length;j++){if(_RIK[j]===k){std=true;break;}}
                if(!std){const v=sI[k];if(v!==undefined)nI[k]=v;}
              }
            }
          }
          if(_pj!==null)nI.signal=_pj;else if(hasIS)nI.signal=null;
          nI.method=tMd;nI.headers=_ph;nI.redirect=reqRedir;
          if(needsSign&&!monFo&&iCa===undefined&&(!isReq||!input.cache||input.cache==="default"))nI.cache="no-store";
          if(tMd!=="GET"&&tMd!=="HEAD"&&(tBy.byteLength>0||hasEB||isReq))nI.body=tBy;
          const canonicalTargetUrl=tUrl.origin+tUrl.pathname+tUrl.search;
          if(_pj&&_pj.aborted)throw mkAbortErr(_pj);
          let resp;
          try{resp=await origFetch(canonicalTargetUrl,nI);}catch(e){if(uSid&&state&&state.sessionId===uSid)state=null;throw e;}
          const rH=readRespHeaders(resp),rSt=readRespStatus(resp),rRd=readRespRedirected(resp),rTp=readRespType(resp);
          const nbH=readHdr(rH,"X-PS-Next-Boot");if(nbH)absorbNextBootHdr(nbH);
          const rot=readHdr(rH,"X-PS-Next-Canary"),ack=readHdr(rH,"X-PS-Canary-Ack"),rehs=readHdr(rH,"X-PS-Rehandshake")==="1";
          const desync=Boolean(uSid)&&!rot&&(rSt>=500||(rSt!==403&&rSt!==429&&!ack));
          applyRotatedCanary(uSid,uSeq,rot,ack,rehs,rRd||rTp==="opaqueredirect"||rSt===0||desync);
          return resp;
        };
        let resp=await sendOnce(reqUrl,method,bBy,infCt,false,true),didRh=false,didRd=false;
        while(readRespStatus(resp)===403&&!(_pj&&_pj.aborted)){
          const h4=readRespHeaders(resp);
          if(readHdr(h4,"X-PS-Next-Canary"))break;
          const rhH=readHdr(h4,"X-PS-Rehandshake")==="1",rgH=readHdr(h4,"X-PS-Redirect-Get")==="1";
          let cJ=null;
          if(!rhH){
            const ct=_ra(_pv,_String(readHdr(h4,"content-type")||""),[]);
            if(_ra(_strIncludes,ct,["json"])){try{cJ=await readRespCloneJson(resp);}catch{}if(_pj&&_pj.aborted)throw mkAbortErr(_pj);}
          }
          const isPs=rgH||Boolean(cJ&&cJ.error==="REPEATER_OR_PROXY_BLOCKED"),fU=readRespUrl(resp);
          if(!didRh&&(rhH||shouldRehandshake(resp,cJ))){didRh=true;resp=await sendOnce(reqUrl,method,bBy,infCt,true,true);continue;}
          if(!didRd&&isPs&&reqRedir==="follow"&&readRespRedirected(resp)&&fU){
            didRd=true;
            try{
              const u2=new _URL(fU);
              if(u2.origin===window.location.origin&&!isGuardControlPath(u2.pathname)){
                const pm=method!=="GET"&&method!=="HEAD"&&!rgH,fp=isProtectedPath(u2.pathname);
                state=null;
                resp=await sendOnce(u2,pm?method:(method==="HEAD"?"HEAD":"GET"),pm?bBy:_EMPTY_U8,pm?infCt:null,fp,fp);
                continue;
              }
            }catch(re){if(_pj&&_pj.aborted)throw mkAbortErr(_pj);if(re&&re.name==="AbortError")throw re;}
          }
          break;
        }
        return resp;
      },_pj);
    }

    if (origFetch) {
      window.fetch = proxySnareFetch;
    }

    // Transparently instrument async XMLHttpRequest (Axios, jQuery, Angular HttpClient) via isolated internal XHR
    // Releases reqChain at readyState === 2 (HEADERS_RECEIVED) on non-403 responses so slow downloads never freeze SPA!
    const xhrMeta = _WeakMap ? new _WeakMap() : null;
    const xhrMime = _WeakMap ? new _WeakMap() : null;
    const _wmDel = _WeakMap && _WeakMap.prototype ? _WeakMap.prototype.delete : null;
    const wmGet = (m, k) => (m && _wmGet ? _ra(_wmGet, m, [k]) : undefined);
    const wmSet = (m, k, v) => (m && _wmSet ? _ra(_wmSet, m, [k, v]) : undefined);
    const wmDel = (m, k) => (m && _wmDel ? _ra(_wmDel, m, [k]) : undefined);

    const SHADOWED_XHR_PROPS=["readyState","status","statusText","responseText","response","responseXML","responseURL","getResponseHeader","getAllResponseHeaders"];
    function clearShadowedXhrProps(xhr){for(const p of SHADOWED_XHR_PROPS){try{delete xhr[p];}catch{}}}
    function snapshotShadowedXhrProps(xhr){const s=[];for(const p of SHADOWED_XHR_PROPS){try{const d=_p0(xhr,p);if(d)s.push([p,d]);}catch{}}return s;}
    function restoreShadowedXhrProps(xhr,s){for(let i=0;i<s.length;i++){try{_p8(xhr,s[i][0],s[i][1]);}catch{}}}
    function defXhrProps(xhr,pairs){for(let i=0;i<pairs.length;i+=2){try{_p8(xhr,pairs[i],{value:pairs[i+1],configurable:true});}catch{}}}
    function enterXhrFailDone(xhr,statusCode=0,guard=null,meta=null){
      if(guard&&!guard())return false;
      const tm=meta||wmGet(xhrMeta,xhr);
      if(tm&&tm.doneFailPublished)return true;
      clearShadowedXhrProps(xhr);
      if(origAbort){try{origAbort.call(xhr);}catch{}}
      defXhrProps(xhr,["readyState",4,"status",statusCode,"statusText","","responseURL",""]);
      if(tm){
        if(tm.clearTimer){try{tm.clearTimer();}catch{}tm.clearTimer=null;}
        tm.syncTimeout=null;tm.suppressInner=null;tm.doneFailPublished=true;tm.activeSend=false;tm.queued=false;tm.completed=true;tm.inTerminalEvent=true;
      }
      try{try{xhr.dispatchEvent(new Event("readystatechange"));}catch{}}finally{if(tm)tm.inTerminalEvent=false;}
      return !guard||guard();
    }
    function failXhrCleanly(xhr,statusCode=0,eventName="error",guard=null,meta=null){
      const tm=meta||wmGet(xhrMeta,xhr);
      if(!enterXhrFailDone(xhr,statusCode,guard,tm))return;
      const hadUp=Boolean(tm&&tm.upP&&!tm.upD&&xhr.upload);
      if(tm){if(tm.terminalDispatched)return;tm.terminalDispatched=true;tm.upP=false;tm.inTerminalEvent=true;}
      try{
        if((!guard||guard())&&typeof ProgressEvent!=="undefined"){
          if(hadUp){if(tm)tm.upD=true;try{xhr.upload.dispatchEvent(new ProgressEvent(eventName));if(!guard||guard())xhr.upload.dispatchEvent(new ProgressEvent("loadend"));}catch{}}
          if(!guard||guard()){try{xhr.dispatchEvent(new ProgressEvent(eventName));if(!guard||guard())xhr.dispatchEvent(new ProgressEvent("loadend"));}catch{}}
        }
      }finally{if(tm)tm.inTerminalEvent=false;}
    }
    function mirrorXhrHeaders(target,inner){
      const def=(k,v)=>{try{_p8(target,k,{value:v,configurable:true});}catch{}};
      for(const k of["status","statusText","responseURL"])def(k,inner[k]);
      def("getResponseHeader",(n)=>{try{return inner.getResponseHeader(n);}catch{return null;}});
      def("getAllResponseHeaders",()=>{try{return inner.getAllResponseHeaders();}catch{return "";}});
    }
    function mirrorBodyProps(target,inner,lazy){
      const rt=inner.responseType,setProp=(k,g)=>{try{_p8(target,k,lazy?{get:g,configurable:true}:{value:g(),configurable:true});}catch{}};
      setProp("response",()=>inner.response);
      if(!rt||rt==="text")setProp("responseText",()=>inner.responseText);
      if(!rt||rt==="document")setProp("responseXML",()=>inner.responseXML);
    }
    function mirrorXhrToCaller(target,inner,opId,loadEv=null){
      mirrorXhrHeaders(target,inner);mirrorBodyProps(target,inner,false);
      try{_p8(target,"readyState",{value:4,configurable:true});}catch{}
      const m=wmGet(xhrMeta,target);
      if(m){if(m.clearTimer){try{m.clearTimer();}catch{}m.clearTimer=null;}m.syncTimeout=null;m.suppressInner=null;m.activeSend=false;m.queued=false;m.completed=true;m.inTerminalEvent=true;}
      const pInit=loadEv&&typeof loadEv==="object"?{lengthComputable:Boolean(loadEv.lengthComputable),loaded:Number(loadEv.loaded||0),total:Number(loadEv.total||0)}:undefined;
      try{
        try{target.dispatchEvent(new Event("readystatechange"));}catch{}
        if(wmGet(xhrMeta,target)?.opId!==opId)return;
        if(typeof ProgressEvent!=="undefined"){try{target.dispatchEvent(new ProgressEvent("load",pInit));if(wmGet(xhrMeta,target)?.opId===opId)target.dispatchEvent(new ProgressEvent("loadend",pInit));}catch{}}
      }finally{if(m)m.inTerminalEvent=false;}
    }
    function settleXhrQueue(xhr,prevMeta=null){
      const m=prevMeta||wmGet(xhrMeta,xhr);
      if(!m)return;
      if(m.clearTimer){try{m.clearTimer();}catch{}m.clearTimer=null;}
      m.syncTimeout=null;
      if(m.suppressInner){try{m.suppressInner();}catch{}m.suppressInner=null;}
      if(m.innerXhr){try{origAbort.call(m.innerXhr);}catch{}m.innerXhr=null;}
      if(m.inFlightSessionId){if(state&&state.sessionId===m.inFlightSessionId)state=null;m.inFlightSessionId=null;}
      if(m.releaseQueue){const fn=m.releaseQueue;m.releaseQueue=null;fn();}
    }

    function proxySnareXhrSend(body) {
      const meta = wmGet(xhrMeta, this);
      if (!meta || !meta.url) return origSend.call(this, body);
      const reqUrl = meta.url;
      if (reqUrl.origin !== window.location.origin || isGuardControlPath(reqUrl.pathname) || !isProtectedPath(reqUrl.pathname)) {
        return origSend.call(this, body);
      }
      if (!meta.asyncFlag) {
        ${isStealthMode ? "" : 'try { console.warn("[ProxySnare] Synchronous XMLHttpRequest to protected route cannot be signed asynchronously:", reqUrl.pathname); } catch {}'}
        return origSend.call(this, body);
      }

      const mkStateErr=(fn,msg)=>{try{return typeof DOMException==="function"?new DOMException(msg||("Invalid XHR state for "+fn),"InvalidStateError"):Object.assign(new Error("InvalidStateError"),{name:"InvalidStateError"});}catch{const e=new Error("InvalidStateError");e.name="InvalidStateError";return e;}};
      if(meta.sent||meta.activeSend||meta.queued||meta.synU)throw mkStateErr("send");
      meta.withCredentials=Boolean(this.withCredentials);
      if((!origXhrWithCredsDesc||typeof origXhrWithCredsDesc.set!=="function")&&!this._psWcHooked){
        let ownWc=meta.withCredentials;
        try{_p8(this,"withCredentials",{get(){return ownWc;},set(v){const curM=wmGet(xhrMeta,this),visRs=curM&&typeof this.readyState==="number"?this.readyState:0;if(curM&&curM.isProtected&&(curM.sent||curM.activeSend||curM.queued||curM.completed||(visRs!==0&&visRs!==1)))throw mkStateErr("withCredentials");ownWc=Boolean(v);},enumerable:true,configurable:true});_p8(this,"_psWcHooked",{value:true,configurable:true});}catch{}
      }
      if(!origXhrRespTypeDesc&&_ra(_hasOwn,this,["responseType"])){
        let ownRt=this.responseType;
        try{_p8(this,"responseType",{get(){return ownRt;},set(v){const curM=wmGet(xhrMeta,this),visRs=curM&&typeof this.readyState==="number"?this.readyState:0;if(curM&&(curM.completed||visRs===3||visRs===4))throw mkStateErr("responseType");ownRt=String(v??"");if(curM&&curM.innerXhr&&visRs===2){try{curM.innerXhr.responseType=ownRt;}catch{}}},enumerable:true,configurable:true});}catch{}
      }

      const ceF = _q7();
      const callMono = monoNow();
      const gaC = _q5 >= 0 && callMono >= _q5 ? _MathMax(0, _MathMin(999_999, _MathRound(callMono - _q5))) : -1;
      const iSn = snapshotInteractionSync(meta.method);
      const opId = meta.opId;
      const self = this;
      const isOp = () => wmGet(xhrMeta, self)?.opId === opId;
      const effB = (meta.method === "GET" || meta.method === "HEAD") ? null : body;
      const eSnap = snapshotBodySync(effB);
      const hasUp = Boolean(meta.method !== "GET" && meta.method !== "HEAD" && effB !== null && effB !== undefined);
      const knownUpLen = hasUp
        ? (eSnap.sync && eSnap.bytes ? eSnap.bytes.byteLength : (typeof Blob !== "undefined" && effB instanceof Blob && Number.isFinite(effB.size) ? effB.size : null))
        : null;
      meta.sent = true; meta.activeSend = true; meta.queued = true; meta.completed = false; meta.reqLs = false; meta.upS = false; meta.upP = false; meta.upD = !hasUp;
      const sendStartMono = monoNow();
      let xAbt = false;
      let xTmoId = null;
      let xTimedOut = false;
      const xL = [];
      const xSig = {
        get aborted() { return xAbt; },
        addEventListener(t, fn) { if (t === "abort" && typeof fn === "function") xL.push(fn); },
        removeEventListener(t, fn) { if (t === "abort") { const idx = xL.indexOf(fn); if (idx >= 0) xL.splice(idx, 1); } },
      };
      const clearXhrTmo = () => {
        if (xTmoId !== null && _clearTimeout) {
          try { _ra(_clearTimeout, window, [xTmoId]); } catch {}
          xTmoId = null;
        }
      };
      meta.clearTimer = clearXhrTmo;
      const abortXhrOp = () => {
        clearXhrTmo();
        if (xAbt) return;
        xAbt = true;
        for (const fn of xL.splice(0)) { try { fn(); } catch {} }
      };
      meta.releaseQueue = abortXhrOp;
      const getRemTmoMs = () => {
        let t = 0;
        try { t = Number(self.timeout); } catch { return null; }
        if (!Number.isFinite(t) || t <= 0) return null;
        return _MathMax(0, _MathCeil(t - (monoNow() - sendStartMono)));
      };
      const getInnerTmoMs = () => {
        let t = 0;
        try { t = Number(self.timeout); } catch { return null; }
        if (!Number.isFinite(t) || t <= 0) return null;
        const base = typeof meta.innerStartMono === "number" ? meta.innerStartMono : monoNow();
        return _MathMax(1, _MathCeil((sendStartMono + t) - base));
      };
      const emitUploadLoadstart = (byteLen) => {
        if (!hasUp || !self.upload || meta.upD || meta.upS || typeof ProgressEvent === "undefined") return true;
        meta.upP = true;
        meta.upS = true;
        const known = typeof byteLen === "number" && Number.isFinite(byteLen);
        const total = known && byteLen > 0 ? byteLen : 0;
        try {
          self.upload.dispatchEvent(new ProgressEvent("loadstart", { lengthComputable: total > 0, loaded: 0, total }));
        } catch {}
        return isOp() && !xAbt;
      };
      const fireXhrTimeout = () => {
        clearXhrTmo();
        if (xTimedOut || xAbt || !isOp() || meta.completed || meta.doneFailPublished) return;
        xTimedOut = true;
        meta.syncTimeout = null;
        if (hasUp && self.upload && !meta.upD && !meta.upS) {
          if (!emitUploadLoadstart(null)) return;
        }
        if (meta.suppressInner) {
          try { meta.suppressInner(); } catch {}
          meta.suppressInner = null;
        }
        if (meta.innerXhr) {
          try { origAbort.call(meta.innerXhr); } catch {}
          meta.innerXhr = null;
          meta.innerStartMono = null;
        }
        if (meta.inFlightSessionId) {
          if (state && state.sessionId === meta.inFlightSessionId) state = null;
          meta.inFlightSessionId = null;
        }
        const rq = meta.releaseQueue;
        meta.releaseQueue = null;
        abortXhrOp();
        if (rq && rq !== abortXhrOp) { try { rq(); } catch {} }
        if (isOp()) failXhrCleanly(self, 0, "timeout", isOp, meta);
      };
      const onXhrTmoTick = () => {
        xTmoId = null;
        if (xTimedOut || xAbt || !isOp() || meta.completed || meta.doneFailPublished) return;
        const rem = getRemTmoMs();
        if (rem === null) return;
        if (rem <= 0) {
          fireXhrTimeout();
          return;
        }
        armXhrTmo(false);
      };
      const armXhrTmo = (allowImmediate = true) => {
        clearXhrTmo();
        if (xTimedOut || xAbt || !isOp() || meta.completed || meta.doneFailPublished) return false;
        const rem = getRemTmoMs();
        if (rem === null) return true;
        if (rem <= 0) {
          if (allowImmediate) {
            fireXhrTimeout();
            return false;
          }
          if (_setTimeout) {
            try { xTmoId = _ra(_setTimeout, window, [onXhrTmoTick, 0]); } catch {}
          }
          return true;
        }
        if (_setTimeout) {
          try { xTmoId = _ra(_setTimeout, window, [onXhrTmoTick, _MathMin(2147483647, rem)]); } catch {}
        }
        return true;
      };
      meta.syncTimeout = () => {
        if (xTimedOut || xAbt || !isOp() || meta.completed || meta.doneFailPublished) return;
        const rem = getRemTmoMs();
        if (rem === null) {
          clearXhrTmo();
          if (meta.innerXhr) { try { meta.innerXhr.timeout = 0; } catch {} }
          return;
        }
        if (rem <= 0) {
          armXhrTmo(false);
          return;
        }
        if (meta.innerXhr) {
          const innerTmo = getInnerTmoMs();
          if (innerTmo !== null) { try { meta.innerXhr.timeout = innerTmo; } catch {} }
        }
        armXhrTmo(false);
      };
      if ((!origXhrTimeoutDesc || typeof origXhrTimeoutDesc.set !== "function") && !self._psTmoHooked) {
        try {
          let tVal = self.timeout;
          _p8(self, "timeout", {
            get() { return tVal; },
            set(v) {
              tVal = v;
              const curM = wmGet(xhrMeta, this);
              if (curM && curM.syncTimeout) curM.syncTimeout();
            },
            enumerable: true,
            configurable: true,
          });
          _p8(self, "_psTmoHooked", { value: true, configurable: true });
        } catch {}
      }
      let infCt=null,sSl=null,rQb=null,oQf=null;
      const slR=new _p6((r)=>{sSl=r;}),rSl=()=>{if(sSl){const r=sSl;sSl=null;r();}};
      const qP=enqueueProtected(async()=>{await slR;if(!isOp()||xAbt||!rQb)return;await rQb();},xSig);
      _ra(_nativePromiseThen,qP,[()=>{if(meta.releaseQueue===abortXhrOp)meta.releaseQueue=null;},(err)=>{
        meta.queued=false;if(meta.releaseQueue===abortXhrOp)meta.releaseQueue=null;
        if(xAbt||!isOp()){meta.activeSend=false;return;}
        if(oQf)oQf(err);
      }]);
      if(hasUp&&self.upload&&!meta.upD)meta.upP=true;
      if(typeof ProgressEvent!=="undefined"){
        meta.reqLs=true;meta.inReqLs=true;
        try{self.dispatchEvent(new ProgressEvent("loadstart",{lengthComputable:false,loaded:0,total:0}));}catch{}
        finally{meta.inReqLs=false;}
        if(!isOp()||xAbt){rSl();return;}
        if(hasUp&&self.upload&&!meta.upD&&!meta.upS){meta.upP=true;if(knownUpLen!==null&&!emitUploadLoadstart(knownUpLen)){rSl();return;}}
      }else if(hasUp)meta.upP=true;
      if(!armXhrTmo()){rSl();return;}
      const runAtt=async(tUrl,tMd,tBy,alRh,alRd,fRh,tHB,skipSign=false)=>{
          if (!armXhrTmo()) return;
          const anyR = alRh || alRd;
          const needsSign = !skipSign && tUrl.origin === window.location.origin && !isGuardControlPath(tUrl.pathname) && isProtectedPath(tUrl.pathname);
          let signed = null;
          if (needsSign) {
            try {
              if (fRh) { await ensureSession(true, xSig); if (!isOp() || xAbt) return; }
              signed = await raceSignal(signRequestFields(tMd, tUrl.pathname + tUrl.search, tBy, ceF, gaC, iSn, callMono, xSig), xSig);
            } catch (signErr) {
              if (xAbt || !isOp()) return;
              if (!IS_MONITOR_MODE) throw signErr;
            }
          }
          if (!isOp() || xAbt) return;
          const remBeforeInner = getRemTmoMs();
          if (remBeforeInner !== null && remBeforeInner <= 0) {
            fireXhrTimeout();
            return;
          }
          if (!armXhrTmo()) return;

          meta.queued = false;
          const inner = new OrigXHR();
          meta.innerXhr = inner;
          meta.innerStartMono = monoNow();
          const canonicalXhrUrl = tUrl.origin + tUrl.pathname + tUrl.search;
          const openArgs = [tMd, canonicalXhrUrl, true];
          for (let i = 3; i < 5 && i < meta.openArgs.length; i++) openArgs.push(meta.openArgs[i]);
          origOpen.apply(inner, openArgs);
          try { inner.withCredentials = Boolean(meta.withCredentials); } catch {}
          try { if (self.responseType) inner.responseType = self.responseType; } catch {}
          const initInnerTmo = getInnerTmoMs();
          try { if (initInnerTmo !== null) inner.timeout = initInnerTmo; } catch {}
          try { const ovMime = wmGet(xhrMime, self); if (ovMime !== undefined && origOverrideMime) origOverrideMime.call(inner, ovMime); } catch {}
          for (let i = 0; i < meta.headerEntries.length; i++) {
            const hk = meta.headerEntries[i][0];
            if (hk.toLowerCase().startsWith("x-ps-")) continue;
            try { origSetHdr.call(inner, hk, meta.headerEntries[i][1]); } catch {}
          }
          if (infCt && !meta.headers["content-type"] && tMd !== "GET" && tMd !== "HEAD") {
            try { origSetHdr.call(inner, "Content-Type", infCt); } catch {}
          }
          if (signed) {
            const sh = signed.headers;
            for (const hn of ["X-PS-Session", "X-PS-Seq", "X-PS-Ts", "X-PS-Nonce", "X-PS-Canary", "X-PS-Ctx", "X-PS-Proof"]) _ra(origSetHdr, inner, [hn, sh[hn]]);
          }

          let hMir = false, bMir = false, rtAbt = false, canaryHandled = false, supStrm = false;
          meta.suppressInner = () => { rtAbt = true; };
          const mirS = () => {
            if (!hMir) { hMir = true; mirrorXhrHeaders(self, inner); }
            if (!bMir) { bMir = true; mirrorBodyProps(self, inner, true); }
          };

          if (typeof ProgressEvent !== "undefined") {
            inner.onloadstart = (ev) => {
              if (isOp() && !rtAbt && !xTimedOut && !meta.reqLs) {
                meta.reqLs = true;
                try { self.dispatchEvent(new ProgressEvent("loadstart", ev)); } catch {}
              }
            };
            inner.onprogress = (ev) => {
              if (isOp() && !rtAbt && !xTimedOut && !(canaryHandled ? supStrm : (anyR && readXhrStatus(inner) === 403))) {
                mirS();
                try { self.dispatchEvent(new ProgressEvent("progress", ev)); } catch {}
              }
            };
            const hasUB = Boolean(tMd !== "GET" && tMd !== "HEAD" && tHB);
            if (hasUB && inner.upload && self.upload && !meta.upD) {
              meta.upP = true;
              let upLd = false;
              for (const uEv of ["loadstart", "progress", "load", "loadend", "error", "abort", "timeout"]) {
                inner.upload.addEventListener(uEv, (ev) => {
                  if (rtAbt || xTimedOut || meta.upD) return;
                  if (!isOp()) {
                    if (uEv === "loadend" && upLd && wmGet(xhrMeta, self) === meta) {
                      meta.upD = true;
                      try { self.upload.dispatchEvent(new ProgressEvent("loadend", ev)); } catch {}
                    }
                    return;
                  }
                  if (uEv === "loadstart") { if (meta.upS) return; meta.upS = true; }
                  else if (uEv === "error" || uEv === "abort" || uEv === "timeout") { meta.upP = false; if (!enterXhrFailDone(self, 0, isOp, meta)) return; }
                  else if (uEv === "load") { meta.upP = false; upLd = true; }
                  else if (uEv === "loadend") { meta.upP = false; meta.upD = true; }
                  try { self.upload.dispatchEvent(new ProgressEvent(uEv, ev)); } catch {}
                  if (uEv === "load" && !isOp() && !meta.upD && wmGet(xhrMeta, self) === meta) {
                    meta.upD = true;
                    try { self.upload.dispatchEvent(new ProgressEvent("loadend", ev)); } catch {}
                  }
                });
              }
            }
          }

          let oK = "done", rU = null, rM = "GET", rB = null, rHB = false;
          await new _p6((done) => {
            let qR = false;
            const rel = (k, u = null, m = "GET", b = null, hb = false) => {
              if (qR) return;
              qR = true; oK = k; rU = u; rM = m; rB = b; rHB = hb;
              meta.releaseQueue = null;
              done();
            };
            meta.releaseQueue = () => { abortXhrOp(); rel("aborted"); };
            meta.inFlightSessionId = signed ? signed.sessionId : null;

            const expectedUrl = canonicalXhrUrl;
            let eR2 = false, eR3 = false;
            inner.onreadystatechange = () => {
              if (!isOp()) return;
              const rs = readXhrReadyState(inner), st = readXhrStatus(inner);
              if (rs >= 2 && !canaryHandled) {
                canaryHandled = true; meta.inFlightSessionId = null; if (st !== 0) meta.upP = false;
                let rehs = false, redirGet = false;
                const respUrl = readXhrResponseUrl(inner), rotHdr = readXhrRespHdr(inner, "X-PS-Next-Canary");
                const nbHdr = readXhrRespHdr(inner, "X-PS-Next-Boot"); if (nbHdr) absorbNextBootHdr(nbHdr);
                if (signed) {
                  try {
                    const ack = readXhrRespHdr(inner, "X-PS-Canary-Ack");
                    rehs = readXhrRespHdr(inner, "X-PS-Rehandshake") === "1";
                    redirGet = readXhrRespHdr(inner, "X-PS-Redirect-Get") === "1";
                    const missingCanaryDesync = !rotHdr && (st >= 500 || (st !== 403 && st !== 429 && !ack));
                    applyRotatedCanary(signed.sessionId, signed.seq, rotHdr, ack, rehs, st === 0 || missingCanaryDesync || redirGet || (!rotHdr && respUrl && respUrl !== expectedUrl));
                  } catch {}
                }
                let defR = null;
                if (alRh && st === 403 && rehs) {
                  rtAbt = true; supStrm = true; try { origAbort.call(inner); } catch {} meta.innerXhr = null; meta.innerStartMono = null; rel("rehandshake"); return;
                }
                if (alRd && st === 403 && !rotHdr && (redirGet || (respUrl && respUrl !== expectedUrl))) {
                  try {
                    const fUrl = new _URL(respUrl || expectedUrl, baseHref());
                    const rCt = _ra(_pv, _String(readXhrRespHdr(inner, "content-type") || ""), []);
                    const isJ = _ra(_strIncludes, rCt, ["json"]);
                    const isPs = redirGet || readXhrRespHdr(inner, "X-PS-Denied") === "1";
                    if (fUrl.origin === window.location.origin && !isGuardControlPath(fUrl.pathname)) {
                      if (isPs) {
                        const isMut = tMd !== "GET" && tMd !== "HEAD", preserveMutate = isMut && !redirGet;
                        state = null; rtAbt = true; supStrm = true; try { origAbort.call(inner); } catch {} meta.innerXhr = null; meta.innerStartMono = null;
                        rel("redirect", fUrl, preserveMutate ? tMd : (tMd === "HEAD" ? "HEAD" : "GET"), preserveMutate ? tBy : _EMPTY_U8, preserveMutate ? tHB : false);
                        return;
                      } else if (isJ) { defR = fUrl; supStrm = true; }
                    }
                  } catch {}
                }
                if (defR) {
                  inner._psDeferRedir = defR;
                } else if (st !== 0) {
                  meta.upD = true;
                  rel("streaming");
                  if (!eR2) {
                    eR2 = true;
                    if (!hMir) { hMir = true; mirrorXhrHeaders(self, inner); }
                    try { _p8(self, "readyState", { value: 2, configurable: true }); self.dispatchEvent(new Event("readystatechange")); } catch {}
                    if (isOp()) {
                      try { if (self.responseType !== inner.responseType) inner.responseType = self.responseType; } catch {}
                    }
                  }
                }
              }
              if (rs === 3 && st !== 0 && !rtAbt && !supStrm) {
                if (!eR3) { eR3 = true; mirS(); }
                try { _p8(self, "readyState", { value: 3, configurable: true }); self.dispatchEvent(new Event("readystatechange")); } catch {}
              }
            };
            inner.onload = (ev) => {
              if (rtAbt) return;
              meta.inFlightSessionId = null; meta.innerXhr = null; meta.innerStartMono = null;
              if (alRd && inner._psDeferRedir && readXhrStatus(inner) === 403) {
                let mPs = false;
                try {
                  if (inner.responseType === "json") mPs = Boolean(inner.response && inner.response.error === "REPEATER_OR_PROXY_BLOCKED");
                  else if (!inner.responseType || inner.responseType === "text") {
                    if (typeof inner.responseText === "string" && _ra(_strIncludes, inner.responseText, ["REPEATER_OR_PROXY_BLOCKED"])) {
                      const parsed403 = _ra(_jsonParse, JSON, [inner.responseText]);
                      mPs = Boolean(parsed403 && parsed403.error === "REPEATER_OR_PROXY_BLOCKED");
                    }
                  }
                } catch {}
                if (mPs) {
                  const isMut = tMd !== "GET" && tMd !== "HEAD";
                  state = null;
                  rel("redirect", inner._psDeferRedir, isMut ? tMd : (tMd === "HEAD" ? "HEAD" : "GET"), isMut ? tBy : _EMPTY_U8, isMut ? tHB : false);
                  return;
                }
              }
              rel("done");
              if (!eR2 && isOp()) {
                eR2 = true;
                if (!hMir) { hMir = true; mirrorXhrHeaders(self, inner); }
                try { _p8(self, "readyState", { value: 2, configurable: true }); self.dispatchEvent(new Event("readystatechange")); } catch {}
              }
              if (isOp()) mirrorXhrToCaller(self, inner, opId, ev);
            };
            const onF = (ev) => () => {
              if (rtAbt) return;
              meta.inFlightSessionId = null; meta.innerXhr = null; meta.innerStartMono = null;
              if (!canaryHandled && signed && state && state.sessionId === signed.sessionId) state = null;
              rel(ev);
              if (isOp()) failXhrCleanly(self, 0, ev, isOp, meta);
            };
            inner.onerror = onF("error"); inner.ontimeout = onF("timeout");
            origSend.call(inner, tMd !== "GET" && tMd !== "HEAD" && tHB ? tBy : null);
          });

          if (!isOp() || xAbt) return;
          if (oK === "rehandshake") { meta.releaseQueue = abortXhrOp; await runAtt(tUrl, tMd, tBy, false, alRd, true, tHB); }
          else if (oK === "redirect" && rU) { meta.releaseQueue = abortXhrOp; await runAtt(rU, rM || "GET", rB || _EMPTY_U8, false, false, isProtectedPath(rU.pathname), rHB); }
      };

      rQb=async()=>{
        if(!isOp()||xAbt)return;
        const {bytes:bBytes,contentType:bodyCt}=await raceSignal(finalizeBody(eSnap,xSig),xSig);
        infCt=bodyCt;if(!isOp()||xAbt)return;
        if(!hasUp){meta.upP=false;meta.upD=true;}else if(!meta.upD){
          meta.upP=true;
          if(!meta.upS&&self.upload&&typeof ProgressEvent!=="undefined"&&!emitUploadLoadstart(bBytes?bBytes.byteLength:0))return;
        }
        await runAtt(reqUrl,meta.method,bBytes,true,true,false,hasUp);
      };
      oQf=(err)=>{
        if(IS_MONITOR_MODE&&isOp()){
          const remFb=getRemTmoMs();if(remFb!==null&&remFb<=0){fireXhrTimeout();return;}
          _ra(_nativePromiseThen,runAtt(reqUrl,meta.method,eSnap.sync?eSnap.bytes:body,false,false,false,hasUp,true),[()=>{},(fbErr)=>{
            if(xAbt||!isOp()){meta.activeSend=false;return;}
            settleXhrQueue(self);${isStealthMode ? "" : 'try{console.error("[ProxySnare] Monitor fallback XHR failed:",fbErr);}catch{}'}
            if(isOp())failXhrCleanly(self,0,"error",isOp,meta);else meta.activeSend=false;
          }]);return;
        }
        settleXhrQueue(self);${isStealthMode ? "" : 'try{console.error("[ProxySnare] Failed to sign XMLHttpRequest:",err);}catch{}'}
        if(isOp())failXhrCleanly(self,0,"error",isOp,meta);else meta.activeSend=false;
      };
      rSl();
    }

    const origXhrTimeoutDesc=hasXhr?_p0(XMLHttpRequest.prototype,"timeout"):null,origXhrRespTypeDesc=hasXhr?_p0(XMLHttpRequest.prototype,"responseType"):null,origXhrWithCredsDesc=hasXhr?_p0(XMLHttpRequest.prototype,"withCredentials"):null;
    const mkXhrErr=(m)=>(typeof DOMException==="function"?new DOMException(m,"InvalidStateError"):Object.assign(new Error("InvalidStateError"),{name:"InvalidStateError"}));
    if(hasXhr){
      if(origXhrWithCredsDesc&&typeof origXhrWithCredsDesc.set==="function"&&origXhrWithCredsDesc.configurable!==false){
        try{_p8(XMLHttpRequest.prototype,"withCredentials",{get:origXhrWithCredsDesc.get,set(v){const m=wmGet(xhrMeta,this),visRs=m&&typeof this.readyState==="number"?this.readyState:0;if(m&&m.isProtected&&(m.sent||m.activeSend||m.queued||m.completed||(visRs!==0&&visRs!==1)))throw mkXhrErr("Invalid XHR state for withCredentials.");_ra(origXhrWithCredsDesc.set,this,[Boolean(v)]);},enumerable:Boolean(origXhrWithCredsDesc.enumerable),configurable:true});}catch{}
      }
      if(origXhrTimeoutDesc&&typeof origXhrTimeoutDesc.set==="function"&&origXhrTimeoutDesc.configurable!==false){
        try{_p8(XMLHttpRequest.prototype,"timeout",{get:origXhrTimeoutDesc.get,set(v){_ra(origXhrTimeoutDesc.set,this,[v]);const m=wmGet(xhrMeta,this);if(m&&m.syncTimeout)m.syncTimeout();},enumerable:Boolean(origXhrTimeoutDesc.enumerable),configurable:true});}catch{}
      }
      if(origXhrRespTypeDesc&&typeof origXhrRespTypeDesc.set==="function"&&origXhrRespTypeDesc.configurable!==false){
        try{_p8(XMLHttpRequest.prototype,"responseType",{get:origXhrRespTypeDesc.get,set(v){const m=wmGet(xhrMeta,this),visRs=m&&typeof this.readyState==="number"?this.readyState:0;if(m&&(m.completed||visRs===3||visRs===4))throw mkXhrErr("Invalid XHR state for responseType.");_ra(origXhrRespTypeDesc.set,this,[v]);if(m&&m.innerXhr&&visRs===2){try{m.innerXhr.responseType=this.responseType;}catch{}}},enumerable:Boolean(origXhrRespTypeDesc.enumerable),configurable:true});}catch{}
      }
      XMLHttpRequest.prototype.open=function proxySnareXhrOpen(method,url,asyncFlag){
        const prev=wmGet(xhrMeta,this),savedShadowed=snapshotShadowedXhrProps(this),visibleRsBefore=typeof this.readyState==="number"?this.readyState:0;
        const nonOpenVis=Boolean(prev&&(prev.completed||prev.synU||visibleRsBefore!==1)),opId=(prev?prev.opId:0)+1,effAsync=arguments.length<3?true:Boolean(asyncFlag);
        let resolvedUrl=null;try{resolvedUrl=new _URL(String(url||""),baseHref());}catch{}
        const nextMeta={opId,openArgs:Array.prototype.slice.call(arguments),headerEntries:[],headers:Object.create(null),method:String(method||"GET").toUpperCase(),url:resolvedUrl,isProtected:Boolean(resolvedUrl&&resolvedUrl.origin===window.location.origin&&!isGuardControlPath(resolvedUrl.pathname)&&isProtectedPath(resolvedUrl.pathname)),asyncFlag:effAsync,withCredentials:false,sent:false,activeSend:false,queued:false,completed:false,synU:false,reqLs:false,upS:false,upP:false,upD:false,inFlightSessionId:null,innerXhr:null,releaseQueue:null};
        clearShadowedXhrProps(this);
        const nativeRsBefore=typeof this.readyState==="number"?this.readyState:0,needSyntheticOpened=nonOpenVis&&nativeRsBefore===1;
        wmSet(xhrMeta,this,nextMeta);
        let res;
        try{res=origOpen.apply(this,arguments);}catch(err){if(prev)wmSet(xhrMeta,this,prev);else wmDel(xhrMeta,this);restoreShadowedXhrProps(this,savedShadowed);throw err;}
        if(prev){prev.activeSend=false;prev.upP=false;settleXhrQueue(this,prev);}
        if(needSyntheticOpened&&wmGet(xhrMeta,this)===nextMeta){try{this.dispatchEvent(new Event("readystatechange"));}catch{}}
        return res;
      };
      XMLHttpRequest.prototype.setRequestHeader=function proxySnareXhrSetHdr(name,val){
        const m=wmGet(xhrMeta,this);
        if(m&&(m.synU||m.sent))throw mkXhrErr("The object's state must be OPENED.");
        const res=origSetHdr.call(this,name,val);
        if(m){m.headers[String(name).toLowerCase()]=true;m.headerEntries.push([String(name),String(val)]);}
        return res;
      };
      if(origOverrideMime){
        XMLHttpRequest.prototype.overrideMimeType=function proxySnareXhrOverrideMime(mime){
          const m=wmGet(xhrMeta,this),visRs=m&&typeof this.readyState==="number"?this.readyState:0;
          if(m&&(m.completed||visRs===3||visRs===4))throw mkXhrErr("Invalid XHR state for overrideMimeType.");
          if(arguments.length<1)return origOverrideMime.apply(this,arguments);
          const mimeStr=String(mime),res=origOverrideMime.call(this,mimeStr);
          wmSet(xhrMime,this,mimeStr);
          if(m&&m.innerXhr)origOverrideMime.call(m.innerXhr,mimeStr);
          return res;
        };
      }
      XMLHttpRequest.prototype.abort=function proxySnareXhrAbort(){
        clearShadowedXhrProps(this);
        const m=wmGet(xhrMeta,this),inFailFinish=Boolean(m&&m.doneFailPublished&&!m.terminalDispatched),wasActive=Boolean(m&&!m.completed&&!m.doneFailPublished&&(m.activeSend||m.queued||m.innerXhr));
        const hadPendingUpload=Boolean(wasActive&&m&&m.upP&&!m.upD&&this.upload),inTerm=Boolean(m&&(m.inTerminalEvent||inFailFinish)),wasDone=Boolean(m&&(inTerm||m.completed||m.synU));
        let abortOpId=0;
        if(m){if(wasActive||!inTerm)m.opId+=1;abortOpId=m.opId;m.activeSend=false;m.queued=false;m.upP=false;if(!inFailFinish)m.completed=false;if(wasDone&&!wasActive){m.sent=false;m.synU=true;}}
        if(!inFailFinish)settleXhrQueue(this);
        const res=origAbort.call(this);
        if(wasDone&&!wasActive)defXhrProps(this,["readyState",0,"status",0]);
        if(wasActive){
          const sameAbortOp=()=>wmGet(xhrMeta,this)===m&&m.opId===abortOpId;
          defXhrProps(this,["readyState",4,"status",0,"statusText","","responseURL",""]);
          m.inTerminalEvent=true;
          try{
            if(typeof Event!=="undefined"){try{this.dispatchEvent(new Event("readystatechange"));}catch{}}
            if(hadPendingUpload&&sameAbortOp()&&typeof ProgressEvent!=="undefined"){
              if(!m.upS&&!m.inReqLs){m.upS=true;try{this.upload.dispatchEvent(new ProgressEvent("loadstart",{lengthComputable:false,loaded:0,total:0}));}catch{}}
              if(sameAbortOp()){m.upD=true;try{this.upload.dispatchEvent(new ProgressEvent("abort"));}catch{}if(sameAbortOp()){try{this.upload.dispatchEvent(new ProgressEvent("loadend"));}catch{}}}
            }
            if(sameAbortOp()&&typeof ProgressEvent!=="undefined"){try{this.dispatchEvent(new ProgressEvent("abort"));}catch{}if(sameAbortOp()){try{this.dispatchEvent(new ProgressEvent("loadend"));}catch{}}}
          }finally{m.inTerminalEvent=false;}
          if(sameAbortOp()){m.sent=false;m.synU=true;defXhrProps(this,["readyState",0,"status",0]);}
        }
        return res;
      };

      XMLHttpRequest.prototype.send = proxySnareXhrSend;
    }

    ${isStealthMode ? "" : `const psApi = _objFreeze({
      // Never expose internal session state, HMAC CryptoKey, sessionId, or rotating canary!
      ready: () => enqueueProtected(() => _reflectApply(_nativePromiseThen, ensureSession(false), [() => true])),
      detectCdpActive: () => detectCdpActive(true),
      guardHash: () => computeRuntimeGuardHash(true),
      version: VERSION,
    });
    try {
      _defData(window, "ProxySnare", psApi, false, false, true);
    } catch {}`}
  }/*__PS_GUARD_MAIN_END__*/
  __psGuardMain(INITIAL_BOOT_INLINE);
})();
`);
  return isStealthMode ? mangleStealthGuard(generated, mangleSeed) : generated;
}

module.exports = { buildBrowserGuardScript, computeGuardIntegrity, escapeInlineJson };
