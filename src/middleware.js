"use strict";

const crypto = require("node:crypto");
const http = require("node:http");
const https = require("node:https");
const net = require("node:net");
const querystring = require("node:querystring");
const { Readable } = require("node:stream");
const zlib = require("node:zlib");
const {
  PROXY_LEAK_HEADERS,
  createProxySnareEngine,
  normalizePathname,
  CLEAN_ASCII_PATH_RE,
  stripSchemeAndAuthority,
  normalizeHostDefaultPort,
  parseHttpOriginHost,
  parseBrowserMajorChrome,
  parseBrowserMajorFirefox,
  isCliOrProxyUa,
  isAiCrawlerRequest,
  countDuplicateSensitiveHeaders,
  evaluatePreBodyMinScore,
  sha256Hex,
  safeEqualHex,
} = require("./detector.js");
const { buildBrowserGuardScript, computeGuardIntegrity, escapeInlineJson } = require("./browser-guard.js");

const EMPTY_BUF = Buffer.alloc(0);

const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "proxy-connection",
  "te",
  "trailer",
  "trailers",
  "transfer-encoding",
  "upgrade",
]);

const PROTECTED_FROM_CONN_STRIP = new Set([
  "host",
  "authorization",
  "cookie",
  "forwarded",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-forwarded-proto",
  "x-real-ip",
  "cf-connecting-ip",
  "true-client-ip",
]);

const PROXY_HANDSHAKE_LEAK_HEADERS = PROXY_LEAK_HEADERS;

function stripHopByHop(headers, { isRequest = false } = {}) {
  const out = {};
  if (!headers || typeof headers !== "object") return out;
  let connTokens = null;
  const connVal = !isRequest ? headers.connection : undefined;
  if (typeof connVal === "string" && connVal) {
    for (const tok of connVal.split(",")) {
      const t = tok.trim().toLowerCase();
      if (t && !PROTECTED_FROM_CONN_STRIP.has(t) && !t.startsWith("x-auth-") && !t.startsWith("cf-")) {
        if (!connTokens) connTokens = new Set();
        connTokens.add(t);
      }
    }
  }
  for (const k in headers) {
    if (!Object.prototype.hasOwnProperty.call(headers, k)) continue;
    const kl = k.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(kl) || (connTokens && connTokens.has(kl))) continue;
    out[k] = headers[k];
  }
  return out;
}

function escapeHtmlAttr(s) {
  return String(s).replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function isLoopbackIpAddr(ip) {
  if (!ip) return false;
  const clean = ip.startsWith("::ffff:") ? ip.slice(7) : ip;
  return clean === "::1" || (net.isIPv4(clean) && clean.startsWith("127."));
}

function isExpressPeerTrusted(req, socketRemote) {
  if (!req?.app || typeof req.app.get !== "function") return false;
  const rawTp = req.app.get("trust proxy");
  if (!rawTp) return false;
  const tpFn = req.app.get("trust proxy fn");
  if (typeof tpFn === "function") {
    if (!socketRemote) return false;
    try { return Boolean(tpFn(socketRemote, 0)); } catch { return false; }
  }
  if (typeof rawTp === "function") {
    if (!socketRemote) return false;
    try { return Boolean(rawTp(socketRemote, 0)); } catch { return false; }
  }
  if (rawTp === true) return true;
  if (typeof rawTp === "number") return Number.isFinite(rawTp) && rawTp > 0;
  if (typeof rawTp === "string" && rawTp.trim().toLowerCase() === "loopback") {
    return isLoopbackIpAddr(socketRemote);
  }
  return false;
}

function isTrustworthyOriginRequest(req, fromTrustedProxy) {
  const xfp = fromTrustedProxy
    ? String(req?.headers?.["x-forwarded-proto"] || "").split(",", 1)[0].trim().toLowerCase()
    : "";
  if (xfp === "https") return true;
  if (xfp !== "http" && req?.socket?.encrypted) return true;
  const xfh = fromTrustedProxy
    ? String(req?.headers?.["x-forwarded-host"] || "").split(",", 1)[0].trim().toLowerCase()
    : "";
  const host = xfh || String(req?.headers?.["host"] || "").trim().toLowerCase();
  if (!host) return true;
  let bare = "";
  if (host.startsWith("[")) {
    const rb = host.indexOf("]");
    if (rb <= 1) return false;
    bare = host.slice(1, rb);
  } else {
    bare = host.split(":", 1)[0];
  }
  if (!bare) return true;
  if (bare.endsWith(".") && !bare.endsWith("..")) bare = bare.slice(0, -1);
  if (bare === "localhost" || bare.endsWith(".localhost")) return true;
  if (net.isIPv4(bare)) return bare.startsWith("127.");
  if (net.isIPv6(bare)) {
    try {
      return new URL(`http://[${bare}]/`).hostname === "[::1]";
    } catch {
      return false;
    }
  }
  return false;
}

function readRequestBody(req, maxBytes = 1024 * 1024, timeoutMs = 15_000) {
  if (req.readableEnded) {
    return Promise.resolve(Buffer.alloc(0));
  }
  if (req.aborted || (req.destroyed && !req.complete) || req.errored) {
    return Promise.reject(Object.assign(new Error("REQUEST_ABORTED"), { statusCode: 400 }));
  }
  const clRaw = req.headers && req.headers["content-length"];
  if (typeof clRaw === "string" && /^\d+$/.test(clRaw.trim())) {
    const clNum = Number(clRaw.trim());
    if (Number.isFinite(clNum) && clNum > maxBytes) {
      return Promise.reject(Object.assign(new Error("BODY_TOO_LARGE"), { statusCode: 413 }));
    }
  }
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;
    let timer = null;

    const finish = (err, val) => {
      if (settled) return;
      settled = true;
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      if (typeof req.removeListener === "function") {
        req.removeListener("data", onData);
        req.removeListener("end", onEnd);
        req.removeListener("error", onError);
        req.removeListener("aborted", onAborted);
        req.removeListener("close", onClose);
      }
      if (err) reject(err);
      else resolve(val);
    };

    const onData = (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        if (typeof req.pause === "function") req.pause();
        finish(Object.assign(new Error("BODY_TOO_LARGE"), { statusCode: 413 }));
        return;
      }
      chunks.push(chunk);
    };
    const onEnd = () => finish(null, chunks.length === 0 ? Buffer.alloc(0) : chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, total));
    const onError = (err) => finish(err);
    const onAborted = () => finish(Object.assign(new Error("REQUEST_ABORTED"), { statusCode: 400 }));
    const onClose = () => {
      if (!req.complete) finish(Object.assign(new Error("REQUEST_ABORTED"), { statusCode: 400 }));
    };

    if (typeof req.on !== "function") {
      finish(new TypeError("REQUEST_STREAM_UNREADABLE"));
      return;
    }
    try {
      req.on("data", onData);
      req.on("end", onEnd);
      req.on("error", onError);
      req.on("aborted", onAborted);
      req.on("close", onClose);
    } catch (attachErr) {
      finish(attachErr);
      return;
    }

    if (Number.isFinite(timeoutMs) && timeoutMs > 0) {
      timer = setTimeout(() => {
        if (typeof req.pause === "function") req.pause();
        finish(Object.assign(new Error("REQUEST_BODY_TIMEOUT"), { statusCode: 408 }));
      }, timeoutMs);
    }
  });
}

function sendJsonRaw(res, status, obj, extraHeaders = {}, isHead = false, req = null) {
  if (res.headersSent || res.writableEnded) return;
  const closeUnread =
    status >= 400 &&
    req &&
    (req.httpVersionMajor === undefined || req.httpVersionMajor < 2) &&
    !req.complete &&
    !req.readableEnded &&
    hasRequestBodyHeader(req.headers);
  const payload = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Content-Length": Buffer.byteLength(payload),
    ...(closeUnread ? { Connection: "close" } : {}),
    ...extraHeaders,
  });
  if (isHead) res.end();
  else res.end(payload);
}

const sendJson = sendJsonRaw;

function validateHandshakeClientHeaders(
  req,
  mode,
  { requireScriptDest = false, fromTrustedProxy = undefined, blockAiCrawlers = true } = {}
) {
  const headers = req.headers || {};
  const sfs = String(headers["sec-fetch-site"] || "").trim().toLowerCase();
  const sfm = String(headers["sec-fetch-mode"] || "").trim().toLowerCase();
  const sfd = String(headers["sec-fetch-dest"] || "").trim().toLowerCase();
  const conn = String(headers["connection"] || "").trim().toLowerCase();
  const acceptLang = String(headers["accept-language"] || "").trim();
  const ua = String(headers["user-agent"] || "");
  const secChUa = String(headers["sec-ch-ua"] || "");
  const origin = String(headers["origin"] || "").trim();
  const host = String(headers["host"] || "").trim().toLowerCase();

  const remoteRaw = String(req?.socket?.remoteAddress || req?.ip || "").trim();
  // Respect explicit fromTrustedProxy computed from engine.trustedProxies allowlist (never override allowlist with coarse Express trust proxy!)
  const effectiveTrustedProxy =
    fromTrustedProxy !== undefined
      ? Boolean(fromTrustedProxy)
      : isExpressPeerTrusted(req, String(req?.socket?.remoteAddress || "").trim());

  if (hasDuplicateHostOrCl(req.rawHeaders)) {
    return { ok: false, status: 403, error: "DUPLICATE_HEADER_SMUGGLING" };
  }
  if (sfs.includes("cross-site")) {
    return { ok: false, status: 403, error: "CROSS_SITE_HANDSHAKE_DENIED" };
  }
  if (origin) {
    const originHost = parseHttpOriginHost(origin);
    if (!originHost) {
      return { ok: false, status: 403, error: "INVALID_ORIGIN_DENIED" };
    }
    const normHost = host ? normalizeHostDefaultPort(host) : "";
    const xfhFirst = effectiveTrustedProxy
      ? normalizeHostDefaultPort(String(headers["x-forwarded-host"] || "").split(",", 1)[0] || "")
      : "";
    if ((!normHost || originHost !== normHost) && (!xfhFirst || originHost !== xfhFirst)) {
      return { ok: false, status: 403, error: "CROSS_ORIGIN_HANDSHAKE_DENIED" };
    }
  }

  if (mode === "strict" || mode === "balanced" || mode === "paranoid") {
    if (headers["content-length"] && headers["transfer-encoding"]) {
      return { ok: false, status: 403, error: "CL_TE_SMUGGLING" };
    }
    if (
      String(headers["x-http-method-override"] || "").trim() ||
      String(headers["x-method-override"] || "").trim() ||
      String(headers["x-http-method"] || "").trim()
    ) {
      return { ok: false, status: 403, error: "METHOD_OVERRIDE_DENIED" };
    }
    for (const ph of PROXY_HANDSHAKE_LEAK_HEADERS) {
      if (headers[ph] !== undefined) {
        return { ok: false, status: 403, error: "PROXY_HEADER_DENIED" };
      }
    }
    if (blockAiCrawlers && isAiCrawlerRequest(headers)) {
      return { ok: false, status: 403, error: "AI_CRAWLER_OR_SCRAPER_DENIED" };
    }
    if (isCliOrProxyUa(ua, secChUa)) {
      return { ok: false, status: 403, error: "NON_BROWSER_HANDSHAKE_DENIED" };
    }
    const secChPlat = String(headers["sec-ch-ua-platform"] || "").replace(/"/g, "").trim().toLowerCase();
    if (secChPlat) {
      const uaLinux = ua.includes("Linux") && !ua.includes("Android");
      const uaWin = ua.includes("Windows NT");
      const uaMac = ua.includes("Macintosh");
      if (
        (uaLinux && (secChPlat === "windows" || secChPlat === "macos")) ||
        (uaWin && (secChPlat === "linux" || secChPlat === "macos")) ||
        (uaMac && (secChPlat === "windows" || secChPlat === "linux"))
      ) {
        return { ok: false, status: 403, error: "OS_HEADER_CONTRADICTION" };
      }
    }
    const claimsModern = parseBrowserMajorChrome(ua) >= 80 || parseBrowserMajorFirefox(ua) >= 90;
    if (claimsModern) {
      if (!sfs || (sfs !== "same-origin" && sfs !== "same-site") || !sfm) {
        return { ok: false, status: 403, error: "FETCH_METADATA_REQUIRED" };
      }
      if (requireScriptDest && sfd !== "script") {
        return { ok: false, status: 403, error: "SCRIPT_FETCH_DEST_REQUIRED" };
      }
      if (!acceptLang) {
        return { ok: false, status: 403, error: "ACCEPT_LANGUAGE_REQUIRED" };
      }
      if (mode !== "balanced" && !effectiveTrustedProxy && conn === "close" && remoteRaw) {
        return { ok: false, status: 403, error: "REPEATER_CONNECTION_CLOSE" };
      }
    }
  }

  return { ok: true };
}

function hasDuplicateHostOrCl(rawHeaders) {
  if (!Array.isArray(rawHeaders) || rawHeaders.length === 0) return false;
  const { hostCount, clCount } = countDuplicateSensitiveHeaders(rawHeaders, null, null);
  return hostCount > 1 || clCount > 1;
}

function hasRequestBodyHeader(headers) {
  if (!headers) return false;
  if (headers["transfer-encoding"]) return true;
  const clRaw = headers["content-length"];
  const clTrim = Array.isArray(clRaw) ? clRaw.join(",").trim() : String(clRaw ?? "").trim();
  return clTrim !== "" && !/^0+$/.test(clTrim);
}

function isHtmlBootstrapNavigation(
  req,
  { blockAiCrawlers = true, fromTrustedProxy = false, strictConnectionCheck = true, precheckedClean = false, skipCliCheck = false, disallowIframeBoot = false } = {}
) {
  const headers = req.headers || {};
  if (req.method !== "GET") return false;
  const accept = String(headers["accept"] || "").toLowerCase();
  const sfm = String(headers["sec-fetch-mode"] || "").trim().toLowerCase();
  const sfd = String(headers["sec-fetch-dest"] || "").trim().toLowerCase();
  const sfs = String(headers["sec-fetch-site"] || "").trim().toLowerCase();
  const ua = String(headers["user-agent"] || "");
  if (!accept.includes("text/html")) return false;
  if (hasRequestBodyHeader(headers)) return false;
  if (headers["x-original-url"] || headers["x-rewrite-url"]) return false;
  const claimsModern = parseBrowserMajorChrome(ua) >= 80 || parseBrowserMajorFirefox(ua) >= 90;
  if (claimsModern || sfm || sfd) {
    const validDest = disallowIframeBoot
      ? sfd === "document"
      : (sfd === "document" || (sfd === "iframe" && (sfs === "same-origin" || sfs === "same-site")));
    if (sfm !== "navigate" || !validDest) return false;
  }
  if (claimsModern && strictConnectionCheck && !fromTrustedProxy && String(headers["connection"] || "").trim().toLowerCase() === "close") return false;
  if (!precheckedClean && hasDuplicateHostOrCl(req.rawHeaders)) return false;
  if (!skipCliCheck && isCliOrProxyUa(ua, headers["sec-ch-ua"])) return false;
  if (!precheckedClean && blockAiCrawlers && isAiCrawlerRequest(headers)) return false;
  if (!precheckedClean && PROXY_HANDSHAKE_LEAK_HEADERS.some((h) => headers[h] !== undefined)) return false;
  return true;
}

/**
 * Plug-and-play middleware for raw Node `http.createServer`, Express, or Connect.
 * Serves static SRI-pinned `/__proxysnare/guard.js`, `/__proxysnare/boot`,
 * ECDSA-authenticated `/__proxysnare/handshake` (`PS_ECDH_V2`), and `/__proxysnare/health`.
 */
function createProxySnareMiddleware(options = {}) {
  const basePath = String(options.basePath || "/__proxysnare").replace(/\/+$/, "") || "/__proxysnare";
  const guardRoutePath = `${basePath}/guard.js`;
  const healthRoutePath = `${basePath}/health`;
  const bootRoutePath = `${basePath}/boot`;
  const handshakeRoutePath = `${basePath}/handshake`;
  const exposeDebugHeaders = options.exposeDebugHeaders !== false;
  const silentReject = Boolean(options.silentReject);
  const pickSilentRecoveryHeaders = (extraHeaders) => {
    const out = {};
    if (!extraHeaders || typeof extraHeaders !== "object") return out;
    for (const [k, v] of Object.entries(extraHeaders)) {
      const kl = k.toLowerCase();
      if (kl === "retry-after" || kl === "x-ps-rehandshake" || kl === "x-ps-redirect-get" || kl === "x-ps-next-boot") {
        out[k] = v;
      }
    }
    return out;
  };
  const sendJson = silentReject
    ? (res, status, obj, extraHeaders = {}, isHead = false, req = null) => {
        if (status >= 400) {
          if (res.headersSent || res.writableEnded) return;
          const closeUnread =
            req &&
            (req.httpVersionMajor === undefined || req.httpVersionMajor < 2) &&
            !req.complete &&
            !req.readableEnded &&
            hasRequestBodyHeader(req.headers);
          res.writeHead(status, {
            "Cache-Control": "no-store",
            "Content-Length": 0,
            ...pickSilentRecoveryHeaders(extraHeaders),
            ...(closeUnread ? { Connection: "close" } : {}),
          });
          res.end();
          return;
        }
        return sendJsonRaw(res, status, obj, extraHeaders, isHead, req);
      }
    : sendJsonRaw;
  const verifyBrowserIntegrity =
    typeof options.verifyBrowserIntegrity === "function" ? options.verifyBrowserIntegrity : null;
  const requireVeilBreak =
    options.requireVeilBreak !== undefined
      ? Boolean(options.requireVeilBreak)
      : typeof options.verifyBrowserIntegrity === "function";
  const isReverseProxy = Boolean(options._reverseProxy);
  const disableBootEndpoint = Boolean(options.disableBootEndpoint);
  const enforceScriptFetchDest = Boolean(options.enforceScriptFetchDest);
  const disallowIframeBoot = Boolean(options.disallowIframeBoot);
  const requireScriptReferer = Boolean(options.requireScriptReferer);
  const requireScriptSecChUa = Boolean(options.requireScriptSecChUa);
  const scriptPathsSet = new Set(
    Array.isArray(options.scriptPaths)
      ? options.scriptPaths.map((p) => normalizePathname(String(p || "")).toLowerCase()).filter(Boolean)
      : []
  );
  const honeytrapPrefixes = Array.isArray(options.honeytrapPrefixes)
    ? options.honeytrapPrefixes.map((p) => String(p || "").replace(/\/+$/, "") + "/")
    : [];
  const bodyReadTimeoutMs = Number.isFinite(options.bodyReadTimeoutMs) && options.bodyReadTimeoutMs > 0 ? options.bodyReadTimeoutMs : 15_000;
  const parseReqBody = options.parseReqBody !== false;
  const extStore = options.store && typeof options.store.get === "function" && typeof options.store.set === "function" ? options.store : null;
  const singleWorkerStore = options.singleWorkerStore === true;
  const hasAtomicStoreCommit = Boolean(
    extStore &&
    (typeof extStore.compareAndSet === "function" ||
      typeof extStore.setIfNotExists === "function" ||
      typeof extStore.setIfNewer === "function")
  );
  const hasAtomicNonceClaim = Boolean(
    extStore &&
    (typeof extStore.setIfNotExists === "function" || typeof extStore.compareAndSet === "function")
  );
  const engine = createProxySnareEngine(options);
  const confirmedSharedNonces = new Map();
  const confirmedExistingSharedNonces = new Map();
  const unknownSharedNonces = new Map();
  const pendingSharedNonces = new Map();
  const inFlightSharedNonceOps = new Set();
  const inFlightSharedNonceByKey = new Map();
  const inFlightSharedReadOps = new Set();
  const MAX_PENDING_SHARED_READS =
    Number.isInteger(options.maxPendingSharedReads) && options.maxPendingSharedReads > 0
      ? options.maxPendingSharedReads
      : Math.max(4096, (engine.maxSessions || 10000) * 4);
  let storeResetInFlight = null;
  let lastStoreResetAt = 0;
  const storeResetWaiters = new Set();
  const wakeStoreResetWaiters = () => {
    if (storeResetWaiters.size === 0) return;
    const waiters = Array.from(storeResetWaiters);
    storeResetWaiters.clear();
    for (const wake of waiters) {
      try { wake(); } catch {}
    }
  };
  const sessionCommitChains = new Map();
  const fencedPlainWrites = new Map();
  const pendingHeadRepairs = new Map();
  const pendingHeadLatest = new Map();
  const journalWalkProgress = new Map();
  const inFlightHeadWriteOps = new Set();
  const inFlightPlainWriteOps = new Set();
  const inFlightSharedWriteOps = new Set();
  let reclaimScanCursor = 0;
  let reclaimScanEpoch = 0;
  const MAX_PENDING_HEAD_REPAIRS =
    Number.isInteger(options.maxPendingHeadRepairs) && options.maxPendingHeadRepairs > 0
      ? options.maxPendingHeadRepairs
      : Math.max(1024, engine.maxSessions || 10000);
  const MAX_PENDING_SHARED_WRITES =
    Number.isInteger(options.maxPendingSharedWrites) && options.maxPendingSharedWrites > 0
      ? options.maxPendingSharedWrites
      : Math.max(4096, (engine.maxSessions || 10000) * 4);
  // Node.js timers cap delays at signed 32-bit INT_MAX (2,147,483,647 ms); because the derived
  // per-session commit-queue timeout is `Math.max(storeOpTimeoutMs * 2, storeOpTimeoutMs + 50)`,
  // cap `storeTimeoutMs` at half of INT_MAX so neither wait overflows Node's timer limit to 1 ms.
  const MAX_STORE_TIMEOUT_MS = 1_073_741_823;
  if (options.storeTimeoutMs !== undefined) {
    const rawStoreTmo = Number(options.storeTimeoutMs);
    if (Number.isFinite(rawStoreTmo) && rawStoreTmo > MAX_STORE_TIMEOUT_MS) {
      throw new RangeError(
        `ProxySnare storeTimeoutMs (${options.storeTimeoutMs}) exceeds maximum safe timer delay (${MAX_STORE_TIMEOUT_MS}ms)`
      );
    }
  }
  const storeOpTimeoutMs =
    Number.isFinite(Number(options.storeTimeoutMs)) && Number(options.storeTimeoutMs) >= 10
      ? Number(options.storeTimeoutMs)
      : 5000;
  const awaitStoreOp = (promiseOrVal, label = "SESSION_STORE_TIMEOUT", timeoutMs = storeOpTimeoutMs) => {
    const p = Promise.resolve(promiseOrVal);
    return new Promise((resolve, reject) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        reject(Object.assign(new Error(label), { code: label, retryable: true, statusCode: 503 }));
      }, timeoutMs);
      p.then(
        (v) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resolve(v);
        },
        (err) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          reject(err);
        }
      );
    });
  };
  const awaitStoreDeadline = (opOrPromise, deadlineMs, label = "SESSION_STORE_TIMEOUT") => {
    const mkTimeout = () => Object.assign(new Error(label), { code: label, retryable: true, statusCode: 503 });
    if (typeof opOrPromise === "function") {
      const remBefore = deadlineMs - Date.now();
      if (remBefore <= 0) {
        return Promise.reject(mkTimeout());
      }
      let started;
      try {
        started = Promise.resolve(opOrPromise());
      } catch (syncErr) {
        return Promise.reject(syncErr);
      }
      // Always observe late rejections on every started operation so a timeout cannot leave an unhandled rejection.
      started.catch(() => {});
      const remAfter = deadlineMs - Date.now();
      if (remAfter <= 0) {
        return Promise.reject(mkTimeout());
      }
      return awaitStoreOp(started, label, remAfter);
    }
    const observed = Promise.resolve(opOrPromise);
    observed.catch(() => {});
    const remMs = deadlineMs - Date.now();
    if (remMs <= 0) {
      return Promise.reject(mkTimeout());
    }
    return awaitStoreOp(observed, label, remMs);
  };
  let storeTransportGen = 0;
  let lastConfirmedResetGen = -1;
  const retireTimedOutToken = (tok, opSet, extraSet = null) => {
    tok.retired = true;
    opSet.delete(tok);
    if (extraSet) extraSet.delete(tok);
    if (tok.nKey && inFlightSharedNonceByKey.get(tok.nKey) === tok) {
      inFlightSharedNonceByKey.delete(tok.nKey);
    }
    if (typeof tok.retire === "function") tok.retire();
  };
  const markOpTimedOut = (tok, err, opSet, extraSet = null) => {
    tok.timedOut = true;
    tok.abort(err);
    if (typeof tok.gen === "number" && tok.gen <= lastConfirmedResetGen) {
      retireTimedOutToken(tok, opSet, extraSet);
      return;
    }
    triggerBoundedStoreReset();
  };
  const triggerBoundedStoreReset = () => {
    if (!extStore || typeof extStore.reset !== "function") return null;
    if (storeResetInFlight) return storeResetInFlight;
    const now = Date.now();
    if (lastStoreResetAt && (now - lastStoreResetAt) < storeOpTimeoutMs) return null;
    const allOpSets = [
      inFlightSharedNonceOps,
      inFlightSharedReadOps,
      inFlightHeadWriteOps,
      inFlightPlainWriteOps,
      inFlightSharedWriteOps,
    ];
    let hasTimedOut = false;
    for (const opSet of allOpSets) {
      for (const tok of opSet) {
        if (tok && tok.timedOut) { hasTimedOut = true; break; }
      }
      if (hasTimedOut) break;
    }
    if (!hasTimedOut) return null;
    lastStoreResetAt = now;
    // Capture the generation covered by this reset and keep new store operations gated until
    // reset() finishes handing off to the replacement transport, advancing storeTransportGen only
    // once retirement is confirmed so no operation on the old transport can escape this reset and
    // no replacement-transport operation can fall into an earlier reset's retirement set.
    const coveredGen = storeTransportGen;
    const rawResetP = Promise.resolve()
      .then(() => extStore.reset())
      .then((resetRes) => {
        if (storeResetInFlight === rawResetP) storeResetInFlight = null;
        // Release timed-out slots only when reset() confirms stalled operations are retired and can no longer write.
        if (resetRes === false) {
          wakeStoreResetWaiters();
          return false;
        }
        if (coveredGen > lastConfirmedResetGen) lastConfirmedResetGen = coveredGen;
        if (storeTransportGen <= coveredGen) storeTransportGen = coveredGen + 1;
        for (const opSet of allOpSets) {
          for (const tok of Array.from(opSet)) {
            if (tok && tok.timedOut && typeof tok.gen === "number" && tok.gen <= coveredGen) {
              retireTimedOutToken(tok, opSet);
            }
          }
        }
        wakeStoreResetWaiters();
        return true;
      })
      .catch(() => {
        if (storeResetInFlight === rawResetP) storeResetInFlight = null;
        wakeStoreResetWaiters();
        return false;
      });
    storeResetInFlight = rawResetP;
    return rawResetP;
  };
  const waitForStoreResetGate = async (deadlineMs, label, maxWaiters, satCode = label) => {
    while (storeResetInFlight) {
      const nowMs = Date.now();
      const remMs = deadlineMs !== null ? (deadlineMs - nowMs) : storeOpTimeoutMs;
      if (remMs <= 0) {
        throw Object.assign(new Error(label), {
          code: label,
          retryable: true,
          statusCode: 503,
          _writeSkipped: true,
        });
      }
      if (storeResetWaiters.size >= maxWaiters) {
        throw Object.assign(new Error(satCode), {
          code: satCode,
          retryable: true,
          statusCode: 503,
          _writeSkipped: true,
        });
      }
      await new Promise((resolve, reject) => {
        let settled = false;
        let timer = null;
        const wake = () => {
          if (settled) return;
          settled = true;
          if (timer !== null) clearTimeout(timer);
          storeResetWaiters.delete(wake);
          resolve();
        };
        storeResetWaiters.add(wake);
        timer = setTimeout(() => {
          if (settled) return;
          settled = true;
          storeResetWaiters.delete(wake);
          reject(Object.assign(new Error(label), {
            code: label,
            retryable: true,
            statusCode: 503,
            _writeSkipped: true,
          }));
        }, remMs);
      });
    }
  };
  const boundedExtGet = async (key, deadlineMs = null, label = "SESSION_STORE_TIMEOUT") => {
    const effDl = deadlineMs !== null ? deadlineMs : (Date.now() + storeOpTimeoutMs);
    if (storeResetInFlight) {
      await waitForStoreResetGate(effDl, label, MAX_PENDING_SHARED_READS, "SHARED_STORE_READ_SATURATED");
    }
    if (inFlightSharedReadOps.size >= MAX_PENDING_SHARED_READS) {
      triggerBoundedStoreReset();
      throw Object.assign(new Error("SHARED_STORE_READ_SATURATED"), {
        code: "SHARED_STORE_READ_SATURATED",
        retryable: true,
        statusCode: 503,
      });
    }
    if (Date.now() >= effDl) {
      throw Object.assign(new Error(label), {
        code: label,
        retryable: true,
        statusCode: 503,
      });
    }
    const readAc = typeof AbortController === "function" ? new AbortController() : null;
    const readOpts = readAc ? { signal: readAc.signal } : undefined;
    const readTok = {
      gen: storeTransportGen,
      timedOut: false,
      retired: false,
      abort: (reason) => { if (readAc && !readAc.signal.aborted) { try { readAc.abort(reason); } catch {} } },
    };
    inFlightSharedReadOps.add(readTok);
    const releaseRead = () => { inFlightSharedReadOps.delete(readTok); };
    let rawReadP;
    try {
      rawReadP = Promise.resolve(extStore.get(key, readOpts));
    } catch (syncErr) {
      releaseRead();
      throw syncErr;
    }
    rawReadP.then(releaseRead, releaseRead);
    const boundedP = awaitStoreDeadline(rawReadP, effDl, label);
    return boundedP.catch((err) => {
      if (err && err.code === label) {
        markOpTimedOut(readTok, err, inFlightSharedReadOps);
      }
      throw err;
    });
  };
  const boundedExtWrite = async (startFn, deadlineMs = null, label = "SESSION_STORE_TIMEOUT") => {
    const effDl = deadlineMs !== null ? deadlineMs : (Date.now() + storeOpTimeoutMs);
    if (storeResetInFlight) {
      await waitForStoreResetGate(effDl, label, MAX_PENDING_SHARED_WRITES, "SHARED_STORE_WRITE_SATURATED");
    }
    if (inFlightSharedWriteOps.size >= MAX_PENDING_SHARED_WRITES) {
      triggerBoundedStoreReset();
      throw Object.assign(new Error("SHARED_STORE_WRITE_SATURATED"), {
        code: "SHARED_STORE_WRITE_SATURATED",
        retryable: true,
        statusCode: 503,
      });
    }
    if (Date.now() >= effDl) {
      throw Object.assign(new Error(label), {
        code: label,
        retryable: true,
        statusCode: 503,
        _writeSkipped: true,
      });
    }
    const writeAc = typeof AbortController === "function" ? new AbortController() : null;
    const writeOpts = writeAc ? { signal: writeAc.signal } : undefined;
    const writeTok = {
      gen: storeTransportGen,
      timedOut: false,
      retired: false,
      abort: (reason) => { if (writeAc && !writeAc.signal.aborted) { try { writeAc.abort(reason); } catch {} } },
    };
    inFlightSharedWriteOps.add(writeTok);
    const releaseWrite = () => { inFlightSharedWriteOps.delete(writeTok); };
    let rawWriteP;
    try {
      rawWriteP = Promise.resolve(startFn(writeOpts));
    } catch (syncErr) {
      releaseWrite();
      throw syncErr;
    }
    rawWriteP.then(releaseWrite, releaseWrite);
    const boundedP = awaitStoreDeadline(rawWriteP, effDl, label);
    return boundedP.catch((err) => {
      if (err && err.code === label) {
        markOpTimedOut(writeTok, err, inFlightSharedWriteOps);
      }
      throw err;
    });
  };
  const runSessionCommitSerialized = (sid, fn) => {
    const prev = sessionCommitChains.get(sid) || Promise.resolve();
    const outerTimeoutMs = Math.max(storeOpTimeoutMs * 2, storeOpTimeoutMs + 50);
    const queueDeadlineMs = Date.now() + outerTimeoutMs;
    let canceled = false;
    let started = false;
    let expired = false;
    const isExpired = () => expired || Date.now() >= queueDeadlineMs;
    const mkCommitTimeoutErr = () => Object.assign(new Error("SESSION_COMMIT_TIMEOUT"), {
      code: "SESSION_COMMIT_TIMEOUT",
      retryable: true,
      statusCode: 503,
    });
    const runBounded = () => {
      if (canceled || isExpired()) {
        return Promise.reject(mkCommitTimeoutErr());
      }
      started = true;
      return awaitStoreDeadline(() => fn(queueDeadlineMs, isExpired), queueDeadlineMs, "SESSION_COMMIT_TIMEOUT");
    };
    const chained = prev.then(runBounded, runBounded);
    // Prevent unhandled rejection when a queued entry times out while waiting behind a predecessor.
    chained.catch(() => {});
    const cleanup = () => {
      if (sessionCommitChains.get(sid) === chained) sessionCommitChains.delete(sid);
    };
    chained.then(cleanup, cleanup);
    sessionCommitChains.set(sid, chained);
    return awaitStoreDeadline(chained, queueDeadlineMs, "SESSION_COMMIT_TIMEOUT").catch((err) => {
      expired = true;
      if (!started) canceled = true;
      throw err;
    });
  };
  const usesEdgeJournal = Boolean(
    extStore &&
    typeof extStore.compareAndSet !== "function" &&
    typeof extStore.setIfNewer !== "function" &&
    typeof extStore.setIfNotExists === "function"
  );
  const isValidSessionSnap = (rec) =>
    Boolean(rec && typeof rec === "object" && typeof rec.sessionId === "string" && typeof rec.canary === "string");
  const predecessorMatches = (rec, expectedPrev) =>
    Boolean(
      isValidSessionSnap(rec) &&
      expectedPrev &&
      Number(rec.lastSeq || 0) === Number(expectedPrev.lastSeq || 0) &&
      String(rec.canary || "") === String(expectedPrev.canary || "")
    );
  const MAX_EDGE_JOURNAL_RECORDS = 64;
  const edgeKeyFor = (sid, prevSeq, prevCanary) => `ps:sess:${sid}:next:${Number(prevSeq || 0)}:${String(prevCanary || "")}`;
  const mergeJournalEdge = (base, edge) => {
    const baseSteps = Number.isSafeInteger(base && base.journalSteps) && base.journalSteps > 0 ? base.journalSteps : 0;
    const edgeSteps =
      Number.isSafeInteger(edge && edge.journalSteps) && edge.journalSteps > baseSteps
        ? edge.journalSteps
        : baseSteps + 1;
    return {
      ...base,
      ...edge,
      sessionId: base.sessionId,
      ...(typeof base.keyB64 === "string" ? { keyB64: base.keyB64 } : {}),
      lastSeq: Number(edge.lastSeq || 0),
      canary: String(edge.canary || ""),
      journalSteps: edgeSteps,
      ...(edgeSteps >= MAX_EDGE_JOURNAL_RECORDS || edge.journalExhausted ? { journalExhausted: true } : {}),
      ...(edge.retired ? { retired: true } : {}),
    };
  };
  const rememberJournalWalkProgress = (sid, snap) => {
    if (!usesEdgeJournal || !isValidSessionSnap(snap)) return;
    const nowMs = Date.now();
    if (!Number.isFinite(snap.exp) || snap.exp <= nowMs) return;
    const prev = journalWalkProgress.get(sid);
    if (
      prev &&
      prev.exp > nowMs &&
      (!prev.keyB64 || !snap.keyB64 || prev.keyB64 === snap.keyB64) &&
      Number(prev.lastSeq || 0) >= Number(snap.lastSeq || 0)
    ) {
      return;
    }
    if (!journalWalkProgress.has(sid) && journalWalkProgress.size >= MAX_PENDING_HEAD_REPAIRS) {
      for (const [k, v] of journalWalkProgress) {
        if (!v || !Number.isFinite(v.exp) || v.exp <= nowMs) journalWalkProgress.delete(k);
        if (journalWalkProgress.size < MAX_PENDING_HEAD_REPAIRS) break;
      }
      if (journalWalkProgress.size >= MAX_PENDING_HEAD_REPAIRS) {
        const oldest = journalWalkProgress.keys().next();
        if (!oldest.done) journalWalkProgress.delete(oldest.value);
      }
    }
    journalWalkProgress.set(sid, snap);
  };
  const resolveLatestStoredSession = async (sid, baseRec, readBudget = null, bounded = false, deadlineMs = null) => {
    let best = isValidSessionSnap(baseRec) ? baseRec : null;
    if (!usesEdgeJournal || !best) return readBudget ? { snap: best, budgetExhausted: false } : best;
    const baseSeq = Number(best.lastSeq || 0);
    // Resume from previously verified journal-walk progress on this worker when the durable head
    // has not yet caught up, so retries under tight lookup deadlines make forward progress rather
    // than restarting from sequence 0 on every attempt.
    const cachedProg = journalWalkProgress.get(sid);
    if (cachedProg) {
      const nowMs = Date.now();
      const sameKey = !cachedProg.keyB64 || !best.keyB64 || cachedProg.keyB64 === best.keyB64;
      if (!Number.isFinite(cachedProg.exp) || cachedProg.exp <= nowMs || !sameKey) {
        journalWalkProgress.delete(sid);
      } else if (Number(cachedProg.lastSeq || 0) > baseSeq) {
        best = cachedProg;
      } else {
        journalWalkProgress.delete(sid);
      }
    }
    if (best.journalExhausted || Number(best.journalSteps || 0) >= MAX_EDGE_JOURNAL_RECORDS) {
      if (Number(best.lastSeq || 0) > baseSeq) {
        scheduleHeadMaintenance(sid, best, baseRec);
      }
      return readBudget ? { snap: best, budgetExhausted: false } : best;
    }
    for (let steps = 0; steps <= MAX_EDGE_JOURNAL_RECORDS; steps++) {
      if (readBudget) {
        if (readBudget.remaining <= 0) {
          if (Number(best.lastSeq || 0) > baseSeq) {
            rememberJournalWalkProgress(sid, best);
            scheduleHeadMaintenance(sid, best, baseRec);
          }
          return { snap: best, budgetExhausted: true };
        }
        readBudget.remaining -= 1;
      }
      const nextKey = edgeKeyFor(sid, best.lastSeq, best.canary);
      let nxt;
      try {
        nxt = deadlineMs !== null
          ? await boundedExtGet(nextKey, deadlineMs, "SESSION_STORE_TIMEOUT")
          : await boundedExtGet(nextKey, null, "SESSION_STORE_TIMEOUT");
      } catch (walkErr) {
        // Persist and schedule checkpoint repair for any verified progress achieved before timeout
        // so both retries on this worker and other workers advance from the verified tip, while
        // still failing the current lookup (never validating/acknowledging a stale tip).
        if (Number(best.lastSeq || 0) > baseSeq) {
          rememberJournalWalkProgress(sid, best);
          scheduleHeadMaintenance(sid, best, baseRec);
        }
        throw walkErr;
      }
      if (!isValidSessionSnap(nxt) || Number(nxt.lastSeq || 0) <= Number(best.lastSeq || 0)) break;
      best = mergeJournalEdge(best, nxt);
      if (best.journalExhausted || Number(best.journalSteps || 0) >= MAX_EDGE_JOURNAL_RECORDS) break;
    }
    if (Number(best.lastSeq || 0) > baseSeq) {
      rememberJournalWalkProgress(sid, best);
    }
    return readBudget ? { snap: best, budgetExhausted: false } : best;
  };
  const syncLocalSessionIfNewer = (sid, rec) => {
    if (!isValidSessionSnap(rec)) return;
    const cur = engine.exportSessionRecord(sid);
    if (!cur || Number(rec.lastSeq || 0) > Number(cur.lastSeq || 0)) {
      engine.importSessionRecord(rec);
    }
  };
  const scheduleHeadMaintenance = (sid, initialTarget, initialPrev = null) => {
    if (!extStore || !usesEdgeJournal || !isValidSessionSnap(initialTarget)) return;
    const ttlMs = initialTarget.exp - Date.now();
    if (ttlMs <= 0) return;
    const sessKey = `ps:sess:${sid}`;
    if (pendingHeadRepairs.has(sid)) {
      const prevQueued = pendingHeadLatest.get(sid);
      if (!prevQueued || Number(initialTarget.lastSeq || 0) > Number(prevQueued.lastSeq || 0)) {
        pendingHeadLatest.set(sid, initialTarget);
      }
      return;
    }
    if (inFlightHeadWriteOps.size >= MAX_PENDING_HEAD_REPAIRS) {
      triggerBoundedStoreReset();
      return;
    }
    if (pendingHeadRepairs.size >= MAX_PENDING_HEAD_REPAIRS) return;
    let timedOut = false;
    const trackHeadWrite = (startFn, stepDeadlineMs, onStarted = null) => {
      // Enforce maxPendingHeadRepairs (and defer while a transport reset is in flight) immediately
      // before starting each adapter write, including follow-up writes after journal reads, so
      // checkpoint capacity is never exceeded while committed edges remain durable for later repair.
      if (storeResetInFlight || inFlightHeadWriteOps.size >= MAX_PENDING_HEAD_REPAIRS) {
        if (!storeResetInFlight) triggerBoundedStoreReset();
        return Promise.reject(Object.assign(new Error("HEAD_MAINT_SATURATED"), {
          code: "HEAD_MAINT_SATURATED",
          retryable: true,
          statusCode: 503,
        }));
      }
      if (Date.now() >= stepDeadlineMs) {
        return Promise.reject(Object.assign(new Error("HEAD_MAINT_TIMEOUT"), {
          code: "HEAD_MAINT_TIMEOUT",
          retryable: true,
          statusCode: 503,
          _writeSkipped: true,
        }));
      }
      const headAc = typeof AbortController === "function" ? new AbortController() : null;
      const headOpts = headAc ? { signal: headAc.signal } : undefined;
      const tok = {
        gen: storeTransportGen,
        timedOut: false,
        retired: false,
        abort: (reason) => { if (headAc && !headAc.signal.aborted) { try { headAc.abort(reason); } catch {} } },
        retire: () => { inFlightHeadWriteOps.delete(tok); },
      };
      inFlightHeadWriteOps.add(tok);
      const releaseTok = () => { inFlightHeadWriteOps.delete(tok); };
      let writeP;
      try {
        writeP = Promise.resolve().then(() => {
          if (Date.now() >= stepDeadlineMs) {
            throw Object.assign(new Error("HEAD_MAINT_TIMEOUT"), {
              code: "HEAD_MAINT_TIMEOUT",
              retryable: true,
              statusCode: 503,
              _writeSkipped: true,
            });
          }
          return startFn(headOpts);
        });
      } catch (syncErr) {
        releaseTok();
        return Promise.reject(syncErr);
      }
      writeP.then(releaseTok, releaseTok);
      if (typeof onStarted === "function") onStarted(writeP, tok);
      return awaitStoreDeadline(writeP, stepDeadlineMs, "HEAD_MAINT_TIMEOUT").catch((err) => {
        if (err && err.code === "HEAD_MAINT_TIMEOUT" && !err._writeSkipped) {
          markOpTimedOut(tok, err, inFlightHeadWriteOps);
        }
        throw err;
      });
    };
    const maintP = (async () => {
      let curTarget = initialTarget;
      let prevForConditional = initialPrev;
      while (curTarget) {
        pendingHeadLatest.delete(sid);
        const writeTtlMs = curTarget.exp - Date.now();
        if (writeTtlMs <= 0) break;
        const stepDeadlineMs = Date.now() + storeOpTimeoutMs;
        let lastUncondWrite = null;
        const runUncondHeadWrite = async (snap, ttlMs) => {
          await trackHeadWrite(
            (headOpts) => extStore.set(sessKey, snap, ttlMs, headOpts),
            stepDeadlineMs,
            (writeP) => { lastUncondWrite = { promise: writeP, target: snap }; }
          );
        };
        try {
          if (typeof extStore.setIfNewer === "function") {
            await trackHeadWrite(
              (headOpts) => extStore.setIfNewer(sessKey, curTarget, writeTtlMs, prevForConditional, headOpts),
              stepDeadlineMs
            );
          } else {
            await runUncondHeadWrite(curTarget, writeTtlMs);
            lastUncondWrite = null;
            const newest = await resolveLatestStoredSession(sid, curTarget, null, true, stepDeadlineMs);
            if (newest && Number(newest.lastSeq || 0) > Number(curTarget.lastSeq || 0)) {
              syncLocalSessionIfNewer(sid, newest);
              const repairTtl = newest.exp - Date.now();
              if (repairTtl > 0) {
                await runUncondHeadWrite(newest, repairTtl);
              }
            }
          }
        } catch (err) {
          if (err && err.code === "HEAD_MAINT_SATURATED") {
            break;
          }
          if (err && (err.code === "HEAD_MAINT_TIMEOUT" || err.code === "SESSION_STORE_TIMEOUT" || err.code === "SHARED_STORE_READ_SATURATED")) {
            timedOut = true;
            // If any unconditional checkpoint write settles late after timeout, reconcile forward from
            // immutable journal edges using that specific write's snapshot so a stale checkpoint never
            // leaves the head behind newer transitions. Meanwhile, its token stays in inFlightHeadWriteOps
            // until settled or confirmed retired by reset(), bounding unresolved checkpoint writes.
            if (lastUncondWrite && typeof extStore.setIfNewer !== "function") {
              const { promise: lateWriteP, target: staleTarget } = lastUncondWrite;
              lateWriteP.then(
                () => {
                  const lateDeadline = Date.now() + storeOpTimeoutMs;
                  resolveLatestStoredSession(sid, staleTarget, null, true, lateDeadline)
                    .then((newest) => {
                      if (newest && Number(newest.lastSeq || 0) > Number(staleTarget.lastSeq || 0)) {
                        syncLocalSessionIfNewer(sid, newest);
                        scheduleHeadMaintenance(sid, newest, null);
                      }
                    })
                    .catch(() => {});
                },
                () => {}
              );
            }
            break;
          }
          // Head write is repairable once the durable journal edge claim has committed;
          // subsequent lookups traverse from ps:sess:<sid> through the claimed edge.
        }
        const queuedNext = pendingHeadLatest.get(sid);
        if (queuedNext && Number(queuedNext.lastSeq || 0) > Number(curTarget.lastSeq || 0)) {
          prevForConditional = curTarget;
          curTarget = queuedNext;
        } else {
          curTarget = null;
        }
      }
    })().finally(() => {
      if (pendingHeadRepairs.get(sid) === maintP) {
        pendingHeadRepairs.delete(sid);
      }
      const leftover = pendingHeadLatest.get(sid);
      pendingHeadLatest.delete(sid);
      if (leftover && !timedOut) {
        scheduleHeadMaintenance(sid, leftover, null);
      }
    });
    pendingHeadRepairs.set(sid, maintP);
  };
  const commitSessionTransition = (sid, pendingAdvance) => {
    return runSessionCommitSerialized(sid, async (commitDeadlineMs, isExpired) => {
      const expectedPrev = pendingAdvance && pendingAdvance._expectedPrev ? pendingAdvance._expectedPrev : null;
      if (!Number.isFinite(pendingAdvance.exp) || pendingAdvance.exp <= Date.now()) {
        return { ok: false, reason: "expired" };
      }
      const sessKey = `ps:sess:${sid}`;
      const syncLocalIfNewer = (rec) => syncLocalSessionIfNewer(sid, rec);
      const checkPredecessor = (storeRec, curLive) => {
        if (!expectedPrev) return { matched: true };
        if (curLive && !predecessorMatches(curLive, expectedPrev)) {
          return { matched: false, latest: curLive };
        }
        if (isValidSessionSnap(storeRec)) {
          if (!predecessorMatches(storeRec, expectedPrev)) {
            syncLocalIfNewer(storeRec);
            return { matched: false, latest: storeRec };
          }
          return { matched: true };
        }
        if (!curLive || !predecessorMatches(curLive, expectedPrev)) {
          return { matched: false, latest: curLive || null };
        }
        return { matched: true };
      };
      const mkCommitTimeout = () => Object.assign(new Error("SESSION_COMMIT_TIMEOUT"), {
        code: "SESSION_COMMIT_TIMEOUT",
        retryable: true,
        statusCode: 503,
      });
      const runIndeterminateWrite = (writeFn, dlMs = null) => {
        if (isExpired() || (dlMs != null && Date.now() >= dlMs)) {
          return Promise.reject(mkCommitTimeout());
        }
        const effectiveDl = dlMs != null ? Math.min(dlMs, Date.now() + storeOpTimeoutMs) : (Date.now() + storeOpTimeoutMs);
        return boundedExtWrite(writeFn, effectiveDl, "SESSION_COMMIT_WRITE_TIMEOUT");
      };

      if (typeof extStore.compareAndSet === "function") {
        for (let attempt = 0; attempt < 32; attempt++) {
          if (pendingAdvance.exp <= Date.now()) return { ok: false, reason: "expired" };
          if (isExpired()) {
            throw mkCommitTimeout();
          }
          const rawStore = await boundedExtGet(
            sessKey,
            Math.min(commitDeadlineMs, Date.now() + storeOpTimeoutMs),
            "SESSION_COMMIT_TIMEOUT"
          );
          if (isExpired()) {
            throw mkCommitTimeout();
          }
          const storeRec = isValidSessionSnap(rawStore) ? rawStore : null;
          const curLive = engine.exportSessionRecord(sid);
          const pred = checkPredecessor(storeRec, curLive);
          if (!pred.matched) return { ok: false, reason: "stale_predecessor", latest: pred.latest };
          const remTtlMs = pendingAdvance.exp - Date.now();
          if (remTtlMs <= 0) return { ok: false, reason: "expired" };
          const swapped = await runIndeterminateWrite(
            (opOpts) => extStore.compareAndSet(sessKey, storeRec, pendingAdvance, remTtlMs, opOpts),
            commitDeadlineMs
          );
          if (swapped) {
            if (pendingAdvance.exp <= Date.now()) {
              return { ok: false, reason: "expired" };
            }
            syncLocalIfNewer(pendingAdvance);
            return { ok: true, record: pendingAdvance };
          }
          if (Date.now() >= commitDeadlineMs) {
            throw mkCommitTimeout();
          }
          const rawAfter = await boundedExtGet(
            sessKey,
            Math.min(commitDeadlineMs, Date.now() + storeOpTimeoutMs),
            "SESSION_COMMIT_TIMEOUT"
          );
          const afterRec = isValidSessionSnap(rawAfter) ? rawAfter : null;
          if (afterRec && expectedPrev && !predecessorMatches(afterRec, expectedPrev)) {
            syncLocalIfNewer(afterRec);
            return { ok: false, reason: "stale_predecessor", latest: afterRec };
          }
        }
        throw new Error("SESSION_COMMIT_CAS_CONFLICT");
      }

      const isPlainGetSetOnly =
        !usesEdgeJournal && typeof extStore.setIfNewer !== "function";
      if (isPlainGetSetOnly) {
        if (!singleWorkerStore) {
          throw new Error("SHARED_STORE_ATOMIC_COMMIT_REQUIRED");
        }
        const nowFenceMs = Date.now();
        const activeFence = fencedPlainWrites.get(sid);
        if (activeFence) {
          if (activeFence.exp <= nowFenceMs) {
            if (activeFence.timer) {
              clearTimeout(activeFence.timer);
              activeFence.timer = null;
            }
            if (fencedPlainWrites.get(sid) === activeFence) fencedPlainWrites.delete(sid);
            if (typeof activeFence.resolve === "function") activeFence.resolve();
          } else {
            if (Date.now() >= commitDeadlineMs) {
              throw mkCommitTimeout();
            }
            if (activeFence.tok && activeFence.tok.timedOut) {
              triggerBoundedStoreReset();
            }
            try {
              await awaitStoreDeadline(
                activeFence.promise,
                Math.min(commitDeadlineMs, Date.now() + storeOpTimeoutMs),
                "SESSION_COMMIT_WRITE_FENCED"
              );
            } catch (fenceErr) {
              if (fenceErr && fenceErr.code === "SESSION_COMMIT_WRITE_FENCED") {
                triggerBoundedStoreReset();
              }
              throw fenceErr;
            }
          }
        }
      }

      const nowReadMs = Date.now();
      if (nowReadMs >= commitDeadlineMs) {
        throw mkCommitTimeout();
      }
      const readDeadlineMs = Math.min(commitDeadlineMs, nowReadMs + storeOpTimeoutMs);
      const readTimeoutLabel = commitDeadlineMs <= nowReadMs + storeOpTimeoutMs ? "SESSION_COMMIT_TIMEOUT" : "SESSION_STORE_TIMEOUT";
      const rawStoreRec = await boundedExtGet(sessKey, readDeadlineMs, readTimeoutLabel);
      const storeRec = isValidSessionSnap(rawStoreRec)
        ? await resolveLatestStoredSession(sid, rawStoreRec, null, true, readDeadlineMs)
        : null;
      const liveRec = engine.exportSessionRecord(sid);
      const pred = checkPredecessor(storeRec, liveRec);
      if (!pred.matched) return { ok: false, reason: "stale_predecessor", latest: pred.latest };

      const remTtlMs = pendingAdvance.exp - Date.now();
      if (remTtlMs <= 0) return { ok: false, reason: "expired" };

      if (usesEdgeJournal) {
        if (!expectedPrev) {
          return { ok: false, reason: "stale_predecessor", latest: storeRec || liveRec || null };
        }
        // Require a durable starting snapshot in ps:sess:<sid> before claiming/acknowledging a delta edge
        // so another worker can always recover signing keyB64 + walk the edge even if the later head update fails.
        if (!isValidSessionSnap(storeRec)) {
          if (!isValidSessionSnap(liveRec)) {
            return { ok: false, reason: "expired" };
          }
          const headTtlMs = Number(liveRec.exp || 0) - Date.now();
          if (headTtlMs <= 0) {
            return { ok: false, reason: "expired" };
          }
          let restoredHead = false;
          try {
            restoredHead = Boolean(
              await runIndeterminateWrite((opOpts) => extStore.setIfNotExists(sessKey, liveRec, headTtlMs, opOpts), commitDeadlineMs)
            );
          } catch (restoreErr) {
            if (restoreErr && (restoreErr.code === "SESSION_COMMIT_WRITE_TIMEOUT" || restoreErr.code === "SESSION_COMMIT_TIMEOUT" || restoreErr.code === "SHARED_STORE_WRITE_SATURATED")) throw restoreErr;
            return { ok: false, reason: "expired" };
          }
          if (!restoredHead) {
            const nowHeadMs = Date.now();
            if (nowHeadMs >= commitDeadlineMs) {
              throw mkCommitTimeout();
            }
            const headDl = Math.min(commitDeadlineMs, nowHeadMs + storeOpTimeoutMs);
            const rawHead = await boundedExtGet(sessKey, headDl, "SESSION_STORE_TIMEOUT");
            const resolvedHead = isValidSessionSnap(rawHead)
              ? await resolveLatestStoredSession(sid, rawHead, null, true, headDl)
              : null;
            if (!resolvedHead) {
              return { ok: false, reason: "expired" };
            }
            if (!predecessorMatches(resolvedHead, expectedPrev)) {
              syncLocalIfNewer(resolvedHead);
              return { ok: false, reason: "stale_predecessor", latest: resolvedHead };
            }
          }
          if (pendingAdvance.exp <= Date.now()) {
            return { ok: false, reason: "expired" };
          }
        }
        // Bound durable journal records per session (<= MAX_EDGE_JOURNAL_RECORDS compact delta entries;
        // stores with compareAndSet bypass the edge journal altogether with O(1) records per session).
        const curSteps = Math.max(
          Number(expectedPrev.journalSteps || 0),
          Number((storeRec && storeRec.journalSteps) || 0),
          Number((liveRec && liveRec.journalSteps) || 0)
        );
        if (curSteps >= MAX_EDGE_JOURNAL_RECORDS) {
          return { ok: false, reason: "journal_limit" };
        }
        const nextSteps = curSteps + 1;
        const journalExhausted = nextSteps >= MAX_EDGE_JOURNAL_RECORDS;
        const nextRecord = {
          ...pendingAdvance,
          journalSteps: nextSteps,
          ...(journalExhausted ? { journalExhausted: true } : {}),
        };
        // Compact transition edge record: never duplicate signing keyB64 across journal entries.
        const edgeRecord = {
          sessionId: sid,
          lastSeq: nextRecord.lastSeq,
          canary: nextRecord.canary,
          exp: nextRecord.exp,
          journalSteps: nextSteps,
          ...(journalExhausted ? { journalExhausted: true } : {}),
        };
        // Atomically claim the immutable predecessor->successor transition edge.
        // Once setIfNotExists confirms the edge claim while live, that edge IS the durable commit point;
        // a failed head update becomes repairable on subsequent lookups instead of stranding the client.
        // If setIfNotExists itself throws or cannot be confirmed, let it propagate (fail closed).
        const edgeTtlMs = nextRecord.exp - Date.now();
        if (edgeTtlMs <= 0) {
          return { ok: false, reason: "expired" };
        }
        const edgeKey = edgeKeyFor(sid, expectedPrev.lastSeq, expectedPrev.canary);
        const claimedEdge = await runIndeterminateWrite(
          (opOpts) => extStore.setIfNotExists(edgeKey, edgeRecord, edgeTtlMs, opOpts),
          commitDeadlineMs
        );
        if (!claimedEdge) {
          const nowEdgeMs = Date.now();
          if (nowEdgeMs >= commitDeadlineMs) {
            throw mkCommitTimeout();
          }
          const edgeDl = Math.min(commitDeadlineMs, nowEdgeMs + storeOpTimeoutMs);
          const existingEdge = await boundedExtGet(edgeKey, edgeDl, "SESSION_STORE_TIMEOUT");
          const baseSnap = isValidSessionSnap(storeRec) ? storeRec : (isValidSessionSnap(liveRec) ? liveRec : null);
          const mergedEdge = isValidSessionSnap(existingEdge)
            ? (baseSnap ? mergeJournalEdge(baseSnap, existingEdge) : existingEdge)
            : null;
          const latest = mergedEdge ? await resolveLatestStoredSession(sid, mergedEdge, null, true, edgeDl) : null;
          if (latest) {
            syncLocalIfNewer(latest);
            // Schedule optional head repair outside the per-session commit queue so a stalled
            // head write never blocks later requests on this worker.
            scheduleHeadMaintenance(sid, latest, null);
          }
          return { ok: false, reason: "stale_predecessor", latest };
        }
        // Recheck expiration after async edge claim confirms: never acknowledge or retain an expired transition.
        if (nextRecord.exp <= Date.now()) {
          const delFn = typeof extStore.delete === "function" ? extStore.delete : (typeof extStore.del === "function" ? extStore.del : null);
          if (delFn) {
            const delDl = Math.min(commitDeadlineMs, Date.now() + Math.min(storeOpTimeoutMs, 250));
            try {
              await boundedExtWrite((opOpts) => delFn.call(extStore, edgeKey, opOpts), delDl, "SESSION_EDGE_CLEANUP_TIMEOUT");
            } catch {}
          }
          return { ok: false, reason: "expired" };
        }
        // Durable commit confirmed while live (starting head + edge claim are both durable):
        // update local state and run head update/repair in bounded background maintenance so
        // stalled head writes never block request acknowledgement or the per-session commit queue.
        syncLocalIfNewer(nextRecord);
        scheduleHeadMaintenance(sid, nextRecord, expectedPrev);
        if (nextRecord.exp <= Date.now()) {
          return { ok: false, reason: "expired" };
        }
        return {
          ok: true,
          record: nextRecord,
          rehandshakeAfter: journalExhausted,
        };
      }

      if (typeof extStore.setIfNewer === "function") {
        const stored = await runIndeterminateWrite(
          (opOpts) => extStore.setIfNewer(sessKey, pendingAdvance, remTtlMs, expectedPrev, opOpts),
          commitDeadlineMs
        );
        const committed =
          stored === true ||
          (isValidSessionSnap(stored) &&
            Number(stored.lastSeq || 0) === Number(pendingAdvance.lastSeq || 0) &&
            String(stored.canary || "") === String(pendingAdvance.canary || ""));
        if (!committed) {
          if (isValidSessionSnap(stored)) {
            syncLocalIfNewer(stored);
            return { ok: false, reason: "stale_predecessor", latest: stored };
          }
          const nowAfterMs = Date.now();
          if (nowAfterMs >= commitDeadlineMs) {
            throw mkCommitTimeout();
          }
          const after = await boundedExtGet(
            sessKey,
            Math.min(commitDeadlineMs, nowAfterMs + storeOpTimeoutMs),
            "SESSION_STORE_TIMEOUT"
          );
          if (isValidSessionSnap(after)) {
            syncLocalIfNewer(after);
            return { ok: false, reason: "stale_predecessor", latest: after };
          }
          return { ok: false, reason: "missing_head", latest: null };
        }
        if (pendingAdvance.exp <= Date.now()) {
          return { ok: false, reason: "expired" };
        }
        syncLocalIfNewer(pendingAdvance);
        return { ok: true, record: pendingAdvance };
      }

      if (!singleWorkerStore) {
        throw new Error("SHARED_STORE_ATOMIC_COMMIT_REQUIRED");
      }
      // Do not start a plain write if the commit deadline already expired during prior reads,
      // and wait for any in-flight transport reset to hand off before starting a new write.
      const preResetPlainMs = Date.now();
      if (isExpired() || preResetPlainMs >= commitDeadlineMs) {
        throw mkCommitTimeout();
      }
      if (storeResetInFlight) {
        const resetWaitDl = Math.min(commitDeadlineMs, preResetPlainMs + storeOpTimeoutMs);
        await waitForStoreResetGate(resetWaitDl, "SESSION_COMMIT_WRITE_TIMEOUT", MAX_PENDING_SHARED_WRITES, "SHARED_STORE_WRITE_SATURATED");
      }
      const nowPlainWriteMs = Date.now();
      if (isExpired() || nowPlainWriteMs >= commitDeadlineMs) {
        throw mkCommitTimeout();
      }
      if (inFlightSharedWriteOps.size >= MAX_PENDING_SHARED_WRITES) {
        triggerBoundedStoreReset();
        throw Object.assign(new Error("SHARED_STORE_WRITE_SATURATED"), {
          code: "SHARED_STORE_WRITE_SATURATED",
          retryable: true,
          statusCode: 503,
        });
      }
      const plainWriteTtlMs = pendingAdvance.exp - nowPlainWriteMs;
      if (plainWriteTtlMs <= 0) {
        return { ok: false, reason: "expired" };
      }
      const plainWriteDeadlineMs = Math.min(commitDeadlineMs, nowPlainWriteMs + storeOpTimeoutMs);
      // Fence unconditional get/set writes per session until the in-flight write definitively settles
      // or the fenced session itself expires (handled via per-fence expiry timer without full scans).
      let resolveFence;
      const fenceDoneP = new Promise((r) => { resolveFence = r; });
      const writeAc = typeof AbortController === "function" ? new AbortController() : null;
      const writeOpts = writeAc ? { signal: writeAc.signal } : undefined;
      const rawWriteP = Promise.resolve().then(() => extStore.set(sessKey, pendingAdvance, plainWriteTtlMs, writeOpts));
      const fence = { promise: fenceDoneP, exp: pendingAdvance.exp, timer: null, tok: null, resolve: resolveFence };
      const writeTok = {
        gen: storeTransportGen,
        timedOut: false,
        retired: false,
        abort: (reason) => { if (writeAc && !writeAc.signal.aborted) { try { writeAc.abort(reason); } catch {} } },
        retire: null,
      };
      fence.tok = writeTok;
      const releaseWriteSlot = () => {
        inFlightPlainWriteOps.delete(writeTok);
        inFlightSharedWriteOps.delete(writeTok);
      };
      const clearFenceOnly = () => {
        if (fence.timer) {
          clearTimeout(fence.timer);
          fence.timer = null;
        }
        if (fencedPlainWrites.get(sid) === fence) fencedPlainWrites.delete(sid);
        resolveFence();
      };
      const retireAndRemoveFence = () => {
        releaseWriteSlot();
        clearFenceOnly();
      };
      writeTok.retire = retireAndRemoveFence;
      inFlightPlainWriteOps.add(writeTok);
      inFlightSharedWriteOps.add(writeTok);
      // Node.js timers clamp delays at 2,147,483,647 ms (~24.9 days); recheck fence.exp and rearm
      // so a live multi-week session never loses its write fence prematurely before actual expiry.
      // When the session expires, clear ONLY the per-session fence while keeping the underlying
      // write slot reserved until rawWriteP settles or reset() confirms retirement.
      const armFenceExpiryTimer = () => {
        const remExpMs = fence.exp - Date.now();
        if (remExpMs <= 0) {
          clearFenceOnly();
          return;
        }
        fence.timer = setTimeout(() => {
          fence.timer = null;
          if (fencedPlainWrites.get(sid) !== fence) return;
          armFenceExpiryTimer();
        }, Math.min(2147483647, remExpMs));
        if (typeof fence.timer.unref === "function") fence.timer.unref();
      };
      fencedPlainWrites.set(sid, fence);
      armFenceExpiryTimer();
      rawWriteP.then(retireAndRemoveFence, retireAndRemoveFence);
      try {
        await awaitStoreDeadline(rawWriteP, plainWriteDeadlineMs, "SESSION_COMMIT_WRITE_TIMEOUT");
      } catch (writeErr) {
        if (writeErr && writeErr.code === "SESSION_COMMIT_WRITE_TIMEOUT") {
          markOpTimedOut(writeTok, writeErr, inFlightPlainWriteOps, inFlightSharedWriteOps);
        }
        throw writeErr;
      }
      if (pendingAdvance.exp <= Date.now()) {
        return { ok: false, reason: "expired" };
      }
      syncLocalIfNewer(pendingAdvance);
      return { ok: true, record: pendingAdvance };
    });
  };
  const MAX_CONFIRMED_SHARED_NONCES = Math.max(4096, (engine.maxSessions || 10000) * 4);
  const MAX_PENDING_SHARED_NONCES =
    Number.isInteger(options.maxPendingSharedNonces) && options.maxPendingSharedNonces > 0
      ? options.maxPendingSharedNonces
      : MAX_CONFIRMED_SHARED_NONCES;
  const MAX_BURN_RESERVE_NONCES = Math.min(2048, Math.max(1, Math.ceil(MAX_PENDING_SHARED_NONCES / 4)));
  const isSharedNonceConfirmed = (k, nowMs) => {
    const exp = confirmedSharedNonces.get(k);
    if (!exp) return false;
    if (exp <= nowMs) {
      confirmedSharedNonces.delete(k);
      return false;
    }
    return true;
  };
  const markSharedNonceConfirmed = (k, expMs) => {
    unknownSharedNonces.delete(k);
    confirmedExistingSharedNonces.delete(k);
    if (confirmedSharedNonces.has(k)) confirmedSharedNonces.delete(k);
    confirmedSharedNonces.set(k, expMs);
    while (confirmedSharedNonces.size > MAX_CONFIRMED_SHARED_NONCES) {
      const oldest = confirmedSharedNonces.keys().next().value;
      if (oldest === undefined) break;
      confirmedSharedNonces.delete(oldest);
    }
  };
  const isSharedNonceExisting = (k, nowMs) => {
    const exp = confirmedExistingSharedNonces.get(k);
    if (!exp) return false;
    if (exp <= nowMs) {
      confirmedExistingSharedNonces.delete(k);
      return false;
    }
    return true;
  };
  const markSharedNonceExisting = (k, expMs) => {
    unknownSharedNonces.delete(k);
    if (confirmedExistingSharedNonces.has(k)) confirmedExistingSharedNonces.delete(k);
    confirmedExistingSharedNonces.set(k, expMs);
    while (confirmedExistingSharedNonces.size > MAX_CONFIRMED_SHARED_NONCES) {
      const oldest = confirmedExistingSharedNonces.keys().next().value;
      if (oldest === undefined) break;
      confirmedExistingSharedNonces.delete(oldest);
    }
  };
  const isSharedNonceUnknown = (k, nowMs) => {
    const exp = unknownSharedNonces.get(k);
    if (!exp) return false;
    if (exp <= nowMs) {
      unknownSharedNonces.delete(k);
      return false;
    }
    return true;
  };
  const markSharedNonceUnknown = (k, expMs) => {
    if (unknownSharedNonces.has(k)) unknownSharedNonces.delete(k);
    unknownSharedNonces.set(k, expMs);
    while (unknownSharedNonces.size > MAX_CONFIRMED_SHARED_NONCES) {
      const oldest = unknownSharedNonces.keys().next().value;
      if (oldest === undefined) break;
      unknownSharedNonces.delete(oldest);
    }
  };
  if (extStore && !engine.hasPersistentSecret) {
    throw new Error(
      "ProxySnare options.store requires a shared persistent 'secret' (or PROXYSNARE_SECRET / signingKeyPair) across workers"
    );
  }
  if (extStore && (!hasAtomicStoreCommit || !hasAtomicNonceClaim) && !singleWorkerStore) {
    throw new Error(
      "ProxySnare options.store requires atomic conditional primitives (compareAndSet or setIfNotExists, optionally with setIfNewer) for multi-worker mode; pass singleWorkerStore: true only for single-worker deployments"
    );
  }
  const hasStoreRecoveryPath = Boolean(
    extStore &&
    (typeof extStore.reset === "function" || extStore.supportsAbortSignal === true)
  );
  if (extStore && !hasStoreRecoveryPath) {
    throw new Error(
      "ProxySnare options.store requires a stalled-operation recovery path: implement reset() to retire stalled operations so they can no longer write, or set supportsAbortSignal: true when every slot-reserving operation (get, set, setIfNotExists, setIfNewer, compareAndSet, and optional delete/del) honors opts.signal by cancelling and settling"
    );
  }
  const clientRules = engine.serializeProtectedPathsForClient();
  const useStaticSri = engine.sri;
  const serverVerifyPubB64 = engine.ecdsaHandshakeAuth ? engine.serverVerifyPubB64 : "";

  const embeddedVbSrc = typeof options.embeddedVeilBreakScript === "string" ? options.embeddedVeilBreakScript : "";
  const collectCeTelemetry =
    options.collectConsoleEvalTelemetry !== undefined
      ? Boolean(options.collectConsoleEvalTelemetry)
      : (engine.blockConsoleEval || !engine.allowDevTools || engine.mode === "monitor");
  const rawStaticGuardJs = buildBrowserGuardScript({
    basePath,
    mode: engine.mode,
    protectedRules: clientRules,
    initialBoot: null,
    serverVerifyPubB64,
    userGestureWindowMs: engine.userGestureWindowMs,
    requireVeilBreak,
    allowDevTools: engine.allowDevTools,
    blockCdpActive: engine.blockCdpActive,
    blockConsoleEval: engine.blockConsoleEval,
    collectConsoleEvalTelemetry: collectCeTelemetry,
    requireGuardIntegrity: engine.requireGuardIntegrity,
    failClosedOnTamper: engine.mode !== "off" && engine.mode !== "monitor",
    stealthMode: engine.stealthMode,
    disableBootEndpoint,
    powPrefix: engine.powPrefix,
    hkdfPrefix: engine.hkdfPrefix,
    signPrefix: engine.signPrefix,
    mangleSeed: engine.mangleSeed,
    embeddedVeilBreakScript: embeddedVbSrc,
  });
  const { guardHash: expectedGuardHash } = computeGuardIntegrity(rawStaticGuardJs);
  const staticGuardJs = engine.stealthMode
    ? rawStaticGuardJs.replace("/*__PS_GUARD_MAIN_START__*/", "").replace("/*__PS_GUARD_MAIN_END__*/", "")
    : rawStaticGuardJs;
  const staticGuardBuf = Buffer.from(staticGuardJs, "utf8");
  const guardSri = `sha384-${crypto.createHash("sha384").update(staticGuardBuf).digest("base64")}`;
  const guardVersion = crypto.createHash("sha256").update(staticGuardBuf).digest("hex").slice(0, 12);
  const guardVerQueryRe = new RegExp(`(?:^|&)v=${guardVersion}(?:&|$)`);
  let staticGuardBr = null;
  let staticGuardGz = null;
  const pickStaticGuardEncoding = (req) => {
    const ae = String(req?.headers?.["accept-encoding"] || "").toLowerCase();
    if (/\bbr\b(?!\s*;\s*q\s*=\s*0(?:\.0+)?(?![.\d]))/.test(ae)) {
      if (!staticGuardBr) {
        staticGuardBr = zlib.brotliCompressSync(staticGuardBuf, {
          params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 5 },
        });
      }
      return { buf: staticGuardBr, enc: "br", etag: `"${guardVersion}-br"` };
    }
    if (/\bgzip\b(?!\s*;\s*q\s*=\s*0(?:\.0+)?(?![.\d]))/.test(ae)) {
      if (!staticGuardGz) staticGuardGz = zlib.gzipSync(staticGuardBuf, { level: 6 });
      return { buf: staticGuardGz, enc: "gzip", etag: `"${guardVersion}-gzip"` };
    }
    return { buf: staticGuardBuf, enc: "", etag: `"${guardVersion}"` };
  };
  const needDynamicBoot = !useStaticSri && engine.mode !== "off";
  const bootPlaceholder = "const INITIAL_BOOT_INLINE = null;";
  const bootSplitIdx = needDynamicBoot ? staticGuardJs.indexOf(bootPlaceholder) : -1;
  const guardPrefixBuf =
    bootSplitIdx >= 0
      ? Buffer.from(staticGuardJs.slice(0, bootSplitIdx + "const INITIAL_BOOT_INLINE = ".length), "utf8")
      : null;
  const guardSuffixBuf =
    bootSplitIdx >= 0 ? Buffer.from(staticGuardJs.slice(bootSplitIdx + bootPlaceholder.length - 1), "utf8") : null;
  const encodeDynamicBootParts = needDynamicBoot
    ? (bootObj) => {
        if (guardPrefixBuf && guardSuffixBuf) {
          const bootLit = escapeInlineJson(bootObj || null);
          const midBuf = Buffer.from(bootLit, "utf8");
          return { parts: [guardPrefixBuf, midBuf, guardSuffixBuf], byteLength: guardPrefixBuf.length + midBuf.length + guardSuffixBuf.length };
        }
        const fullBuf = Buffer.from(
          buildBrowserGuardScript({
            basePath,
            mode: engine.mode,
            protectedRules: clientRules,
            initialBoot: bootObj,
            serverVerifyPubB64,
            userGestureWindowMs: engine.userGestureWindowMs,
            requireVeilBreak,
            allowDevTools: engine.allowDevTools,
            blockCdpActive: engine.blockCdpActive,
            blockConsoleEval: engine.blockConsoleEval,
            collectConsoleEvalTelemetry: collectCeTelemetry,
            requireGuardIntegrity: engine.requireGuardIntegrity,
            failClosedOnTamper: engine.mode !== "monitor" && engine.mode !== "off",
            stealthMode: engine.stealthMode,
            disableBootEndpoint,
            powPrefix: engine.powPrefix,
            hkdfPrefix: engine.hkdfPrefix,
            signPrefix: engine.signPrefix,
            mangleSeed: engine.mangleSeed,
            embeddedVeilBreakScript: embeddedVbSrc,
          }),
          "utf8"
        );
        return { parts: [fullBuf], byteLength: fullBuf.length };
      }
    : null;

  function restoreRequestStream(req, buf) {
    if (!req || typeof req.on !== "function") return;
    const payload = Buffer.isBuffer(buf) ? buf : Buffer.from(buf || "");
    if (req instanceof Readable) {
      // Clear stale body-consumption listeners (notably "readable", which blocks
      // Readable.prototype.resume() used by Readable.toWeb() in Node 18-24) while
      // preserving HTTP socket/lifecycle listeners such as "close" and "error".
      if (typeof req.removeAllListeners === "function") {
        for (const ev of ["data", "end", "readable", "pause", "resume"]) {
          req.removeAllListeners(ev);
        }
      }
      let pushed = false;
      // autoDestroy: false & emitClose: false prevent duplicate 'close' emission when downstream (e.g. for-await)
      // consumes/destroys the replayed stream, and leaving req.complete untouched preserves HTTP abort checks.
      Readable.call(req, { autoDestroy: false, emitClose: false });
      req._read = function _psReplayRead() {
        if (pushed) return;
        pushed = true;
        if (payload.length > 0) this.push(payload);
        this.push(null);
      };
      req._destroy = function _psReplayDestroy(err, cb) {
        if (typeof cb === "function") cb(err || null);
      };
      return;
    }
    // Minimal fallback for non-Readable mock request objects in unit tests.
    let consumed = false;
    const origOn = req.on.bind(req);
    const origEmit = typeof req.emit === "function" ? req.emit.bind(req) : () => {};
    req.on = function replayMockOn(ev, listener) {
      const r = origOn(ev, listener);
      if (ev === "data" && !consumed) {
        consumed = true;
        queueMicrotask(() => {
          if (payload.length > 0) origEmit("data", payload);
          origEmit("end");
        });
      }
      return r;
    };
    req[Symbol.asyncIterator] = async function* replayMockIter() {
      if (!consumed) {
        consumed = true;
        if (payload.length > 0) yield payload;
      }
    };
  }

  // Private WeakMaps carry precomputed normalized/clean-ASCII pathnames between unified/server probes and middleware
  // without mutating IncomingMessage hidden classes or re-running CLEAN_ASCII_PATH_RE during reverse-proxy forwarding!
  const prePathCache = new WeakMap();
  const cleanRawPathCache = new WeakMap();

  async function handleInner(req, res, next) {
    const reqArrivalMs = Date.now();
    const urlStr = req.originalUrl || req.url || "/";
    const cachedPath = prePathCache.get(req);
    const qIdxUrl = urlStr.indexOf("?");
    let isCleanAscii = false;
    let pathname;
    if (typeof cachedPath === "string") {
      pathname = cachedPath;
      isCleanAscii = cleanRawPathCache.has(req);
    } else {
      const rawPathOnly = qIdxUrl >= 0 ? urlStr.slice(0, qIdxUrl) : urlStr;
      if (CLEAN_ASCII_PATH_RE.test(rawPathOnly)) {
        isCleanAscii = true;
        cleanRawPathCache.set(req, rawPathOnly);
        pathname = rawPathOnly.length > 1 && rawPathOnly.endsWith("/") ? rawPathOnly.slice(0, -1) : rawPathOnly || "/";
      } else {
        pathname = normalizePathname(urlStr);
      }
    }

    // Lazily evaluate trustedProxies CIDR / Express trust-proxy lookup so static SRI guard.js, health,
    // and mode:"off" fast-exits pay zero CIDR/Express lookup overhead!
    let _trustCache = null;
    const getTrustInfo = () => {
      if (!_trustCache) {
        const socketRemote = String(req?.socket?.remoteAddress || "").trim();
        const remoteRaw = socketRemote || String(req?.ip || "").trim();
        const expressTrustsProxy = Boolean(req?.app && typeof req.app.get === "function" && req.app.get("trust proxy"));
        const remoteInTrustedProxies = Boolean(remoteRaw && engine.trustedProxies.size > 0 && engine.trustedProxies.has(remoteRaw));
        const fromTrustedProxy = engine.trustedProxies.size > 0
          ? remoteInTrustedProxies
          : isExpressPeerTrusted(req, socketRemote);
        _trustCache = { expressTrustsProxy, remoteInTrustedProxies, fromTrustedProxy };
      }
      return _trustCache;
    };

    const checkScriptAssetGate = (reqObj, targetPath, { fromTrustedProxy, expressTrustsProxy, remoteInTrustedProxies }) => {
      const ip = engine.extractClientIp(reqObj, expressTrustsProxy, remoteInTrustedProxies);
      const ua = String(reqObj.headers["user-agent"] || "");
      if (engine.mode !== "off" && engine.mode !== "monitor" && engine.isQuarantined({ ip, userAgent: ua })) {
        return { ok: false, status: 403, error: "REPEATER_OR_PROXY_BLOCKED" };
      }
      const hdrCheck = validateHandshakeClientHeaders(reqObj, engine.mode, {
        requireScriptDest: true,
        fromTrustedProxy,
        blockAiCrawlers: engine.blockAiCrawlers,
      });
      if (!hdrCheck.ok) {
        const sfdHdr = String(reqObj.headers["sec-fetch-dest"] || "").trim().toLowerCase();
        // Browser extensions (e.g. Wappalyzer MV3 service worker) legitimately send Sec-Fetch-Dest: empty
        // with Sec-Fetch-Site: none|same-origin; block them 403 (no-store) WITHOUT penalizing the user's browser!
        const isExtensionSubFetch =
          sfdHdr === "empty" &&
          (hdrCheck.error === "SCRIPT_FETCH_DEST_REQUIRED" || hdrCheck.error === "FETCH_METADATA_REQUIRED");
        if (!isExtensionSubFetch) {
          engine.recordProbeViolation({ ip, userAgent: ua, path: targetPath, reason: hdrCheck.error });
        }
        return hdrCheck;
      }
      if (requireScriptReferer) {
        const ref = String(reqObj.headers["referer"] || "").trim();
        let refHost = "";
        if (ref && /^https?:\/\/[^/\\]/i.test(ref)) {
          try {
            const ru = new URL(ref);
            if ((ru.protocol === "http:" || ru.protocol === "https:") && !ru.username && !ru.password) {
              refHost = normalizeHostDefaultPort(ru.host, ru.protocol);
            }
          } catch {}
        }
        const normHost = normalizeHostDefaultPort(String(reqObj.headers["host"] || "").trim().toLowerCase());
        const xfh = fromTrustedProxy
          ? normalizeHostDefaultPort(String(reqObj.headers["x-forwarded-host"] || "").split(",", 1)[0] || "")
          : "";
        if (!refHost || ((!normHost || refHost !== normHost) && (!xfh || refHost !== xfh))) {
          engine.recordProbeViolation({ ip, userAgent: ua, path: targetPath, reason: "SCRIPT_REFERER_REQUIRED" });
          return { ok: false, status: 403, error: "SCRIPT_REFERER_REQUIRED" };
        }
      }
      if (requireScriptSecChUa) {
        const xfpFirst = fromTrustedProxy
          ? String(reqObj.headers["x-forwarded-proto"] || "").split(",", 1)[0].trim().toLowerCase()
          : "";
        const isHttps = Boolean(reqObj.socket?.encrypted) || xfpFirst === "https";
        if (isHttps && parseBrowserMajorChrome(ua) >= 90 && !String(reqObj.headers["sec-ch-ua"] || "").trim()) {
          engine.recordProbeViolation({ ip, userAgent: ua, path: targetPath, reason: "SCRIPT_SEC_CH_UA_REQUIRED" });
          return { ok: false, status: 403, error: "SCRIPT_SEC_CH_UA_REQUIRED" };
        }
      }
      return { ok: true };
    };

    if ((req.method === "GET" || req.method === "HEAD") && pathname === guardRoutePath) {
      const isHead = req.method === "HEAD";
      if (enforceScriptFetchDest && engine.mode !== "off") {
        const gate = checkScriptAssetGate(req, guardRoutePath, getTrustInfo());
        if (!gate.ok) {
          sendJson(res, gate.status, { ok: false, error: gate.error }, { "Cache-Control": "no-store", Vary: "Accept-Encoding, Sec-Fetch-Dest" }, isHead, req);
          return true;
        }
      }
      if (useStaticSri || engine.mode === "off") {
        const query = qIdxUrl >= 0 ? urlStr.slice(qIdxUrl + 1) : "";
        const hasMatchingVer = guardVerQueryRe.test(query);
        const ccVal =
          enforceScriptFetchDest && engine.mode !== "off"
            ? "private, no-store, no-transform"
            : hasMatchingVer
              ? "public, max-age=31536000, immutable, no-transform"
              : "public, no-cache, no-transform";
        const varyVal = enforceScriptFetchDest ? "Accept-Encoding, Sec-Fetch-Dest" : "Accept-Encoding";
        const asset = pickStaticGuardEncoding(req);
        const inm = String(req.headers["if-none-match"] || "").trim();
        const inmMatches =
          Boolean(inm) &&
          (inm === "*" ||
            inm === asset.etag ||
            inm === `W/${asset.etag}` ||
            (inm.includes(",") && inm.split(",").some((t) => { const s = t.trim(); return s === "*" || s === asset.etag || s === `W/${asset.etag}`; })));
        if (inmMatches) {
          res.writeHead(304, {
            ETag: asset.etag,
            "Cache-Control": ccVal,
            Vary: varyVal,
          });
          res.end();
          return true;
        }
        res.writeHead(200, {
          "Content-Type": "application/javascript; charset=utf-8",
          "Cache-Control": ccVal,
          ETag: asset.etag,
          Vary: varyVal,
          ...(asset.enc ? { "Content-Encoding": asset.enc } : {}),
          "X-Content-Type-Options": "nosniff",
          "Content-Length": asset.buf.length,
        });
        if (isHead) res.end();
        else res.end(asset.buf);
        return true;
      }
      let boot = null;
      if (!isHead) {
        const { expressTrustsProxy, remoteInTrustedProxies, fromTrustedProxy } = getTrustInfo();
        const ip = engine.extractClientIp(req, expressTrustsProxy, remoteInTrustedProxies);
        const ua = String(req.headers["user-agent"] || "");
        const bootEligible =
          engine.mode !== "off" &&
          validateHandshakeClientHeaders(req, engine.mode, {
            requireScriptDest: true,
            fromTrustedProxy,
            blockAiCrawlers: engine.blockAiCrawlers,
          }).ok;
        boot = bootEligible && engine.allowBoot(ip) ? engine.issueBootChallenge({ ip, userAgent: ua }) : null;
      }
      const dyn = encodeDynamicBootParts(boot);
      res.writeHead(200, {
        "Content-Type": "application/javascript; charset=utf-8",
        "Cache-Control": "no-store, private, no-transform",
        "Vary": "User-Agent",
        "X-Content-Type-Options": "nosniff",
        "Content-Length": dyn.byteLength,
      });
      if (isHead) {
        res.end();
      } else if (typeof res.write === "function" && dyn.parts.length > 1) {
        for (let i = 0; i < dyn.parts.length - 1; i++) res.write(dyn.parts[i]);
        res.end(dyn.parts[dyn.parts.length - 1]);
      } else {
        res.end(dyn.parts.length === 1 ? dyn.parts[0] : Buffer.concat(dyn.parts, dyn.byteLength));
      }
      return true;
    }

    if ((req.method === "GET" || req.method === "HEAD") && pathname === healthRoutePath) {
      if (engine.stealthMode && engine.mode !== "off" && engine.mode !== "monitor") {
        const { expressTrustsProxy, remoteInTrustedProxies } = getTrustInfo();
        const ip = engine.extractClientIp(req, expressTrustsProxy, remoteInTrustedProxies);
        engine.recordProbeViolation({ ip, userAgent: req.headers["user-agent"] || "", path: pathname, reason: "HONEYTRAP_HEALTH", hard: true });
        sendJson(res, 404, { ok: false, error: "NOT_FOUND" }, {}, req.method === "HEAD", req);
        return true;
      }
      sendJson(res, 200, { ok: true, mode: engine.mode }, {}, req.method === "HEAD");
      return true;
    }

    if (req.method === "GET" && pathname === bootRoutePath) {
      if (disableBootEndpoint) {
        const { expressTrustsProxy, remoteInTrustedProxies } = getTrustInfo();
        const ip = engine.extractClientIp(req, expressTrustsProxy, remoteInTrustedProxies);
        engine.recordProbeViolation({ ip, userAgent: req.headers["user-agent"] || "", path: bootRoutePath, reason: "DISABLED_BOOT_PROBE", hard: true });
        sendJson(res, 404, { ok: false, error: "NOT_FOUND" }, {}, false, req);
        return true;
      }
      const { expressTrustsProxy, remoteInTrustedProxies, fromTrustedProxy } = getTrustInfo();
      const hdrCheck = validateHandshakeClientHeaders(req, engine.mode, {
        fromTrustedProxy,
        blockAiCrawlers: engine.blockAiCrawlers,
      });
      if (!hdrCheck.ok) {
        sendJson(res, hdrCheck.status, { ok: false, error: hdrCheck.error });
        return true;
      }
      const ip = engine.extractClientIp(req, expressTrustsProxy, remoteInTrustedProxies);
      if (engine.mode !== "off" && engine.mode !== "monitor" && engine.isQuarantined({ ip, userAgent: req.headers["user-agent"] || "" })) {
        sendJson(res, 403, { ok: false, error: "REPEATER_OR_PROXY_BLOCKED" }, {}, false, req);
        return true;
      }
      if (!engine.allowBoot(ip)) {
        sendJson(res, 429, { ok: false, error: "HANDSHAKE_RATE_LIMITED" });
        return true;
      }
      const boot = engine.issueBootChallenge({
        ip,
        userAgent: req.headers["user-agent"] || "",
      });
      if (!boot) {
        sendJson(res, 503, { ok: false, error: "BOOT_CAPACITY_EXCEEDED" });
        return true;
      }
      sendJson(res, 200, { ok: true, ...boot }, { "Vary": "Origin, User-Agent" });
      return true;
    }

    if (req.method === "POST" && pathname === handshakeRoutePath) {
      const { expressTrustsProxy, remoteInTrustedProxies, fromTrustedProxy } = getTrustInfo();
      const hdrCheck = validateHandshakeClientHeaders(req, engine.mode, {
        fromTrustedProxy,
        blockAiCrawlers: engine.blockAiCrawlers,
      });
      if (!hdrCheck.ok) {
        const ip = engine.extractClientIp(req, expressTrustsProxy, remoteInTrustedProxies);
        engine.recordProbeViolation({ ip, userAgent: req.headers["user-agent"] || "", path: handshakeRoutePath, reason: hdrCheck.error });
        sendJson(res, hdrCheck.status, { ok: false, error: hdrCheck.error }, {}, false, req);
        return true;
      }
      const ip = engine.extractClientIp(req, expressTrustsProxy, remoteInTrustedProxies);
      const reqUa = req.headers["user-agent"] || "";
      if (engine.mode !== "off" && engine.mode !== "monitor" && engine.isQuarantined({ ip, userAgent: reqUa })) {
        sendJson(res, 403, { ok: false, error: "REPEATER_OR_PROXY_BLOCKED" }, {}, false, req);
        return true;
      }
      if (!engine.allowHandshake(ip)) {
        sendJson(res, 429, { ok: false, error: "HANDSHAKE_RATE_LIMITED" }, {}, false, req);
        return true;
      }

      let hsBody = {};
      if (req.rawBody && Buffer.isBuffer(req.rawBody)) {
        try {
          hsBody = req.rawBody.length > 0 ? JSON.parse(req.rawBody.toString("utf8")) : {};
        } catch {
          sendJson(res, 400, { ok: false, error: "BAD_HANDSHAKE_JSON" }, {}, false, req);
          return true;
        }
      } else if (Buffer.isBuffer(req.body)) {
        try {
          hsBody = req.body.length > 0 ? JSON.parse(req.body.toString("utf8")) : {};
        } catch {
          sendJson(res, 400, { ok: false, error: "BAD_HANDSHAKE_JSON" }, {}, false, req);
          return true;
        }
      } else if (typeof req.body === "string") {
        try {
          hsBody = req.body.length > 0 ? JSON.parse(req.body) : {};
        } catch {
          sendJson(res, 400, { ok: false, error: "BAD_HANDSHAKE_JSON" }, {}, false, req);
          return true;
        }
      } else if ((req._body || req.readableEnded) && req.body && typeof req.body === "object") {
        hsBody = req.body;
      } else if (!req.readableEnded) {
        try {
          const raw = await readRequestBody(req, 8192, Math.min(bodyReadTimeoutMs, 10_000));
          hsBody = raw.length > 0 ? JSON.parse(raw.toString("utf8")) : {};
        } catch (e) {
          sendJson(res, e.statusCode || 400, { ok: false, error: e.message === "REQUEST_BODY_TIMEOUT" ? "REQUEST_BODY_TIMEOUT" : "BAD_HANDSHAKE" }, {}, false, req);
          return true;
        }
      }

      if (!hsBody || typeof hsBody !== "object" || Array.isArray(hsBody)) {
        sendJson(res, 400, { ok: false, error: "BAD_HANDSHAKE" }, {}, false, req);
        return true;
      }

      const ua = req.headers["user-agent"] || "";
      const enforcing = engine.mode === "strict" || engine.mode === "balanced" || engine.mode === "paranoid";
      let bootChallenge = "";
      // Enforce boot-token challenge binding whenever requireBootToken is true OR verifyBrowserIntegrity (unified VeilBreak) is active in enforcing modes!
      if (engine.mode !== "off" && (engine.requireBootToken || (verifyBrowserIntegrity && enforcing))) {
        const bootRes = engine.consumeBootChallenge({
          bootToken: hsBody.bootToken,
          powNonce: hsBody.powNonce,
          ip,
          userAgent: ua,
        });
        if (!bootRes.ok) {
          if (enforcing && bootRes.error !== "BOOT_CAPACITY_EXCEEDED") {
            engine.recordHandshakeViolation({
              ip,
              userAgent: ua,
              hard: bootRes.error === "BOOT_TOKEN_REPLAYED_OR_INVALID" || bootRes.error === "BOOT_TOKEN_UA_MISMATCH",
            });
          }
          sendJson(res, bootRes.error === "BOOT_CAPACITY_EXCEEDED" ? 503 : 403, { ok: false, error: bootRes.error }, {}, false, req);
          return true;
        }
        if (extStore && bootRes.tokenId) {
          const bKey = `ps:bt:${bootRes.tokenId}`;
          const btTtl = Math.max(60_000, engine.bootTokenTtlMs);
          const bootClaimDeadlineMs = Date.now() + storeOpTimeoutMs;
          let claimed = false;
          if (typeof extStore.setIfNotExists === "function") {
            claimed = Boolean(
              await boundedExtWrite((opOpts) => extStore.setIfNotExists(bKey, 1, btTtl, opOpts), bootClaimDeadlineMs, "BOOT_TOKEN_CLAIM_TIMEOUT")
            );
          } else if (typeof extStore.compareAndSet === "function") {
            claimed = Boolean(
              await boundedExtWrite((opOpts) => extStore.compareAndSet(bKey, null, 1, btTtl, opOpts), bootClaimDeadlineMs, "BOOT_TOKEN_CLAIM_TIMEOUT")
            );
          } else if (singleWorkerStore) {
            const seen = Boolean(
              await boundedExtGet(bKey, bootClaimDeadlineMs, "BOOT_TOKEN_CLAIM_TIMEOUT")
            );
            if (!seen) {
              await boundedExtWrite((opOpts) => extStore.set(bKey, 1, btTtl, opOpts), bootClaimDeadlineMs, "BOOT_TOKEN_CLAIM_TIMEOUT");
              claimed = true;
            }
          } else {
            throw new Error("SHARED_STORE_ATOMIC_BOOT_CLAIM_REQUIRED");
          }
          if (!claimed) {
            sendJson(res, 403, { ok: false, error: "BOOT_TOKEN_REPLAYED_OR_INVALID" }, {}, false, req);
            return true;
          }
        }
        bootChallenge = bootRes.challenge || "";
      }

      // Bypass 2 guard: verify runtime function integrity hash (strict/paranoid enforce exact match; balanced still rejects explicit tamper sentinels!)
      const suppliedHash = typeof hsBody.guardHash === "string" ? hsBody.guardHash.trim().toLowerCase() : "";
      const isTamperSentinel = suppliedHash === "tampered_subtle" || suppliedHash === "tampered_guard" || suppliedHash === "tampered_console";
      if (enforcing) {
        if (isTamperSentinel) {
          engine.recordHandshakeViolation({ ip, userAgent: ua, hard: true });
          sendJson(res, 403, { ok: false, error: "GUARD_INTEGRITY_MISMATCH" });
          return true;
        }
        if (engine.requireGuardIntegrity) {
          if (!suppliedHash || !safeEqualHex(suppliedHash, expectedGuardHash)) {
            engine.recordHandshakeViolation({ ip, userAgent: ua, hard: true });
            sendJson(res, 403, { ok: false, error: "GUARD_INTEGRITY_MISMATCH" });
            return true;
          }
        }
      }

      // Active CDP gate at handshake strictly honors engine.blockCdpActive (so explicit blockCdpActive:false / unified antiCdp:false is never overridden!)
      if (enforcing && engine.blockCdpActive && hsBody.cdpActive === true) {
        engine.recordHandshakeViolation({ ip, userAgent: ua, hard: true });
        sendJson(res, 403, { ok: false, error: "CDP_ACTIVE_DENIED" });
        return true;
      }

      // Bypass 4 & Unified VeilBreak bridge: optional browser-integrity verification at handshake!
      if (verifyBrowserIntegrity && engine.mode !== "off") {
        let bv;
        try {
          bv = await verifyBrowserIntegrity({
            req,
            ip,
            userAgent: ua,
            headers: req.headers,
            challenge: bootChallenge,
            bootToken: typeof hsBody.bootToken === "string" ? hsBody.bootToken : "",
            browserProof: hsBody.browserProof ?? null,
            cdpActive: hsBody.cdpActive === true,
            mode: engine.mode,
          });
        } catch {
          bv = { ok: false, blocked: true, reasons: ["BROWSER_INTEGRITY_ERROR"] };
        }
        if (bv && (bv.blocked || bv.ok === false) && engine.mode !== "monitor") {
          const vbReasons = Array.isArray(bv.reasons) ? bv.reasons : [];
          const hardVb =
            (Number(bv.score) || 0) >= 6 ||
            vbReasons.includes("BROWSER_WITNESS_MISMATCH") ||
            vbReasons.includes("BROWSER_PROOF_DIGEST_MISMATCH") ||
            vbReasons.includes("BROWSER_PROOF_INVALID") ||
            vbReasons.includes("CDP_ACTIVE_DENIED") ||
            vbReasons.includes("CDP_RUNTIME_ENABLE") ||
            vbReasons.includes("HEADLESS_SOFTWARE_WEBGL") ||
            vbReasons.includes("NATIVE_FUNCTION_TAMPERED") ||
            vbReasons.includes("WORKER_REALM_CONTRADICTION") ||
            vbReasons.includes("VIEWPORT_GEOMETRY_IMPOSSIBILITY") ||
            vbReasons.includes("AUTOMATION_GLOBAL_ARTIFACT") ||
            vbReasons.includes("WEBDRIVER_FLAG") ||
            vbReasons.includes("WEBDRIVER_GETTER_SPOOFED");
          engine.recordHandshakeViolation({ ip, userAgent: ua, hard: hardVb });
          const errPayload = exposeDebugHeaders
            ? { ok: false, error: "BROWSER_INTEGRITY_FAILED", reasons: vbReasons }
            : { ok: false, error: "BROWSER_INTEGRITY_FAILED" };
          sendJson(res, 403, errPayload);
          return true;
        }
        if (enforcing && engine.blockCdpActive && bv && bv.cdpActive === true) {
          engine.recordHandshakeViolation({ ip, userAgent: ua, hard: true });
          sendJson(res, 403, { ok: false, error: "CDP_ACTIVE_DENIED" });
          return true;
        }
      }

      // HTTP /handshake ALWAYS enforces ephemeral ECDH P-256 (PS_ECDH_V2) — ZERO plaintext sessionKeyHex on the wire!
      if (typeof hsBody.clientPubB64 !== "string" || !hsBody.clientPubB64.trim()) {
        sendJson(res, 400, { ok: false, error: "ECDH_KEY_REQUIRED" });
        return true;
      }

      const bpDigest =
        hsBody.browserProof && typeof hsBody.browserProof === "object" && typeof hsBody.browserProof.d === "string"
          ? hsBody.browserProof.d
          : "";
      const hasClientAttest =
        hsBody.guardHash !== undefined || hsBody.cdpActive !== undefined || hsBody.browserProof !== undefined;
      const hsBind = hasClientAttest
        ? sha256Hex(`${typeof hsBody.guardHash === "string" ? hsBody.guardHash : ""}|${hsBody.cdpActive === true ? "1" : "0"}|${bpDigest}`)
        : "";

      const issuePayload = {
        ip,
        userAgent: ua,
        origin: req.headers["origin"] || "",
        clientPubB64: hsBody.clientPubB64,
        bootToken: typeof hsBody.bootToken === "string" ? hsBody.bootToken : "",
        hsBind,
      };
      let sess = engine.issueSession(issuePayload);
      if (!sess && usesEdgeJournal && extStore && typeof engine._listLocalSessionIds === "function") {
        // Reconcile locally cached sessions against durable journal state before rejecting at capacity,
        // bounding total store reads (including journal edge walks) per handshake and resuming from a
        // rotating cursor so later handshakes continue without restarting or evicting live sessions.
        const MAX_RECLAIM_STORE_READS = 256;
        const scanLimit = Math.min(engine.maxSessions, MAX_RECLAIM_STORE_READS);
        const startCursor = reclaimScanCursor;
        const startEpoch = reclaimScanEpoch;
        const candidates = engine._listLocalSessionIds(scanLimit, startCursor);
        const readBudget = { remaining: MAX_RECLAIM_STORE_READS };
        const reclaimDeadlineMs = Date.now() + storeOpTimeoutMs;
        let reclaimedAny = false;
        let completedCandidates = 0;
        for (const candSid of candidates) {
          if (readBudget.remaining <= 0 || Date.now() >= reclaimDeadlineMs) break;
          try {
            readBudget.remaining -= 1;
            const rawSnap = await boundedExtGet(`ps:sess:${candSid}`, reclaimDeadlineMs, "SESSION_STORE_TIMEOUT");
            const resolved = isValidSessionSnap(rawSnap)
              ? await resolveLatestStoredSession(candSid, rawSnap, readBudget, true, reclaimDeadlineMs)
              : { snap: null, budgetExhausted: false };
            const latest = resolved.snap;
            if (latest && (latest.journalExhausted || Number(latest.journalSteps || 0) >= MAX_EDGE_JOURNAL_RECORDS)) {
              // Recheck that the candidate is still locally cached and matches the durable snapshot
              // before reclaiming, so a concurrent handshake cannot import an evicted candidate and evict a live session.
              const curCached = engine.exportSessionRecord(candSid);
              if (
                curCached &&
                curCached.sessionId === latest.sessionId &&
                (!curCached.keyB64 || !latest.keyB64 || curCached.keyB64 === latest.keyB64) &&
                Number(latest.lastSeq || 0) >= Number(curCached.lastSeq || 0)
              ) {
                engine.importSessionRecord({ ...latest, journalExhausted: true });
                completedCandidates += 1;
                reclaimedAny = true;
                break;
              }
            }
            if (resolved.budgetExhausted) break;
            completedCandidates += 1;
          } catch (reclaimErr) {
            completedCandidates += 1;
            // Keep unverified candidate protected when durable lookup fails or times out.
            if (reclaimErr && (reclaimErr.code === "SESSION_STORE_TIMEOUT" || reclaimErr.code === "SHARED_STORE_READ_SATURATED")) break;
          }
        }
        if (reclaimScanEpoch === startEpoch && completedCandidates > 0) {
          reclaimScanCursor = (startCursor + completedCandidates) % Math.max(1, engine.maxSessions);
          reclaimScanEpoch += 1;
        }
        if (reclaimedAny) {
          sess = engine.issueSession(issuePayload);
        }
      }
      if (!sess) {
        sendJson(res, 503, { ok: false, error: "SESSION_CAPACITY_EXCEEDED" });
        return true;
      }
      if (sess.error) {
        sendJson(res, 400, { ok: false, error: sess.error });
        return true;
      }
      if (extStore && sess.sessionId) {
        const snap = engine.exportSessionRecord(sess.sessionId);
        if (!snap || !Number.isFinite(snap.exp) || snap.exp <= Date.now()) {
          if (typeof engine._deleteLocalSessionRecord === "function") {
            engine._deleteLocalSessionRecord(sess.sessionId, snap ? snap.keyB64 : undefined);
          }
          throw Object.assign(new Error("SESSION_STORE_TIMEOUT"), {
            code: "SESSION_STORE_TIMEOUT",
            retryable: true,
            statusCode: 503,
          });
        }
        try {
          await boundedExtWrite(
            (opOpts) => extStore.set(`ps:sess:${sess.sessionId}`, snap, engine.sessionTtlMs, opOpts),
            Date.now() + storeOpTimeoutMs,
            "SESSION_STORE_TIMEOUT"
          );
          if (!Number.isFinite(snap.exp) || snap.exp <= Date.now()) {
            throw Object.assign(new Error("SESSION_STORE_TIMEOUT"), {
              code: "SESSION_STORE_TIMEOUT",
              retryable: true,
              statusCode: 503,
            });
          }
        } catch (persistErr) {
          if (typeof engine._deleteLocalSessionRecord === "function") {
            engine._deleteLocalSessionRecord(sess.sessionId, snap.keyB64);
          }
          throw persistErr;
        }
      }
      if (engine.rateLimiter) {
        engine.rateLimiter.recordSuccess({ ip, userAgent: ua });
      }
      const nextBoot =
        disableBootEndpoint && engine.mode !== "off" && engine.allowBoot(ip)
          ? engine.issueBootChallenge({ ip, userAgent: ua })
          : null;
      sendJson(res, 200, { ok: true, ...sess, ...(nextBoot ? { nextBoot } : {}) }, { "Vary": "Origin, User-Agent" });
      return true;
    }

    // Honeytrap & unknown internal shield route probes (counts directly against progressive trial rate limiter!)
    if (engine.mode !== "off" && engine.mode !== "monitor") {
      const isUnknownControl = pathname.startsWith(`${basePath}/`) && pathname !== guardRoutePath && pathname !== handshakeRoutePath && pathname !== bootRoutePath && pathname !== healthRoutePath;
      const isStealthHoneytrap =
        engine.stealthMode &&
        (isUnknownControl ||
          (basePath !== "/__proxysnare" && pathname.startsWith("/__proxysnare/")) ||
          pathname.startsWith("/__veilbreak/") ||
          honeytrapPrefixes.some((pfx) => pathname.startsWith(pfx)));
      if (isStealthHoneytrap) {
        const { expressTrustsProxy, remoteInTrustedProxies } = getTrustInfo();
        const ip = engine.extractClientIp(req, expressTrustsProxy, remoteInTrustedProxies);
        engine.recordProbeViolation({ ip, userAgent: req.headers["user-agent"] || "", path: pathname, reason: "HONEYTRAP_PROBE", hard: true });
        sendJson(res, 404, { ok: false, error: "NOT_FOUND" }, { "Cache-Control": "no-store" }, req.method === "HEAD", req);
        return true;
      }
      if (scriptPathsSet.size > 0 && scriptPathsSet.has(pathname.toLowerCase())) {
        if (req.method !== "GET" && req.method !== "HEAD") {
          const { expressTrustsProxy, remoteInTrustedProxies } = getTrustInfo();
          const ip = engine.extractClientIp(req, expressTrustsProxy, remoteInTrustedProxies);
          engine.recordProbeViolation({ ip, userAgent: req.headers["user-agent"] || "", path: pathname, reason: "SCRIPT_BAD_METHOD" });
          sendJson(res, 403, { ok: false, error: "SCRIPT_FETCH_DEST_REQUIRED" }, { "Cache-Control": "no-store" }, false, req);
          return true;
        }
        const gate = checkScriptAssetGate(req, pathname, getTrustInfo());
        if (!gate.ok) {
          sendJson(res, gate.status, { ok: false, error: gate.error }, { "Cache-Control": "no-store", Vary: "Accept-Encoding, Sec-Fetch-Dest" }, req.method === "HEAD", req);
          return true;
        }
      }
    }

    if (engine.mode === "off") {
      if (typeof next === "function") next();
      return false;
    }

    const overrideProtected = engine.hasProtectedOverrideHeader(req.headers);
    const pathProt = engine.inspectPathProtection(urlStr, isCleanAscii ? pathname : null);
    const isProtected = pathProt.protected || overrideProtected;

    const hasBodyHdr = hasRequestBodyHeader(req.headers);
    const isCorsPreflight =
      req.method === "OPTIONS" &&
      Boolean(String(req.headers?.["access-control-request-method"] || "").trim()) &&
      Boolean(String(req.headers?.["origin"] || "").trim()) &&
      !hasBodyHdr &&
      !req.headers?.["x-ps-session"];
    const methodHasBody =
      req.method !== "GET" &&
      req.method !== "HEAD" &&
      !(req.method === "OPTIONS" && isCorsPreflight);

    // Reject unsigned body smuggling on protected GET/HEAD requests (unless CL+TE smuggling which inspectRequest scores)
    if (
      isProtected &&
      (req.method === "GET" || req.method === "HEAD") &&
      engine.mode !== "monitor" &&
      !((req.headers?.["content-length"] && req.headers?.["transfer-encoding"]))
    ) {
      if (hasBodyHdr) {
        sendJson(res, 400, { ok: false, error: "BODY_NOT_ALLOWED_ON_GET_HEAD" }, {}, false, req);
        return true;
      }
    }

    const enforcingMode = engine.mode === "strict" || engine.mode === "balanced" || engine.mode === "paranoid";
    const isOptionsAcrm = req.method === "OPTIONS" && !hasBodyHdr && Boolean(String(req.headers?.["access-control-request-method"] || "").trim());
    const NONCE_BURN_MAX_BYTES = Math.min(options.maxBodyBytes || 1024 * 1024, 65536);
    const clRawBurn = req.headers?.["content-length"];
    const clBurnStr = Array.isArray(clRawBurn) ? clRawBurn.join(",").trim() : String(clRawBurn ?? "").trim();
    const clWithinBurnCap = clBurnStr === "" || (/^\d+$/.test(clBurnStr) && Number(clBurnStr) <= NONCE_BURN_MAX_BYTES);
    // Single-pass header pre-evaluation BEFORE distributed extStore.get() and body buffering:
    // skips extStore.get() on unsigned CORS preflights, malformed X-PS-* headers, and unauthenticated CLI/crawler/large-body floods,
    // while allowing live-session nonce burning on <=64KB requests across workers!
    let psSidHdr = "";
    let preBodyHdrInfo = null;
    let psSyntaxOk = false;
    let preGuaranteedLocal = 0;
    let awaitedExtStore = false;
    let loadedExhaustedSnap = null;
    let observedExhaustedSnap = null;
    const mayNeedExtStore = Boolean(extStore && req.headers?.["x-ps-session"]);
    const mayNeedUnprotPsCheck = !isProtected && methodHasBody && Boolean(req.headers?.["x-ps-session"]);
    if (mayNeedExtStore || mayNeedUnprotPsCheck) {
      const preLocal = evaluatePreBodyMinScore(req.headers, {
        mode: engine.mode,
        blockAiCrawlers: engine.blockAiCrawlers,
        blockAutomationOnAllRoutes: engine.blockAutomationOnAllRoutes,
        hasSession: null,
        isProtected,
        overrideProtected,
        method: req.method,
        rawHeaders: Array.isArray(req.rawHeaders) ? req.rawHeaders : null,
        skipOverrides: true,
        now: reqArrivalMs,
      });
      preBodyHdrInfo = preLocal.hdrInfo;
      psSyntaxOk = Boolean(preBodyHdrInfo.psSyntaxOk);
      preGuaranteedLocal = preLocal.guaranteed;
      if (mayNeedExtStore && psSyntaxOk) {
        psSidHdr = String(preBodyHdrInfo.map["x-ps-session"] || "").trim();
        const allowBurnLookup = !preBodyHdrInfo.cliUa && !preBodyHdrInfo.isAiCrawler && (!methodHasBody || clWithinBurnCap);
        if (!(enforcingMode && preGuaranteedLocal >= engine.threshold) || allowBurnLookup) {
          const lookupDeadlineMs = Date.now() + storeOpTimeoutMs;
          const rawSnap = await boundedExtGet(`ps:sess:${psSidHdr}`, lookupDeadlineMs, "SESSION_STORE_TIMEOUT");
          const snap = isValidSessionSnap(rawSnap)
            ? await resolveLatestStoredSession(psSidHdr, rawSnap, null, true, lookupDeadlineMs)
            : null;
          awaitedExtStore = true;
          if (snap) {
            if (usesEdgeJournal && isValidSessionSnap(rawSnap) && Number(snap.lastSeq || 0) > Number(rawSnap.lastSeq || 0)) {
              scheduleHeadMaintenance(psSidHdr, snap, rawSnap);
            }
            const curLive = engine.exportSessionRecord(psSidHdr);
            const snapExhausted = Boolean(
              snap.journalExhausted || Number(snap.journalSteps || 0) >= MAX_EDGE_JOURNAL_RECORDS
            );
            if (snapExhausted) {
              observedExhaustedSnap = snap;
            }
            if (snapExhausted && !curLive) {
              // Track exhausted durable snapshot without importing into live cache (avoids evicting live sessions)
              // so cold workers enforce the same journal-limit outcome as warm workers.
              loadedExhaustedSnap = snap;
            } else if (
              !curLive ||
              Number(snap.lastSeq || 0) > Number(curLive.lastSeq || 0) ||
              (snapExhausted && !curLive.journalExhausted)
            ) {
              engine.importSessionRecord(snap);
            }
          }
        }
      }
    }

    // On unprotected routes, ONLY buffer the request body when all 6 required X-PS-* proof headers are
    // present AND syntactically valid (prevents 413 DoS on streaming upload routes via a single dummy X-PS-* header!).
    const hasPsHeader = !isProtected && methodHasBody && psSyntaxOk;

    let bodyBuf = EMPTY_BUF;
    let readFromStream = false;
    let bodySkipped = false;
    const needBodyForInspection = isProtected || hasPsHeader;
    const reqCt = String(req.headers?.["content-type"] || "").toLowerCase();

    // Evaluate enforcing-mode pre-body flood gate BEFORE both Express pre-parsed req.body re-serialization and raw-stream buffering,
    // while reading <=64KB bodies when the caller proves possession of the live 96-bit rotating canary so blocked valid-HMAC nonces are always burned!
    let preBodyGateBlocked = false;
    let preBodyHasLiveCanary = false;
    if (enforcingMode && needBodyForInspection && methodHasBody && !isOptionsAcrm && !(req.rawBody && Buffer.isBuffer(req.rawBody))) {
      if (!preBodyHdrInfo) {
        const preEval = evaluatePreBodyMinScore(req.headers, {
          mode: engine.mode,
          blockAiCrawlers: engine.blockAiCrawlers,
          blockAutomationOnAllRoutes: engine.blockAutomationOnAllRoutes,
          hasSession: null,
          isProtected,
          overrideProtected,
          method: req.method,
          rawHeaders: Array.isArray(req.rawHeaders) ? req.rawHeaders : null,
          skipOverrides: true,
          now: reqArrivalMs,
        });
        preBodyHdrInfo = preEval.hdrInfo;
        psSyntaxOk = Boolean(preBodyHdrInfo.psSyntaxOk);
        preGuaranteedLocal = preEval.guaranteed;
      }
      let g = preGuaranteedLocal;
      if (psSyntaxOk) {
        const preSessRes = engine.precheckSessionHeaders(preBodyHdrInfo, reqArrivalMs);
        g += preSessRes.pen;
        preBodyHasLiveCanary = preSessRes.hasLiveCanaryNonce;
      }
      preBodyGateBlocked = g >= engine.threshold;
    }

    const skipPreAuthBody = preBodyGateBlocked && !(preBodyHasLiveCanary && clWithinBurnCap);
    if (req.rawBody && Buffer.isBuffer(req.rawBody)) {
      bodyBuf = req.rawBody;
    } else if (skipPreAuthBody) {
      bodySkipped = true;
    } else if (needBodyForInspection && methodHasBody && Buffer.isBuffer(req.body)) {
      bodyBuf = req.body;
    } else if (needBodyForInspection && methodHasBody && typeof req.body === "string") {
      bodyBuf = Buffer.from(req.body, "utf8");
    } else if (needBodyForInspection && methodHasBody && (req._body || req.readableEnded) && req.body && typeof req.body === "object") {
      if (
        (!req.headers?.["content-length"] || String(req.headers?.["content-length"] || "").trim() === "0") &&
        !req.headers?.["transfer-encoding"] &&
        Object.keys(req.body).length === 0
      ) {
        bodyBuf = EMPTY_BUF;
      } else if (reqCt.includes("application/x-www-form-urlencoded")) {
        const usp = new URLSearchParams();
        for (const [k, v] of Object.entries(req.body)) {
          if (Array.isArray(v)) {
            for (const item of v) {
              if (item !== undefined && item !== null) usp.append(k, String(item));
            }
          } else if (v !== undefined && v !== null) {
            usp.append(k, String(v));
          }
        }
        bodyBuf = Buffer.from(usp.toString(), "utf8");
      } else {
        bodyBuf = Buffer.from(JSON.stringify(req.body), "utf8");
      }
    } else if (needBodyForInspection && methodHasBody) {
      const readLimit = preBodyGateBlocked ? NONCE_BURN_MAX_BYTES : (options.maxBodyBytes || 1024 * 1024);
      try {
        bodyBuf = await readRequestBody(req, readLimit, bodyReadTimeoutMs);
        readFromStream = true;
      } catch (e) {
        sendJson(res, e.statusCode || 400, { ok: false, error: e.message || "BAD_BODY" }, {}, false, req);
        return true;
      }
      req.rawBody = bodyBuf;
    }
    req.proxySnareBody = bodyBuf;

    let _clientIpCache = null;
    const getClientIpLazy = () => {
      if (_clientIpCache === null) {
        const t = getTrustInfo();
        _clientIpCache = engine.extractClientIp(req, t.expressTrustsProxy, t.remoteInTrustedProxies);
      }
      return _clientIpCache;
    };
    // Always re-sample Date.now() after async body read / extStore I/O so held bodies cannot bypass freshnessMs and usedNonces stays strictly expiry-ordered!
    const inspectNowMs = readFromStream || awaitedExtStore ? Date.now() : reqArrivalMs;
    const verdict = engine.inspectRequest({
      method: req.method,
      url: urlStr,
      headers: req.headers,
      body: bodyBuf,
      now: inspectNowMs,
      rawHeaders: Array.isArray(req.rawHeaders) ? req.rawHeaders : null,
      getFromTrustedProxy: () => getTrustInfo().fromTrustedProxy,
      getIsTrustworthyOrigin: () => isTrustworthyOriginRequest(req, getTrustInfo().fromTrustedProxy),
      precheckedProtected: isProtected,
      precomputedOverrideProtected: overrideProtected,
      precomputedPathname: pathname,
      precomputedPathCands: pathProt.cands,
      getNormIp: getClientIpLazy,
      precomputedHdrInfo: preBodyHdrInfo,
      bodySkipped,
      deferSessionAdvance: Boolean(extStore),
      deferTelemetry: Boolean(extStore),
    });

    // Multi-worker atomic single-use nonce claim to eliminate concurrent signed-request & blocked-valid-HMAC header-fixup replay races!
    // Coalesce pending work while granting dispatch ownership to at most one non-repair caller, and confirm durable burns before completing local 403s.
    const startSharedNonceClaim = (nKey, nowMs, isRepair = false, reserveForBurn = false) => {
      if (isSharedNonceExisting(nKey, nowMs)) {
        return { owner: false, promise: Promise.resolve(false) };
      }
      const existing = pendingSharedNonces.get(nKey);
      if (existing) return { owner: false, promise: existing };
      // If a prior underlying adapter write for this exact nonce key is still in flight, reuse its
      // original bounded wait only while active; once timed out, fail fast with a retryable timeout
      // and trigger reset without attaching unbounded new reactions to rawClaimP or granting ownership.
      const existingInFlight = inFlightSharedNonceByKey.get(nKey);
      if (existingInFlight) {
        if (existingInFlight.timedOut) {
          triggerBoundedStoreReset();
          const tmoErr = Object.assign(new Error("SHARED_NONCE_CLAIM_TIMEOUT"), {
            code: "SHARED_NONCE_CLAIM_TIMEOUT",
            retryable: true,
            statusCode: 503,
          });
          return { owner: false, promise: Promise.reject(tmoErr) };
        }
        if (existingInFlight.sharedWaitP) {
          return { owner: false, promise: existingInFlight.sharedWaitP };
        }
        const retryErr = Object.assign(new Error("SHARED_NONCE_CLAIM_TIMEOUT"), {
          code: "SHARED_NONCE_CLAIM_TIMEOUT",
          retryable: true,
          statusCode: 503,
        });
        return { owner: false, promise: Promise.reject(retryErr) };
      }
      const hadUnknownPrior = isSharedNonceUnknown(nKey, nowMs);
      const cap = (isRepair || reserveForBurn)
        ? MAX_PENDING_SHARED_NONCES + MAX_BURN_RESERVE_NONCES
        : MAX_PENDING_SHARED_NONCES;
      const claimDeadlineMs = Date.now() + storeOpTimeoutMs;
      const nonceExpMs = nowMs + engine.nonceTtlMs;
      const launchClaimOp = () => {
        if (inFlightSharedNonceOps.size >= cap) {
          triggerBoundedStoreReset();
          return null;
        }
        const opAc = typeof AbortController === "function" ? new AbortController() : null;
        const opOpts = opAc ? { signal: opAc.signal } : undefined;
        const opToken = {
          gen: storeTransportGen,
          nKey,
          timedOut: false,
          retired: false,
          rawClaimP: null,
          sharedWaitP: null,
          abort: (reason) => { if (opAc && !opAc.signal.aborted) { try { opAc.abort(reason); } catch {} } },
        };
        inFlightSharedNonceOps.add(opToken);
        inFlightSharedNonceByKey.set(nKey, opToken);
        const releaseOp = () => {
          inFlightSharedNonceOps.delete(opToken);
          if (inFlightSharedNonceByKey.get(nKey) === opToken) {
            inFlightSharedNonceByKey.delete(nKey);
          }
        };
        const rawClaimP = (async () => {
          let c;
          if (typeof extStore.setIfNotExists === "function") {
            c = Boolean(await extStore.setIfNotExists(nKey, 1, engine.nonceTtlMs, opOpts));
          } else if (typeof extStore.compareAndSet === "function") {
            c = Boolean(await extStore.compareAndSet(nKey, null, 1, engine.nonceTtlMs, opOpts));
          } else if (singleWorkerStore) {
            const already = await extStore.get(nKey, opOpts);
            if (already) {
              c = false;
            } else if (opToken.timedOut || opToken.retired || Date.now() >= claimDeadlineMs) {
              // Prior get settled after request deadline or reset: skip starting set and reject as timeout
              // so burn handlers cannot mistake a skipped write for a confirmed existing key.
              if (!opToken.retired) unknownSharedNonces.delete(nKey);
              const skipErr = new Error("SHARED_NONCE_CLAIM_TIMEOUT");
              skipErr.code = "SHARED_NONCE_CLAIM_TIMEOUT";
              skipErr.retryable = true;
              skipErr.statusCode = 503;
              skipErr._writeSkipped = true;
              throw skipErr;
            } else {
              await extStore.set(nKey, 1, engine.nonceTtlMs, opOpts);
              c = true;
            }
          } else {
            throw new Error("SHARED_STORE_ATOMIC_NONCE_CLAIM_REQUIRED");
          }
          if (c) {
            markSharedNonceConfirmed(nKey, nonceExpMs);
          } else if (!opToken.retired && !opToken.timedOut) {
            // Atomic conflict (or single-worker existing-key check) confirmed the nonce is already present
            // in the shared store: cache positive existence with a conservative TTL separate from ownership
            // so subsequent replays skip redundant store calls while never authorizing dispatch.
            const conflictTtlMs = Math.max(1, Math.min(engine.nonceTtlMs, Math.min(5_000, Math.floor(engine.nonceTtlMs / 4))));
            markSharedNonceExisting(nKey, Date.now() + conflictTtlMs);
          } else if (!opToken.retired) {
            unknownSharedNonces.delete(nKey);
          }
          return c;
        })();
        opToken.rawClaimP = rawClaimP;
        // Keep the adapter concurrency slot reserved after timeout/abort until the underlying operation settles
        // (via AbortSignal cancellation or completion) or extStore.reset() confirms it can no longer write.
        rawClaimP.then(releaseOp, releaseOp);
        const boundedP = awaitStoreDeadline(rawClaimP, claimDeadlineMs, "SHARED_NONCE_CLAIM_TIMEOUT").catch((err) => {
          if (err && err.code === "SHARED_NONCE_CLAIM_TIMEOUT" && !err._writeSkipped) {
            // Adapter may still complete the write later: retain unknown outcome rather than treating nonce as unclaimed.
            markSharedNonceUnknown(nKey, nonceExpMs);
            markOpTimedOut(opToken, err, inFlightSharedNonceOps);
          }
          throw err;
        });
        opToken.sharedWaitP = boundedP;
        return { opToken, boundedP };
      };
      let p;
      let opToken = null;
      if (storeResetInFlight) {
        p = (async () => {
          await waitForStoreResetGate(claimDeadlineMs, "SHARED_NONCE_CLAIM_TIMEOUT", cap, "SHARED_NONCE_SATURATED");
          if (isSharedNonceExisting(nKey, Date.now())) return false;
          if (Date.now() >= claimDeadlineMs) {
            throw Object.assign(new Error("SHARED_NONCE_CLAIM_TIMEOUT"), {
              code: "SHARED_NONCE_CLAIM_TIMEOUT",
              retryable: true,
              statusCode: 503,
              _writeSkipped: true,
            });
          }
          const started = launchClaimOp();
          if (!started) {
            throw Object.assign(new Error("SHARED_NONCE_SATURATED"), {
              code: "SHARED_NONCE_SATURATED",
              retryable: true,
              statusCode: 503,
              _writeSkipped: true,
            });
          }
          opToken = started.opToken;
          return started.boundedP;
        })();
      } else {
        // Enforce concurrency budget against active underlying adapter operations (not just active request
        // timers) so timed-out requests never let unbounded background store writes pile up.
        const started = launchClaimOp();
        if (!started) return null;
        opToken = started.opToken;
        p = started.boundedP;
      }
      pendingSharedNonces.set(nKey, p);
      const cleanupPending = () => {
        if (pendingSharedNonces.get(nKey) === p) pendingSharedNonces.delete(nKey);
        if (opToken && opToken.sharedWaitP === p) opToken.sharedWaitP = null;
      };
      p.then(cleanupPending, cleanupPending);
      return { owner: !isRepair && !hadUnknownPrior, promise: p };
    };
    let onDetectEmitted = false;
    const emitExtStoreDetect = () => {
      if (onDetectEmitted || !extStore || !(verdict.blocked || verdict.score > 0) || typeof options.onDetect !== "function") return;
      onDetectEmitted = true;
      try {
        const onDetectSid =
          psSidHdr ||
          String((preBodyHdrInfo && preBodyHdrInfo.map["x-ps-session"]) || req.headers?.["x-ps-session"] || "").trim() ||
          null;
        options.onDetect({
          ...verdict,
          ip: getClientIpLazy(),
          method: String(req.method || "GET").toUpperCase(),
          path: pathname,
          sessionId: onDetectSid,
        });
      } catch {}
    };
    const localNonceAlreadyReplayed = verdict.reasons.some((r) => r.code === "REPEATER_NONCE_REPLAYED");
    const pendingAdvance = (extStore && psSidHdr && !verdict.blocked && !localNonceAlreadyReplayed && verdict._pendingAdvance)
      ? verdict._pendingAdvance
      : null;
    if (extStore && psSidHdr && (verdict.nextCanary || verdict._nonceBurned || localNonceAlreadyReplayed)) {
      const psNonceHdr = String((preBodyHdrInfo && preBodyHdrInfo.map["x-ps-nonce"]) || req.headers?.["x-ps-nonce"] || "").trim();
      if (/^[A-Za-z0-9_-]{8,64}$/.test(psNonceHdr)) {
        const nKey = `ps:nonce:${psSidHdr}:${psNonceHdr}`;
        const nowClaimMs = Date.now();
        if (localNonceAlreadyReplayed) {
          verdict.nextCanary = null;
          verdict.canaryAck = null;
          if (engine.mode !== "monitor") {
            verdict.blocked = true;
            verdict.ok = false;
          }
          if (!isSharedNonceConfirmed(nKey, nowClaimMs) && !isSharedNonceExisting(nKey, nowClaimMs)) {
            const existingPending = pendingSharedNonces.get(nKey);
            try {
              if (existingPending) {
                await existingPending;
              } else {
                const repairClaim = startSharedNonceClaim(nKey, nowClaimMs, true);
                if (!repairClaim) {
                  throw Object.assign(new Error("SHARED_NONCE_REPAIR_SATURATED"), {
                    code: "SHARED_NONCE_REPAIR_SATURATED",
                    retryable: true,
                    statusCode: 503,
                  });
                }
                await repairClaim.promise;
              }
            } catch (repairErr) {
              if (verdict.blocked) emitExtStoreDetect();
              throw repairErr;
            }
          }
        } else {
          const mustConfirmDurableBurn = Boolean(verdict.blocked && verdict._nonceBurned);
          const claim = startSharedNonceClaim(nKey, nowClaimMs, false, mustConfirmDurableBurn);
          if (!claim) {
            if (mustConfirmDurableBurn) {
              // Never return a normal policy 403 when a locally burned valid proof cannot be durably burned
              // across workers; propagate a retryable store error instead (CWE-294).
              emitExtStoreDetect();
              throw Object.assign(new Error("SHARED_NONCE_BURN_SATURATED"), {
                code: "SHARED_NONCE_BURN_SATURATED",
                retryable: true,
                statusCode: 503,
              });
            }
            verdict.reasons.push({ code: "SHARED_NONCE_STORE_SATURATED", weight: 10, detail: "Distributed single-use nonce claim table saturated; failing closed" });
            verdict.score += 10;
            verdict.nextCanary = null;
            verdict.canaryAck = null;
            if (engine.mode !== "monitor") {
              verdict.blocked = true;
              verdict.ok = false;
              req.proxySnare = verdict;
              emitExtStoreDetect();
              throw Object.assign(new Error("SHARED_NONCE_STORE_SATURATED"), {
                code: "SHARED_NONCE_STORE_SATURATED",
                retryable: true,
                statusCode: 503,
              });
            }
          } else if (verdict.blocked) {
            // Confirm durable cross-worker nonce burn BEFORE completing the local 403 so a valid-HMAC blocked
            // request cannot be replayed on another worker; emit detection once even if the store rejects, then propagate.
            try {
              await claim.promise;
            } catch (claimErr) {
              emitExtStoreDetect();
              throw claimErr;
            }
          } else {
            try {
              const storeClaimed = Boolean(await claim.promise);
              const claimed = claim.owner && storeClaimed;
              if (!claimed) {
                verdict.reasons.push({ code: "REPEATER_NONCE_REPLAYED", weight: 10, detail: "Distributed single-use nonce already claimed on another worker" });
                verdict.score += 10;
                verdict.nextCanary = null;
                verdict.canaryAck = null;
                if (engine.mode !== "monitor") {
                  verdict.blocked = true;
                  verdict.ok = false;
                }
              }
            } catch (claimErr) {
              verdict.nextCanary = null;
              verdict.canaryAck = null;
              if (engine.mode === "monitor") {
                const errCode = claimErr && typeof claimErr.code === "string" ? claimErr.code : "SHARED_NONCE_STORE_ERROR";
                verdict.reasons.push({
                  code: errCode,
                  weight: 10,
                  detail: claimErr && claimErr.message ? String(claimErr.message) : "Distributed single-use nonce claim failed in monitor mode",
                });
                verdict.score += 10;
              } else {
                emitExtStoreDetect();
                if (!verdict.blocked) throw claimErr;
              }
            }
          }
        }
      }
      if (!verdict.blocked && pendingAdvance && (verdict.nextCanary || pendingAdvance.retired)) {
        let commitRes;
        try {
          commitRes = await commitSessionTransition(psSidHdr, pendingAdvance);
        } catch (commitErr) {
          verdict.nextCanary = null;
          verdict.canaryAck = null;
          emitExtStoreDetect();
          throw commitErr;
        }
        if (commitRes && commitRes.ok && commitRes.record) {
          if (commitRes.record.retired) {
            verdict.nextCanary = null;
            verdict.canaryAck = null;
            verdict.rehandshakeRecommended = true;
          } else {
            verdict.nextCanary = commitRes.record.canary;
            verdict.canaryAck = `${psSidHdr.slice(0, 8)}:${commitRes.record.lastSeq}`;
            if (commitRes.rehandshakeAfter) {
              verdict.rehandshakeRecommended = true;
            }
          }
        } else {
          verdict.nextCanary = null;
          verdict.canaryAck = null;
          if (commitRes && (commitRes.reason === "expired" || commitRes.reason === "journal_limit" || commitRes.reason === "missing_head")) {
            verdict.reasons.push({
              code: "REPEATER_SESSION_UNKNOWN_OR_EXPIRED",
              weight: 8,
              detail:
                commitRes.reason === "journal_limit"
                  ? "Session reached bounded durable journal capacity; re-handshake required"
                  : commitRes.reason === "missing_head"
                    ? "Session record missing from shared store; re-handshake required"
                    : "Session expired before durable transition commit; re-handshake required",
            });
            verdict.score += 8;
            verdict.rehandshakeRecommended = true;
          } else {
            verdict.reasons.push({
              code: "REPEATER_CANARY_MISMATCH",
              weight: 8,
              detail: "Session state advanced concurrently before durable transition commit",
            });
            verdict.score += 8;
          }
          if (engine.mode !== "monitor") {
            verdict.blocked = true;
            verdict.ok = false;
          }
        }
      }
    }
    if (loadedExhaustedSnap || observedExhaustedSnap) {
      verdict.nextCanary = null;
      verdict.canaryAck = null;
      verdict.rehandshakeRecommended = true;
      if (
        !verdict.reasons.some(
          (r) => r.code === "REPEATER_SESSION_UNKNOWN_OR_EXPIRED" || r.code === "REPEATER_UNKNOWN_OR_EXPIRED_SESSION"
        )
      ) {
        verdict.reasons.push({
          code: "REPEATER_SESSION_UNKNOWN_OR_EXPIRED",
          weight: 8,
          detail: "Session reached bounded durable journal capacity; re-handshake required",
        });
        verdict.score += 8;
      }
      if (engine.mode !== "monitor") {
        verdict.blocked = true;
        verdict.ok = false;
      }
    }
    emitExtStoreDetect();
    req.proxySnare = { ...verdict };

    if (exposeDebugHeaders) {
      if (!isReverseProxy) res.setHeader("X-ProxySnare-Score", String(verdict.score));
      res.setHeader("X-ProxySnare-Mode", verdict.mode);
    }
    if (verdict.nextCanary) {
      res.setHeader("X-PS-Next-Canary", verdict.nextCanary);
      if (verdict.canaryAck) res.setHeader("X-PS-Canary-Ack", verdict.canaryAck);
      if (!isReverseProxy) {
        const curVary = res.getHeader ? String(res.getHeader("Vary") || "") : "";
        if (!curVary.toLowerCase().includes("x-ps-session")) {
          res.setHeader("Vary", curVary ? `${curVary}, X-PS-Session, X-PS-Seq` : "X-PS-Session, X-PS-Seq");
        }
      }
    }
    let nextBootHdrVal = "";
    const canMintReplacementBoot =
      disableBootEndpoint &&
      engine.mode !== "off" &&
      verdict.rehandshakeRecommended &&
      (!verdict.blocked ||
        !verdict.reasons.some(
          (r) => r.code === "REPEATER_UNKNOWN_OR_EXPIRED_SESSION" || r.code === "REPEATER_PROOF_MISSING"
        ));
    if (canMintReplacementBoot) {
      const nbIp = getClientIpLazy();
      const nbUa = String(req.headers["user-agent"] || "");
      if (
        (engine.mode === "monitor" || !engine.isQuarantined({ ip: nbIp, userAgent: nbUa })) &&
        engine.allowBoot(nbIp)
      ) {
        const nb = engine.issueBootChallenge({ ip: nbIp, userAgent: nbUa });
        if (nb) nextBootHdrVal = Buffer.from(JSON.stringify(nb), "utf8").toString("base64url");
      }
    }
    if (verdict.rehandshakeRecommended) {
      res.setHeader("X-PS-Rehandshake", "1");
      if (nextBootHdrVal && !verdict.blocked) res.setHeader("X-PS-Next-Boot", nextBootHdrVal);
    }

    if (verdict.blocked) {
      if (engine.mode !== "off" && engine.mode !== "monitor" && engine.rateLimiter && isProtected) {
        engine.recordHandshakeViolation({
          ip: getClientIpLazy(),
          userAgent: req.headers["user-agent"] || "",
          hard: verdict.score >= 8,
          reason: "PROTECTED_ROUTE_BLOCKED",
        });
      }
      const extra = { "X-PS-Denied": "1" };
      if (verdict.rehandshakeRecommended) extra["X-PS-Rehandshake"] = "1";
      if (nextBootHdrVal) extra["X-PS-Next-Boot"] = nextBootHdrVal;
      if (verdict.redirectGetHint) extra["X-PS-Redirect-Get"] = "1";
      const body = exposeDebugHeaders
        ? {
            ok: false,
            error: "REPEATER_OR_PROXY_BLOCKED",
            score: verdict.score,
            threshold: verdict.threshold,
            reasons: verdict.reasons.map((r) => r.code),
          }
        : { ok: false, error: "REPEATER_OR_PROXY_BLOCKED" };
      sendJson(res, 403, body, extra, req.method === "HEAD", req);
      return true;
    }

    // Lazily parse req.body ONLY when accessed (raw Node handlers work seamlessly; Express 4 users mounting express.json() downstream can pass parseReqBody: false!)
    if (readFromStream && !isReverseProxy) {
      if (parseReqBody) {
        const origBodyVal = req.body;
        const isEmptyPlaceholder =
          origBodyVal &&
          typeof origBodyVal === "object" &&
          !Array.isArray(origBodyVal) &&
          !Buffer.isBuffer(origBodyVal) &&
          Object.keys(origBodyVal).length === 0;
        if (origBodyVal === undefined || isEmptyPlaceholder) {
          const isJsonCt = /\bapplication\/(?:[a-z0-9.+-]+\+)?json\b/.test(reqCt);
          const isFormCt = !isJsonCt && reqCt.includes("application/x-www-form-urlencoded");
          const isTextCt = !isJsonCt && !isFormCt && reqCt.startsWith("text/");
          if (isJsonCt || isFormCt || isTextCt) {
            Object.defineProperty(req, "body", {
              configurable: true,
              enumerable: true,
              get() {
                let parsed = origBodyVal;
                if (isJsonCt) {
                  if (bodyBuf.length === 0) {
                    parsed = {};
                  } else {
                    try {
                      parsed = JSON.parse(bodyBuf.toString("utf8"));
                    } catch {
                      parsed = origBodyVal;
                    }
                  }
                } else if (isFormCt) {
                  parsed = querystring.parse(bodyBuf.toString("utf8"));
                } else {
                  parsed = bodyBuf.toString("utf8");
                }
                Object.defineProperty(req, "body", { value: parsed, writable: true, enumerable: true, configurable: true });
                return parsed;
              },
              set(v) {
                Object.defineProperty(req, "body", { value: v, writable: true, enumerable: true, configurable: true });
              },
            });
          }
        }
      }
      restoreRequestStream(req, bodyBuf);
    }

    if (typeof next === "function") {
      next();
    }
    return false;
  }

  function handle(req, res, next) {
    const isHead = String(req?.method || "").toUpperCase() === "HEAD";
    return handleInner(req, res, next).catch((err) => {
      if (err && err.statusCode === 503 && err.retryable === true && typeof err.code === "string") {
        sendJson(res, 503, { ok: false, error: err.code }, { "Retry-After": "1" }, isHead, req);
        return true;
      }
      if (typeof next === "function") {
        next(err);
        return true;
      }
      sendJson(res, 500, { ok: false, error: "INTERNAL_ERROR" }, {}, isHead, req);
      return true;
    });
  }

  handle.engine = engine;
  handle.basePath = basePath;
  handle.guardSri = guardSri;
  handle.guardVersion = guardVersion;
  handle.guardHash = expectedGuardHash;
  Object.defineProperty(handle, "_setPrePath", { value: (req, p) => { prePathCache.set(req, p); }, enumerable: false });
  Object.defineProperty(handle, "_getPrePath", { value: (req) => prePathCache.get(req), enumerable: false });
  Object.defineProperty(handle, "_setCleanRawPath", { value: (req, p) => { cleanRawPathCache.set(req, p); }, enumerable: false });
  Object.defineProperty(handle, "_getCleanRawPath", { value: (req) => cleanRawPathCache.get(req), enumerable: false });
  Object.defineProperty(handle, "_staticGuardJs", { value: staticGuardJs, enumerable: false });
  Object.defineProperty(handle, "_hasScriptPath", { value: (p) => scriptPathsSet.size > 0 && scriptPathsSet.has(String(p || "").toLowerCase()), enumerable: false });
  handle.captureRawBody = (req, _res, buf) => {
    if (buf) req.rawBody = Buffer.from(buf);
  };
  return handle;
}

function decodeHtmlBodyAsync(rawBuf, contentEncoding, maxOutputLength = 5 * 1024 * 1024) {
  const enc = String(contentEncoding || "").trim().toLowerCase();
  if (!enc || enc === "identity") return Promise.resolve(rawBuf);
  const opts = { maxOutputLength };
  const fn =
    enc === "gzip"
      ? zlib.gunzip
      : enc === "deflate"
        ? zlib.inflate
        : enc === "br"
          ? zlib.brotliDecompress
          : null;
  if (!fn) return Promise.resolve(null);
  return new Promise((resolve) => {
    fn(rawBuf, opts, (err, out) => resolve(err ? null : out));
  });
}

function asciiLower(s) {
  const str = String(s);
  if (str.indexOf("\u0130") < 0 && str.indexOf("\u212A") < 0) return str.toLowerCase();
  return str.replace(/[A-Z]+/g, (m) => m.toLowerCase());
}

function findTagInsertIndex(html, tagName, lowHtml) {
  const low = lowHtml || asciiLower(html);
  const needle = `<${tagName}`;
  let idx = 0;
  let nextCommentStart = low.indexOf("<!--", 0);
  while (idx < low.length) {
    const pos = low.indexOf(needle, idx);
    if (pos < 0) return -1;
    // Advance comment pointer forward in strictly O(N) amortized time
    while (nextCommentStart >= 0 && nextCommentStart < pos) {
      const cEnd = low.indexOf("-->", nextCommentStart + 4);
      if (cEnd < 0) return -1;
      if (cEnd > pos) {
        idx = cEnd + 3;
        nextCommentStart = low.indexOf("<!--", idx);
        break;
      }
      nextCommentStart = low.indexOf("<!--", cEnd + 3);
    }
    if (idx > pos) continue;
    const nextCh = low[pos + needle.length];
    if (nextCh === ">" || nextCh === " " || nextCh === "\t" || nextCh === "\r" || nextCh === "\n" || nextCh === "/") {
      const gt = low.indexOf(">", pos + needle.length);
      if (gt >= 0) return gt + 1;
      return -1;
    }
    idx = pos + needle.length;
  }
  return -1;
}

function stripHtmlComments(s) {
  if (s.indexOf("<!--") < 0) return s;
  let out = "";
  let i = 0;
  const n = s.length;
  while (i < n) {
    const lt = s.indexOf("<", i);
    if (lt < 0) {
      out += s.slice(i);
      break;
    }
    out += s.slice(i, lt);
    if (s.startsWith("<!--", lt)) {
      let end = -1;
      if (s.charCodeAt(lt + 4) === 62) {
        end = lt + 5;
      } else if (s.startsWith("->", lt + 4)) {
        end = lt + 6;
      } else {
        let j = lt + 4;
        while (j < n) {
          const d = s.indexOf("--", j);
          if (d < 0) break;
          if (s.charCodeAt(d + 2) === 62) {
            end = d + 3;
            break;
          }
          if (s.charCodeAt(d + 2) === 33 && s.charCodeAt(d + 3) === 62) {
            end = d + 4;
            break;
          }
          j = d + 2;
        }
      }
      // Replace real comments with ">" (breaks [^<>]* so commented tokens cannot stitch fake <script src=...> tags)
      out += ">";
      i = end < 0 ? n : end;
      continue;
    }
    const nextCh = s.charCodeAt(lt + 1);
    const isTag =
      (nextCh >= 65 && nextCh <= 90) ||
      (nextCh >= 97 && nextCh <= 122) ||
      nextCh === 47 ||
      nextCh === 33 ||
      nextCh === 63;
    if (!isTag) {
      out += "<";
      i = lt + 1;
      continue;
    }
    let j = lt + 1;
    let quote = 0;
    while (j < n) {
      const c = s.charCodeAt(j);
      if (quote) {
        if (c === quote) quote = 0;
      } else if (c === 34 || c === 39) {
        quote = c;
      } else if (c === 62) {
        j++;
        break;
      }
      j++;
    }
    const tagChunk = s.slice(lt, j);
    out += tagChunk;
    i = j;
    const rm = /^<(script|style|textarea|title|xmp)(?=[\s/>]|$)/i.exec(tagChunk);
    if (rm) {
      const closeRe = new RegExp(`</${rm[1]}(?:[\\t\\n\\f\\r /][^>]*)?>`, "gi");
      closeRe.lastIndex = i;
      const cm = closeRe.exec(s);
      if (cm) {
        out += cm[0];
        i = cm.index + cm[0].length;
      } else {
        break;
      }
    }
  }
  return out;
}

const SCRIPT_SRC_RE_CACHE = new Map();
function hasScriptSrc(html, baseSrc, lowHtml) {
  if (lowHtml && !lowHtml.includes(asciiLower(baseSrc))) return false;
  let entry = SCRIPT_SRC_RE_CACHE.get(baseSrc);
  if (!entry) {
    if (SCRIPT_SRC_RE_CACHE.size > 64) SCRIPT_SRC_RE_CACHE.clear();
    const esc = escapeHtmlAttr(baseSrc).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    entry = {
      fastRe: new RegExp(esc, "i"),
      tagRe: new RegExp(`<script\\b[^<>]*\\bsrc=["']${esc}(?:\\?[^"']*)?["']`, "i"),
    };
    SCRIPT_SRC_RE_CACHE.set(baseSrc, entry);
  }
  if (!lowHtml && !entry.fastRe.test(html)) return false;
  const effectiveHtml = html.indexOf("<!--") >= 0 ? stripHtmlComments(html) : html;
  return entry.tagRe.test(effectiveHtml);
}

const EMPTY_SCRIPT_TAG_RE = /<script\b[^<>]*>\s*<\/script>\s*/gi;
const STRIP_SRC_RE_CACHE = new Map();
function stripScriptBySrc(html, targetSrc, lowHtml) {
  if (!targetSrc) return html;
  if (lowHtml && !lowHtml.includes(asciiLower(targetSrc))) return html;
  let entry = STRIP_SRC_RE_CACHE.get(targetSrc);
  if (!entry) {
    if (STRIP_SRC_RE_CACHE.size > 64) STRIP_SRC_RE_CACHE.clear();
    const esc = escapeHtmlAttr(targetSrc).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    entry = {
      fastRe: new RegExp(esc, "i"),
      tagRe: new RegExp(`^<script\\b[^<>]*\\bsrc=["']${esc}(?:\\?[^"']*)?["']`, "i"),
    };
    STRIP_SRC_RE_CACHE.set(targetSrc, entry);
  }
  if (!lowHtml && !entry.fastRe.test(html)) return html;
  return html.replace(EMPTY_SCRIPT_TAG_RE, (tag) => (entry.tagRe.test(tag) ? "" : tag));
}

function injectGuardIntoHtml(
  html,
  basePath,
  { sri = "", version = "", boot = null, requireVeilBreak = false, unifiedBundle = false, blockPage = undefined, prependTags = "", prependSrc = "", bridgeToken = "", stripScriptSrc = "", lowHtml = null, alreadyHasGuard = null, alreadyHasPrepend = null } = {}
) {
  let workingHtml = stripScriptSrc ? stripScriptBySrc(html, stripScriptSrc, lowHtml) : html;
  const fullLow = workingHtml === html && lowHtml ? lowHtml : null;
  const baseSrc = `${basePath}/guard.js`;
  const srcWithVer = version ? `${baseSrc}?v=${encodeURIComponent(version)}` : baseSrc;
  const safeSrc = escapeHtmlAttr(srcWithVer);
  const sriAttr = sri ? ` integrity="${escapeHtmlAttr(sri)}"` : "";
  const bootAttr = boot
    ? ` data-ps-boot="${escapeHtmlAttr(Buffer.from(JSON.stringify(boot), "utf8").toString("base64url"))}"`
    : "";
  const vbAttr = requireVeilBreak ? ' data-require-vb="true"' : "";
  const uniAttr = unifiedBundle ? ' data-unified-bundle="true"' : "";
  const bpAttr = blockPage === false ? ' data-block-page="false"' : "";
  const hasPre = alreadyHasPrepend !== null ? Boolean(alreadyHasPrepend) : (Boolean(prependSrc) && hasScriptSrc(workingHtml, prependSrc, fullLow));
  const hasGrd = alreadyHasGuard !== null ? Boolean(alreadyHasGuard) : hasScriptSrc(workingHtml, baseSrc, fullLow);
  const needPrepend = Boolean(prependTags) && !hasPre;
  const needGuard = !hasGrd;
  if (!needPrepend && !needGuard) return workingHtml;
  // Only stamp data-vb-bridge onto guard.js when the paired gate.js tag carrying that exact bridgeToken is also being injected!
  const brAttr = bridgeToken && needPrepend ? ` data-vb-bridge="${escapeHtmlAttr(bridgeToken)}"` : "";
  const guardTag = needGuard ? `<script src="${safeSrc}"${sriAttr}${bootAttr}${vbAttr}${uniAttr}${bpAttr}${brAttr}></script>` : "";
  const combined = `${needPrepend ? prependTags : ""}${guardTag}`;

  // Fast-path 4KB -> 64KB -> full document using length-preserving asciiLower() (avoids 5MB stalls & U+0130 index shifts!)
  const tryInsertWithLower = (lowStr) => {
    const headAfter = findTagInsertIndex(workingHtml, "head", lowStr);
    if (headAfter >= 0) {
      const metaMatch = /^(\s*<meta\b[^<>]*\bcharset\b[^<>]*>)/i.exec(workingHtml.slice(headAfter, headAfter + 256));
      const insertAt = metaMatch ? headAfter + metaMatch[0].length : headAfter;
      return `${workingHtml.slice(0, insertAt)}${combined}${workingHtml.slice(insertAt)}`;
    }
    const closeHead = lowStr.indexOf("</head>");
    if (closeHead >= 0) {
      return `${workingHtml.slice(0, closeHead)}${combined}${workingHtml.slice(closeHead)}`;
    }
    const bodyAfter = findTagInsertIndex(workingHtml, "body", lowStr);
    if (bodyAfter >= 0) {
      return `${workingHtml.slice(0, bodyAfter)}${combined}${workingHtml.slice(bodyAfter)}`;
    }
    return null;
  };
  if (fullLow) {
    const res = tryInsertWithLower(fullLow);
    if (res !== null) return res;
  } else {
    const res4k = tryInsertWithLower(asciiLower(workingHtml.length > 4096 ? workingHtml.slice(0, 4096) : workingHtml));
    if (res4k !== null) return res4k;
    if (workingHtml.length > 4096) {
      const res64k = tryInsertWithLower(asciiLower(workingHtml.length > 65536 ? workingHtml.slice(0, 65536) : workingHtml));
      if (res64k !== null) return res64k;
    }
    if (workingHtml.length > 65536) {
      const resAll = tryInsertWithLower(asciiLower(workingHtml));
      if (resAll !== null) return resAll;
    }
  }
  return `${combined}${workingHtml}`;
}

const STATIC_SUBRESOURCE_DESTS = new Set([
  "style", "image", "font", "script", "manifest", "audio", "video", "track", "worker", "serviceworker", "sharedworker",
]);
const EXTENSIONLESS_MEDIA_DESTS = new Set(["image", "font", "style", "audio", "video"]);
const STATIC_ASSET_EXT_RE = /\.(?:css|m?js|cjs|tsx?|jsx|vue|svelte|astro|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|otf|eot|webmanifest|wasm|mp4|webm|mp3|ogg|wav|vtt)$/i;
const VITE_DEV_PREFIX_RE = /(?:^|\/)@(?:vite|id|fs|react-refresh)(?:\/|$)/;
function inferStaticDest(headers, sfd, claimsModern) {
  if (sfd) return sfd;
  if (claimsModern) return "";
  const accept = String(headers?.accept || "").toLowerCase();
  if (!accept || accept.includes("text/html")) return "";
  if (accept.includes("image/")) return "image";
  if (accept.includes("text/css")) return "style";
  if (accept.includes("font/")) return "font";
  if (accept.includes("audio/")) return "audio";
  if (accept.includes("video/")) return "video";
  return "";
}

function isStaticSubresourceProbe(req, { blockAiCrawlers = true, fromTrustedProxy = false, pathname = "", strictConnectionCheck = true } = {}) {
  if (req.method !== "GET" && req.method !== "HEAD") return false;
  const headers = req.headers || {};
  const ua = String(headers["user-agent"] || "");
  const claimsModern = parseBrowserMajorChrome(ua) >= 80 || parseBrowserMajorFirefox(ua) >= 90;
  const sfd = String(headers["sec-fetch-dest"] || "").trim().toLowerCase();
  const sfs = String(headers["sec-fetch-site"] || "").trim().toLowerCase();
  // Match isHtmlBootstrapNavigation: only enforce Sec-Fetch-Dest when sent OR browser claims modern Chrome>=80 / Firefox>=90 (0-FP on Safari < 16.4!)
  if (sfd || claimsModern) {
    if (!STATIC_SUBRESOURCE_DESTS.has(sfd)) return false;
  }
  if (sfs && sfs !== "same-origin" && sfs !== "same-site" && sfs !== "none") return false;
  const p = pathname || normalizePathname(req.url || "/");
  // Allow extensionless same-origin/same-site media/font/style routes (e.g., Next.js /_next/image) including Safari < 16.4 via Accept inference,
  // because isAllowedStaticMime strictly binds upstream MIME to the exact dest!
  const effDest = inferStaticDest(headers, sfd, claimsModern);
  const allowExtensionlessMedia =
    EXTENSIONLESS_MEDIA_DESTS.has(effDest) && (!sfs || sfs === "same-origin" || sfs === "same-site");
  if (!STATIC_ASSET_EXT_RE.test(p) && !p.endsWith("/manifest.json") && !VITE_DEV_PREFIX_RE.test(p) && !allowExtensionlessMedia) {
    return false;
  }
  if (hasRequestBodyHeader(headers)) return false;
  if (hasDuplicateHostOrCl(req.rawHeaders)) return false;
  if (isCliOrProxyUa(ua, headers["sec-ch-ua"] || "")) return false;
  if (blockAiCrawlers && isAiCrawlerRequest(headers)) return false;
  if (PROXY_HANDSHAKE_LEAK_HEADERS.some((h) => headers[h] !== undefined)) return false;
  if (headers["x-original-url"] || headers["x-rewrite-url"]) return false;
  if (strictConnectionCheck && claimsModern && !fromTrustedProxy && String(headers["connection"] || "").trim().toLowerCase() === "close") return false;
  return true;
}

function isAllowedStaticMime(ct, pathname = "", sfd = "") {
  // On extensionless media/style/font routes (e.g. Next.js /_next/image), strictly bind upstream MIME to Sec-Fetch-Dest so JS/JSONP cannot leak under Sec-Fetch-Dest: image!
  const isExtMediaOnly =
    EXTENSIONLESS_MEDIA_DESTS.has(sfd) &&
    !STATIC_ASSET_EXT_RE.test(pathname) &&
    !pathname.endsWith("/manifest.json") &&
    !VITE_DEV_PREFIX_RE.test(pathname);
  if (isExtMediaOnly) {
    if (sfd === "image") return ct.startsWith("image/");
    if (sfd === "style") return ct.startsWith("text/css");
    if (sfd === "font") {
      return (
        ct.startsWith("font/") ||
        ct.startsWith("application/font") ||
        ct.startsWith("application/x-font-") ||
        ct.startsWith("application/vnd.ms-fontobject")
      );
    }
    if (sfd === "audio") return ct.startsWith("audio/");
    if (sfd === "video") return ct.startsWith("video/");
    return false;
  }
  return (
    ct.startsWith("text/css") ||
    ct.startsWith("image/") ||
    ct.startsWith("font/") ||
    ct.startsWith("audio/") ||
    ct.startsWith("video/") ||
    ct.startsWith("text/vtt") ||
    ct.startsWith("application/font") ||
    ct.startsWith("application/x-font-") ||
    ct.startsWith("application/vnd.ms-fontobject") ||
    ct.startsWith("application/wasm") ||
    ct.startsWith("application/javascript") ||
    ct.startsWith("application/x-javascript") ||
    ct.startsWith("text/javascript") ||
    ct.startsWith("application/manifest+json") ||
    ((!sfd || sfd === "manifest") && (pathname.endsWith("/manifest.json") || pathname.endsWith(".webmanifest")) && ct.startsWith("application/json"))
  );
}

function sanitizeForwardPathname(rawPath) {
  if (typeof rawPath === "string" && rawPath.length > 0 && rawPath !== "//" && CLEAN_ASCII_PATH_RE.test(rawPath)) {
    return rawPath;
  }
  let s = String(rawPath || "/").replace(/\\/g, "/");
  const nul = s.indexOf("\0");
  if (nul >= 0) s = s.slice(0, nul);
  const hash = s.indexOf("#");
  if (hash >= 0) s = s.slice(0, hash);
  if (!s.startsWith("/")) s = "/" + s;
  const hadTrailingSlash = s.length > 1 && s.endsWith("/");
  const out = [];
  for (const seg of s.split("/")) {
    if (!seg || seg === ".") continue;
    if (seg === "..") {
      if (out.length > 0) out.pop();
      continue;
    }
    const safeSeg = seg.replace(/[^A-Za-z0-9\-._~!$&'()*+,;=:@%]|%(?![0-9a-fA-F]{2})/g, (ch) => encodeURIComponent(ch));
    out.push(safeSeg);
  }
  const joined = "/" + out.join("/");
  return hadTrailingSlash && joined !== "/" ? `${joined}/` : joined;
}

function isSharedCacheDirective(headerVal) {
  const cc = String(headerVal || "").toLowerCase();
  if (!cc) return false;
  // RFC 9111 §5.2.2.4/§5.2.2.7: field-qualified private="..." / no-cache="..." still allow shared caching of the HTML body!
  if (/\b(?:no-store|(?:no-cache|private)(?!\s*=))\b/.test(cc)) return false;
  return /\b(?:public|s-maxage\s*=\s*[1-9]\d*|max-age\s*=\s*[1-9]\d*|stale-while-revalidate\s*=\s*[1-9]\d*|stale-if-error\s*=\s*[1-9]\d*)\b/.test(cc);
}

function classifyHtmlCaching(headersOrCc) {
  if (typeof headersOrCc === "string") {
    const isPublicCacheable = isSharedCacheDirective(headersOrCc);
    const cc = headersOrCc.toLowerCase();
    const isBrowserCached =
      !/\b(?:no-store|no-cache(?!\s*=))\b/.test(cc) &&
      /\b(?:max-age|s-maxage|stale-while-revalidate|stale-if-error)\s*=\s*[1-9]\d*\b/.test(cc);
    return { isPublicCacheable, isBrowserCached };
  }
  if (!headersOrCc || typeof headersOrCc !== "object") {
    return { isPublicCacheable: false, isBrowserCached: false };
  }
  let ccRaw = "";
  let expiresRaw = "";
  let isPublicCacheable = false;
  for (const k in headersOrCc) {
    if (!Object.prototype.hasOwnProperty.call(headersOrCc, k)) continue;
    const kl = k.toLowerCase();
    if (kl === "cache-control") ccRaw = String(headersOrCc[k] || "").toLowerCase();
    else if (kl === "expires") expiresRaw = String(headersOrCc[k] || "").trim();
    if (
      !isPublicCacheable &&
      (kl === "cache-control" ||
        kl === "surrogate-control" ||
        kl === "cdn-cache-control" ||
        kl.endsWith("-cdn-cache-control"))
    ) {
      if (isSharedCacheDirective(headersOrCc[k])) isPublicCacheable = true;
    }
  }
  const hasFutureExpires = Boolean(expiresRaw) && (() => {
    const expMs = Date.parse(expiresRaw);
    return Number.isFinite(expMs) && expMs > Date.now();
  })();
  // RFC 9111 §5.3: future Expires without private/no-store/no-cache/max-age=0/s-maxage=0 is shared-cacheable!
  if (!isPublicCacheable && hasFutureExpires && !/\b(?:no-store|(?:no-cache|private)(?!\s*=)|(?:s-maxage|max-age)\s*=\s*0)\b/.test(ccRaw)) {
    isPublicCacheable = true;
  }
  const isBrowserCached =
    !/\b(?:no-store|no-cache(?!\s*=))\b/.test(ccRaw) &&
    (/\b(?:max-age|s-maxage|stale-while-revalidate|stale-if-error)\s*=\s*[1-9]\d*\b/.test(ccRaw) ||
      (hasFutureExpires && !/\bmax-age\s*=\s*0\b/.test(ccRaw)));
  return { isPublicCacheable, isBrowserCached };
}

/**
 * Standalone reverse-proxy shield that sits in front of ANY backend (`target`),
 * auto-injects `/__proxysnare/guard.js` into HTML responses, and blocks curl & Caido/Burp Repeater.
 */
function createProxySnareServer(options = {}) {
  const targetUrl = new URL(options.target || "http://127.0.0.1:3000");
  if (targetUrl.protocol !== "http:" && targetUrl.protocol !== "https:") {
    throw new Error(`Unsupported target protocol '${targetUrl.protocol}': expected http: or https:`);
  }
  const basePath = String(options.basePath || "/__proxysnare").replace(/\/+$/, "") || "/__proxysnare";
  const exposeDebugHeaders = options.exposeDebugHeaders !== false;
  const silentReject = Boolean(options.silentReject);
  const pickSilentRecoveryHeaders = (extraHeaders) => {
    const out = {};
    if (!extraHeaders || typeof extraHeaders !== "object") return out;
    for (const [k, v] of Object.entries(extraHeaders)) {
      const kl = k.toLowerCase();
      if (kl === "retry-after" || kl === "x-ps-rehandshake" || kl === "x-ps-redirect-get" || kl === "x-ps-next-boot") {
        out[k] = v;
      }
    }
    return out;
  };
  const sendJson = silentReject
    ? (res, status, obj, extraHeaders = {}, isHead = false, req = null) => {
        if (status >= 400) {
          if (res.headersSent || res.writableEnded) return;
          const closeUnread =
            req &&
            (req.httpVersionMajor === undefined || req.httpVersionMajor < 2) &&
            !req.complete &&
            !req.readableEnded &&
            hasRequestBodyHeader(req.headers);
          res.writeHead(status, {
            "Cache-Control": "no-store",
            "Content-Length": 0,
            ...pickSilentRecoveryHeaders(extraHeaders),
            ...(closeUnread ? { Connection: "close" } : {}),
          });
          res.end();
          return;
        }
        return sendJsonRaw(res, status, obj, extraHeaders, isHead, req);
      }
    : sendJsonRaw;
  const maxHtmlBytes = Number.isFinite(options.maxHtmlBytes) && options.maxHtmlBytes > 0 ? options.maxHtmlBytes : 5 * 1024 * 1024;
  const upstreamTimeoutMs = Number.isFinite(options.upstreamTimeoutMs) && options.upstreamTimeoutMs > 0 ? options.upstreamTimeoutMs : 30_000;
  const middleware = createProxySnareMiddleware({ ...options, basePath, exposeDebugHeaders, _reverseProxy: true });
  const injectGuard = options.injectGuard !== false && middleware.engine.mode !== "off";
  const preMiddleware = typeof options._preMiddleware === "function" ? options._preMiddleware : null;
  const requireVeilBreak =
    options.requireVeilBreak !== undefined
      ? Boolean(options.requireVeilBreak)
      : typeof options.verifyBrowserIntegrity === "function";
  const unifiedBundle = Boolean(options.embeddedVeilBreakScript);
  const stripScriptSrc = typeof options._stripScriptSrc === "string" ? options._stripScriptSrc : "";
  const sriOnPublicCache = Boolean(options.sriOnPublicCache);
  const rootProtected = middleware.engine.isPathProtected("/");
  const clientMod = targetUrl.protocol === "https:" ? https : http;
  const baseTargetPath = targetUrl.pathname && targetUrl.pathname !== "/" ? targetUrl.pathname.replace(/\/+$/, "") : "";

  const server = http.createServer((req, res) => {
    let htmlBootstrapProbe = false;
    let staticAssetProbe = false;
    let fromTpCached;
    const getFromTp = () => {
      if (fromTpCached === undefined) {
        const remoteRaw = String(req?.socket?.remoteAddress || req?.ip || "").trim();
        fromTpCached = Boolean(remoteRaw && middleware.engine.trustedProxies.size > 0 && middleware.engine.trustedProxies.has(remoteRaw));
      }
      return fromTpCached;
    };

    const runPipeline = async () => {
      if (preMiddleware) {
        const preRes = preMiddleware(req, res);
        const preHandled = preRes && typeof preRes.then === "function" ? await preRes : preRes;
        if (preHandled) return true;
      }
      if (
        rootProtected &&
        middleware.engine.mode !== "off" &&
        middleware.engine.mode !== "monitor" &&
        (req.method === "GET" || req.method === "HEAD")
      ) {
        const hdrs = req.headers || {};
        // Check canonical lowercase x-ps-* keys BEFORE calling normalizePathname (zero allocation on signed API GETs!)
        const hasPsHdr = Boolean(
          hdrs["x-ps-session"] || hdrs["x-ps-seq"] || hdrs["x-ps-ts"] ||
          hdrs["x-ps-nonce"] || hdrs["x-ps-canary"] || hdrs["x-ps-proof"] || hdrs["x-ps-ctx"]
        );
        if (!hasPsHdr) {
          const cachedPre = middleware._getPrePath(req);
          let reqNormPath;
          if (typeof cachedPre === "string") {
            reqNormPath = cachedPre;
          } else {
            const rawUrl = req.url || "/";
            const qIdx = rawUrl.indexOf("?");
            const rawPathOnly = qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl;
            if (CLEAN_ASCII_PATH_RE.test(rawPathOnly)) {
              middleware._setCleanRawPath(req, rawPathOnly);
              reqNormPath = rawPathOnly.length > 1 && rawPathOnly.endsWith("/") ? rawPathOnly.slice(0, -1) : rawPathOnly || "/";
            } else {
              reqNormPath = normalizePathname(rawUrl);
            }
          }
          middleware._setPrePath(req, reqNormPath);
          if (!reqNormPath.startsWith(`${basePath}/`)) {
            const fromTp = getFromTp();
            const strictConn = middleware.engine.mode !== "balanced";
            htmlBootstrapProbe = isHtmlBootstrapNavigation(req, {
              blockAiCrawlers: middleware.engine.blockAiCrawlers,
              fromTrustedProxy: fromTp,
              strictConnectionCheck: strictConn,
              disallowIframeBoot: Boolean(options.disallowIframeBoot),
            });
            if (!htmlBootstrapProbe) {
              staticAssetProbe = isStaticSubresourceProbe(req, {
                blockAiCrawlers: middleware.engine.blockAiCrawlers,
                fromTrustedProxy: fromTp,
                pathname: reqNormPath,
                strictConnectionCheck: strictConn,
              });
            }
          }
        }
      }
      if (staticAssetProbe && middleware._hasScriptPath(middleware._getPrePath(req) || normalizePathname(req.url || "/"))) {
        if (await middleware(req, res)) return true;
        return false;
      }
      if (htmlBootstrapProbe || staticAssetProbe) {
        if (middleware.engine.rateLimiter) {
          const probeIp = middleware.engine.extractClientIp(req, null, getFromTp());
          const rl = middleware.engine.rateLimiter.check({
            ip: probeIp,
            userAgent: req.headers["user-agent"] || "",
            recordHit: htmlBootstrapProbe,
          });
          if (rl.blocked) {
            const retrySec = Math.max(1, Math.ceil((rl.retryAfterMs || 1_000) / 1000));
            const rlBody = exposeDebugHeaders
              ? { ok: false, error: "TRIAL_RATE_LIMITED", retryAfterSec: retrySec }
              : { ok: false, error: "REPEATER_OR_PROXY_BLOCKED" };
            sendJson(
              res,
              429,
              rlBody,
              { "Retry-After": String(retrySec), "Cache-Control": "no-store", "X-PS-Denied": "1" },
              req.method === "HEAD",
              req
            );
            return true;
          }
        }
        return false;
      }
      return Boolean(await middleware(req, res));
    };

    runPipeline()
      .then((handled) => {
        if (handled) return;
        if (res.destroyed || res.closed || res.writableEnded || req.aborted || (req.destroyed && !req.complete)) return;

        let rawFwd = stripSchemeAndAuthority(req.url || "/");
        let fwdSearch = "";
        const qIdx = rawFwd.indexOf("?");
        if (qIdx >= 0) {
          fwdSearch = rawFwd.slice(qIdx);
          rawFwd = rawFwd.slice(0, qIdx);
        }
        const safeSearch = fwdSearch
          ? fwdSearch.replace(/[^A-Za-z0-9\-._~!$&'()*+,;=:@/?%]|%(?![0-9a-fA-F]{2})/g, (ch) => encodeURIComponent(ch))
          : "";
        const preCleanRaw = middleware._getCleanRawPath(req);
        const safeFwdPath = preCleanRaw && rawFwd === preCleanRaw && rawFwd !== "//" ? rawFwd : sanitizeForwardPathname(rawFwd);
        let fwdPath = `${safeFwdPath}${safeSearch}`;
        if (baseTargetPath) fwdPath = `${baseTargetPath}${fwdPath}`;

        const fwdHeaders = stripHopByHop(req.headers, { isRequest: true });
        delete fwdHeaders["x-original-url"];
        delete fwdHeaders["x-rewrite-url"];
        delete fwdHeaders["x-http-method-override"];
        delete fwdHeaders["x-method-override"];
        delete fwdHeaders["x-http-method"];
        fwdHeaders.host = targetUrl.host;
        const remoteIp = String(req.socket?.remoteAddress || "").replace(/^::ffff:/, "");
        if (remoteIp) {
          fwdHeaders["x-forwarded-for"] = fwdHeaders["x-forwarded-for"]
            ? `${fwdHeaders["x-forwarded-for"]}, ${remoteIp}`
            : remoteIp;
        }

        const hasBufferedBody = Boolean(req._body || req.rawBody);
        if (hasBufferedBody) {
          const len = req.proxySnareBody ? req.proxySnareBody.length : 0;
          fwdHeaders["content-length"] = String(len);
          delete fwdHeaders["transfer-encoding"];
        }
        const acceptHdr = String(req.headers["accept"] || "").toLowerCase();
        if (injectGuard && acceptHdr.includes("text/html")) {
          fwdHeaders["accept-encoding"] = "identity";
        }
        if (htmlBootstrapProbe || staticAssetProbe) {
          delete fwdHeaders["if-modified-since"];
          delete fwdHeaders["if-none-match"];
        }

        let responded = false;
        const upstreamReq = clientMod.request(
          {
            protocol: targetUrl.protocol,
            hostname: targetUrl.hostname,
            port: targetUrl.port || (targetUrl.protocol === "https:" ? 443 : 80),
            method: req.method,
            path: fwdPath,
            headers: fwdHeaders,
            timeout: upstreamTimeoutMs,
          },
          (upRes) => {
            upRes.on("error", () => {
              if (responded) return;
              responded = true;
              if (!res.headersSent) sendJson(res, 502, { ok: false, error: "UPSTREAM_ERROR" });
              else res.destroy();
            });

            const statusCode = upRes.statusCode || 200;
            const ct = String(upRes.headers["content-type"] || "").toLowerCase();
            const mimeEssence = ct.split(";", 1)[0].trim();
            const isHtmlMime = mimeEssence === "text/html";
            const reqSfdRaw = String(req.headers["sec-fetch-dest"] || "").trim().toLowerCase();
            const reqUaStatic = staticAssetProbe && !reqSfdRaw ? String(req.headers["user-agent"] || "") : "";
            const reqSfd = staticAssetProbe
              ? inferStaticDest(req.headers, reqSfdRaw, reqUaStatic ? (parseBrowserMajorChrome(reqUaStatic) >= 80 || parseBrowserMajorFirefox(reqUaStatic) >= 90) : false)
              : reqSfdRaw;
            const reqPathForMime = staticAssetProbe
              ? (middleware._getPrePath(req) || normalizePathname(req.url || "/"))
              : "";

            // For wildcard HTML-bootstrap & static-subresource probes, strictly verify upstream MIME essence before leaking any body bytes!
            if ((htmlBootstrapProbe && !isHtmlMime) || (staticAssetProbe && !isAllowedStaticMime(ct, reqPathForMime, reqSfd))) {
              if ((htmlBootstrapProbe || staticAssetProbe) && statusCode >= 301 && statusCode <= 308 && statusCode !== 304 && Boolean(upRes.headers["location"])) {
                responded = true;
                const redirHeaders = stripHopByHop(upRes.headers);
                delete redirHeaders["content-length"];
                delete redirHeaders["content-encoding"];
                delete redirHeaders["content-type"];
                redirHeaders["content-length"] = "0";
                res.writeHead(statusCode, redirHeaders);
                res.end();
                upRes.destroy();
                return;
              }
              responded = true;
              const probePath = middleware._getPrePath(req) || normalizePathname(req.url || "/");
              const probeIp = middleware.engine.extractClientIp(req, null, getFromTp());
              // Never lock out real humans on non-JSON document/media navigations (PDF/images/404s) or missing static assets, or 5xx errors!
              const isJsonApiMime = mimeEssence === "application/json" || mimeEssence.endsWith("+json");
              const isBenignProbe = htmlBootstrapProbe
                ? !isJsonApiMime
                : (statusCode === 404 || statusCode === 410) && !isJsonApiMime;
              if (statusCode < 500 && !isBenignProbe) {
                try {
                  middleware.engine.recordProbeViolation({
                    ip: probeIp,
                    userAgent: req.headers["user-agent"] || "",
                    path: probePath,
                    reason: "WILDCARD_PROBE_NON_ASSET",
                  });
                } catch {}
              }
              if (typeof options.onDetect === "function") {
                try {
                  const enforceScore = middleware.engine.mode === "strict" || middleware.engine.mode === "paranoid" ? 8 : 6;
                  options.onDetect({
                    ok: false,
                    blocked: true,
                    score: enforceScore,
                    threshold: middleware.engine.threshold,
                    mode: middleware.engine.mode,
                    reasons: [{ code: "REPEATER_PROOF_MISSING", weight: enforceScore, detail: "Non-HTML protected response rejected on wildcard HTML bootstrap probe" }],
                    nextCanary: null,
                    canaryAck: null,
                    rehandshakeRecommended: false,
                    method: req.method,
                    path: probePath,
                    ip: probeIp,
                    sessionId: null,
                  });
                } catch {}
              }
              const errBody = exposeDebugHeaders
                ? { ok: false, error: "REPEATER_OR_PROXY_BLOCKED", reasons: ["REPEATER_PROOF_MISSING"] }
                : { ok: false, error: "REPEATER_OR_PROXY_BLOCKED" };
              sendJson(res, 403, errBody, { "X-PS-Denied": "1" });
              upRes.destroy();
              return;
            }

            // Never let an unauthenticated CORS OPTIONS preflight leak body from a non-CORS upstream route!
            if (
              req.method === "OPTIONS" &&
              Boolean(String(req.headers["access-control-request-method"] || "").trim()) &&
              !req.proxySnare?.nextCanary &&
              middleware.engine.mode !== "off" &&
              middleware.engine.mode !== "monitor" &&
              middleware.engine.isPathProtected(req.url || "/") &&
              !upRes.headers["access-control-allow-origin"]
            ) {
              responded = true;
              if (typeof options.onDetect === "function") {
                try {
                  options.onDetect({
                    ok: false,
                    blocked: true,
                    score: 8,
                    threshold: middleware.engine.threshold,
                    mode: middleware.engine.mode,
                    reasons: [{ code: "CORS_PREFLIGHT_NOT_ENABLED", weight: 8, detail: "Unauthenticated OPTIONS preflight targeting non-CORS protected route" }],
                    nextCanary: null,
                    canaryAck: null,
                    rehandshakeRecommended: false,
                    method: req.method,
                    path: middleware._getPrePath(req) || normalizePathname(req.url || "/"),
                    ip: middleware.engine.extractClientIp(req),
                    sessionId: null,
                  });
                } catch {}
              }
              sendJson(res, 403, { ok: false, error: "CORS_PREFLIGHT_NOT_ENABLED" });
              upRes.destroy();
              return;
            }

            const outHeaders = stripHopByHop(upRes.headers);
            if (req.proxySnare?.nextCanary) {
              outHeaders["x-ps-next-canary"] = req.proxySnare.nextCanary;
              if (req.proxySnare.canaryAck) outHeaders["x-ps-canary-ack"] = req.proxySnare.canaryAck;
              const vHdr = String(outHeaders["vary"] || "");
              if (!vHdr.toLowerCase().includes("x-ps-session")) {
                outHeaders["vary"] = vHdr ? `${vHdr}, X-PS-Session, X-PS-Seq` : "X-PS-Session, X-PS-Seq";
              }
            }
            if (req.proxySnare?.rehandshakeRecommended) {
              outHeaders["x-ps-rehandshake"] = "1";
            }
            if (exposeDebugHeaders) {
              outHeaders["x-proxysnare-score"] = String(req.proxySnare?.score ?? 0);
            }

            const canHaveBody = req.method !== "HEAD" && statusCode !== 204 && statusCode !== 304;
            if (injectGuard && canHaveBody && isHtmlMime) {
              const chunks = [];
              let totalBytes = 0;
              let overflowed = false;
              const onData = (c) => {
                totalBytes += c.length;
                if (totalBytes > maxHtmlBytes) {
                  overflowed = true;
                  upRes.removeListener("data", onData);
                  upRes.removeListener("end", onEnd);
                  if (responded || res.headersSent || res.writableEnded) {
                    chunks.length = 0;
                    return;
                  }
                  responded = true;
                  res.writeHead(statusCode, outHeaders);
                  for (const prev of chunks) res.write(prev);
                  chunks.length = 0;
                  res.write(c);
                  upRes.pipe(res);
                  return;
                }
                chunks.push(c);
              };
              const onEnd = async () => {
                try {
                  if (overflowed || responded || res.headersSent || res.writableEnded) return;
                  const rawBuf = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, totalBytes);
                  chunks.length = 0;
                  const ce = outHeaders["content-encoding"];
                  let decoded = rawBuf;
                  if (ce) {
                    const maybe = await decodeHtmlBodyAsync(rawBuf, ce, maxHtmlBytes);
                    if (overflowed || responded || res.headersSent || res.writableEnded) return;
                    if (!maybe) {
                      responded = true;
                      res.writeHead(statusCode, outHeaders);
                      res.end(rawBuf);
                      return;
                    }
                    decoded = maybe;
                    delete outHeaders["content-encoding"];
                  }
                  if (overflowed || responded || res.headersSent || res.writableEnded) return;
                  const rawHtml = decoded.toString("utf8");
                  const isFullHtmlDoc = /<(?:!doctype\s+html|html|head|body)\b/i.test(rawHtml.slice(0, 4096));
                  if (!isFullHtmlDoc) {
                    responded = true;
                    outHeaders["content-length"] = String(decoded.length);
                    res.writeHead(statusCode, outHeaders);
                    res.end(decoded);
                    return;
                  }
                  const { isPublicCacheable, isBrowserCached } = classifyHtmlCaching(outHeaders);
                  const alreadyHasGuard = hasScriptSrc(rawHtml, `${basePath}/guard.js`);
                  // Avoid pinning SRI into public CDN-cacheable HTML (which would break after rolling deploys/upgrades) unless explicitly opted-in!
                  const useGuardSri = middleware.engine.sri && (!isPublicCacheable || (sriOnPublicCache && middleware.engine.hasPersistentSecret));
                  let htmlBoot = null;
                  if (
                    middleware.engine.sri &&
                    middleware.engine.mode !== "off" &&
                    req.method === "GET" &&
                    statusCode >= 200 &&
                    statusCode < 300 &&
                    !isPublicCacheable &&
                    !alreadyHasGuard &&
                    Boolean(String(req.headers["accept-language"] || "").trim())
                  ) {
                    const htmlFromTp = getFromTp();
                    const psClean = Boolean(req.proxySnare && req.proxySnare.score === 0);
                    const eligibleForBoot =
                      htmlBootstrapProbe ||
                      ((!req.proxySnare || req.proxySnare.score === 0) &&
                        isHtmlBootstrapNavigation(req, {
                          blockAiCrawlers: middleware.engine.blockAiCrawlers,
                          fromTrustedProxy: htmlFromTp,
                          strictConnectionCheck: middleware.engine.mode !== "balanced",
                          precheckedClean: psClean,
                          skipCliCheck: psClean && middleware.engine.blockAutomationOnAllRoutes,
                          disallowIframeBoot: Boolean(options.disallowIframeBoot),
                        }));
                    if (eligibleForBoot) {
                      const ip = middleware.engine.extractClientIp(req, false, htmlFromTp);
                      const htmlUa = String(req.headers["user-agent"] || "");
                      const quarantinedHtml =
                        middleware.engine.mode !== "monitor" &&
                        middleware.engine.isQuarantined({ ip, userAgent: htmlUa });
                      if (!quarantinedHtml && middleware.engine.allowHtmlBoot(ip)) {
                        htmlBoot = middleware.engine.issueBootChallenge({
                          ip,
                          userAgent: htmlUa,
                        });
                      }
                    }
                  }
                  const html = injectGuardIntoHtml(rawHtml, basePath, {
                    sri: useGuardSri ? middleware.guardSri : "",
                    version: useGuardSri ? middleware.guardVersion : "",
                    boot: htmlBoot,
                    requireVeilBreak,
                    unifiedBundle,
                    stripScriptSrc,
                    alreadyHasGuard,
                  });
                  const htmlModified = html !== rawHtml;
                  const buf = htmlModified ? Buffer.from(html, "utf8") : decoded;
                  outHeaders["content-length"] = String(buf.length);
                  if (htmlBoot) {
                    outHeaders["cache-control"] = "private, no-store";
                    for (const hk of Object.keys(outHeaders)) {
                      const hkl = hk.toLowerCase();
                      if (hkl === "cdn-cache-control" || hkl.endsWith("-cdn-cache-control") || hkl === "surrogate-control" || hkl === "expires") {
                        delete outHeaders[hk];
                      }
                    }
                    outHeaders["vary"] = outHeaders["vary"] ? `${outHeaders["vary"]}, User-Agent` : "User-Agent";
                    delete outHeaders["etag"];
                    delete outHeaders["last-modified"];
                  } else if (htmlModified) {
                    if (useGuardSri && isBrowserCached && !isPublicCacheable) {
                      outHeaders["cache-control"] = "private, no-cache";
                      delete outHeaders["expires"];
                    }
                    delete outHeaders["etag"];
                    delete outHeaders["last-modified"];
                  }
                  responded = true;
                  res.writeHead(statusCode, outHeaders);
                  res.end(buf);
                } catch (_) {
                  if (!responded && !res.headersSent && !res.writableEnded) {
                    responded = true;
                    sendJson(res, 502, { ok: false, error: "UPSTREAM_DECODE_ERROR" });
                  }
                }
              };
              upRes.on("data", onData);
              upRes.on("end", onEnd);
              return;
            }

            responded = true;
            res.writeHead(statusCode, outHeaders);
            upRes.pipe(res);
          }
        );

        upstreamReq.on("timeout", () => {
          upstreamReq.destroy(new Error("UPSTREAM_TIMEOUT"));
        });
        upstreamReq.on("error", () => {
          if (responded) return;
          responded = true;
          if (!res.headersSent) {
            sendJson(res, 502, { ok: false, error: "UPSTREAM_UNREACHABLE" });
          } else {
            res.destroy();
          }
        });
        res.on("close", () => {
          if (!res.writableEnded) upstreamReq.destroy();
        });

        if (hasBufferedBody) {
          if (req.proxySnareBody && req.proxySnareBody.length > 0) {
            upstreamReq.write(req.proxySnareBody);
          }
          upstreamReq.end();
        } else {
          req.pipe(upstreamReq);
        }
      })
      .catch(() => {
        if (!res.headersSent) sendJson(res, 500, { ok: false, error: "INTERNAL_ERROR" });
      });
  });

  return {
    server,
    engine: middleware.engine,
    middleware,
    guardSri: middleware.guardSri,
    guardVersion: middleware.guardVersion,
    guardHash: middleware.guardHash,
    listen(port = 8080, host = "127.0.0.1") {
      return new Promise((resolve, reject) => {
        const onErr = (err) => reject(err);
        server.once("error", onErr);
        const rawHost = String(host || "127.0.0.1").trim();
        const listenHost = rawHost.startsWith("[") && rawHost.endsWith("]") ? rawHost.slice(1, -1) : rawHost;
        server.listen(port, listenHost, () => {
          server.removeListener("error", onErr);
          const addr = server.address();
          const urlHost = listenHost.includes(":") ? `[${listenHost}]` : listenHost;
          resolve(`http://${urlHost}:${addr.port}`);
        });
      });
    },
    close() {
      if (middleware.engine && middleware.engine.rateLimiter && typeof middleware.engine.rateLimiter.flush === "function") {
        try { middleware.engine.rateLimiter.flush(); } catch {}
      }
      return new Promise((resolve) => {
        if (typeof server.closeIdleConnections === "function") server.closeIdleConnections();
        server.close(() => resolve());
        if (typeof server.closeAllConnections === "function") server.closeAllConnections();
      });
    },
  };
}

module.exports = {
  createProxySnareMiddleware,
  createProxySnareServer,
  injectGuardIntoHtml,
  stripScriptBySrc,
  escapeHtmlAttr,
};
