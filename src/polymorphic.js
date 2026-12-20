"use strict";

const crypto = require("node:crypto");
const {
  HARDNESS_PROFILES,
  VALID_HARDNESS_LEVELS,
  normalizeHardnessLevel,
  parseScheduleMs,
  resolveHardnessProfile,
} = require("./rate-limit.js");

const SOFTWARE_WEBGL_RE = /SwiftShader|Subzero|llvmpipe|Mesa OffScreen|Software Rasterizer|Microsoft Basic Render Driver/i;
const HEADLESS_SW_WEBGL_RE = /SwiftShader|Subzero|llvmpipe|Mesa OffScreen|Software Rasterizer/i;
const WINDOWS_BASIC_SW_RE = /Microsoft Basic Render Driver/i;
const HIGH_END_GPU_RE = /\b(?:RTX|GTX\s*(?:10|16)\d{2}|RX\s*[6789]\d{3}|Radeon\s+Pro|Apple\s+M[1-5])\b/i;
const DESKTOP_HW_GPU_RE = /\b(?:NVIDIA|GeForce|RTX|GTX|Radeon|AMD|Intel|UHD|Iris|Apple\s+M[1-5]|Mesa\s+Intel|Mesa\s+AMD)\b/i;
const MOBILE_IAB_RE = /(?:FBAN|FBAV|FB_IAB|FBIOS|FB4A|Instagram|LinkedInApp|Twitter|Line\/|MicroMessenger|WeChat|BytedanceWebview|TikTok|Musical_ly|Snapchat|Telegram|WhatsApp|Pinterest|Reddit|GSA\/|CriOS|FxiOS|EdgiOS|DuckDuckGo|SamsungBrowser|\bwv\))/i;
const SOCIAL_PREVIEW_CRAWLER_RE = /(?:facebookexternalhit|facebot|meta-externalagent|WhatsApp\/|Twitterbot|LinkedInBot|Slackbot|Discordbot|TelegramBot|Snapchat|Pinterestbot|Redditbot|Embedly|SkypeUriPreview|vkShare|Iframely|Applebot)/i;
const SEARCH_INDEX_CRAWLER_RE = /(?:Googlebot|Google-InspectionTool|Storebot-Google|bingbot|DuckDuckBot|YandexBot|Slurp)/i;

function classifyUaOsFamily(uaStr) {
  const s = String(uaStr || "");
  if (/iPhone|iPad|iPod/i.test(s)) return "ios";
  if (/Android/i.test(s)) return "android";
  if (/Windows NT/i.test(s)) return "win";
  if (/Macintosh|Mac OS X/i.test(s)) return "mac";
  if (/Linux/i.test(s)) return "linux";
  return "other";
}

function isWorkerUaCoherent(httpUa, workerUa, isMobileIab = false) {
  const w = String(workerUa || "").trim();
  if (!w) return false;
  const h = String(httpUa || "").trim();
  if (!h || h === w) return true;
  const hOs = classifyUaOsFamily(h);
  const wOs = classifyUaOsFamily(w);
  if (hOs !== "other" && wOs !== "other" && hOs !== wOs) return false;
  if (/Firefox\//i.test(h) !== /Firefox\//i.test(w)) return false;
  if (/AppleWebKit\//i.test(h) && !/AppleWebKit\//i.test(w)) return false;
  // iOS WKWebView & Android WebView blob: Workers commonly strip custom app suffixes (Instagram/FBAN/TikTok/etc.)
  if (isMobileIab || hOs === "ios" || hOs === "android") return true;
  // Desktop browsers: allow Chrome UA-reduction differences only when major version & OS match
  const hCh = h.match(/Chrome\/(\d+)\./);
  const wCh = w.match(/Chrome\/(\d+)\./);
  if (hCh && wCh && hCh[1] === wCh[1] && hOs === wOs) return true;
  return false;
}

function randomIdent(len = 4) {
  const alpha = "abcdefghijklmnopqrstuvwxyz";
  const alnum = "abcdefghijklmnopqrstuvwxyz0123456789";
  const buf = crypto.randomBytes(len);
  let out = alpha[buf[0] % alpha.length];
  for (let i = 1; i < len; i++) out += alnum[buf[i] % alnum.length];
  return out;
}

function generateWireKeys() {
  const used = new Set();
  const pick = () => {
    for (;;) {
      const k = randomIdent(4);
      if (!used.has(k)) {
        used.add(k);
        return k;
      }
    }
  };
  return {
    pub: pick(),
    pow: pick(),
    selfHash: pick(),
    cdp: pick(),
    proof: pick(),
    kin: pick(),
    wk: pick(),
    gpuMs: pick(),
    gpuPx: pick(),
    ts: pick(),
    blob: pick(),
    sig: pick(),
  };
}

function xorEncodeBytes(buf, keyBuf) {
  if (!(Buffer.isBuffer(keyBuf) || keyBuf instanceof Uint8Array) || keyBuf.length === 0) {
    throw new RangeError("xorEncodeBytes requires a non-empty Buffer/Uint8Array keyBuf");
  }
  const out = Buffer.allocUnsafe(buf.length);
  for (let i = 0; i < buf.length; i++) {
    out[i] = buf[i] ^ keyBuf[i % keyBuf.length];
  }
  return out;
}

function xorEncodeJson(obj, keyBuf) {
  const raw = Buffer.from(JSON.stringify(obj), "utf8");
  return xorEncodeBytes(raw, keyBuf).toString("base64");
}

function decryptTelemetryBlob(b64, keyBuf) {
  if (typeof b64 !== "string" || b64.length < 8 || b64.length > 32_768) return null;
  if (!(Buffer.isBuffer(keyBuf) || keyBuf instanceof Uint8Array) || keyBuf.length === 0) return null;
  try {
    const enc = Buffer.from(b64, "base64");
    const raw = xorEncodeBytes(enc, keyBuf);
    const parsed = JSON.parse(raw.toString("utf8"));
    raw.fill(0);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function safeEqualBuf(a, b) {
  if (!Buffer.isBuffer(a) || !Buffer.isBuffer(b) || a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function sha256HexStr(s) {
  return crypto.createHash("sha256").update(String(s), "utf8").digest("hex");
}

function safeEqualHexStr(a, b) {
  if (
    typeof a !== "string" ||
    typeof b !== "string" ||
    a.length === 0 ||
    a.length !== b.length ||
    !/^[0-9a-f]+$/i.test(a) ||
    !/^[0-9a-f]+$/i.test(b)
  ) {
    return false;
  }
  return safeEqualBuf(Buffer.from(a.toLowerCase(), "utf8"), Buffer.from(b.toLowerCase(), "utf8"));
}

function computeExpectedShaderPx(g1, g2, coordX = 256, coordY = 256, dim = 512) {
  const ux = (coordX + 0.5) / dim;
  const uy = (coordY + 0.5) / dim;
  const r = 0.18 + 0.64 * (g1 * ux + (1.0 - g1) * uy);
  const g = 0.18 + 0.64 * (g2 * uy + (1.0 - g2) * (1.0 - ux));
  const b = 0.18 + 0.64 * (0.5 * (g1 + g2));
  return [Math.round(r * 255), Math.round(g * 255), Math.round(b * 255), 255];
}

function computeExpectedBezierLen(bz) {
  const [x1, y1, x2, y2, x3, y3] = bz;
  let len = 0, px0 = 0, py0 = 0;
  for (let k = 1; k <= 400; k++) {
    const t = k / 400, mt = 1 - t;
    const x = 3 * mt * mt * t * x1 + 3 * mt * t * t * x2 + t * t * t * x3;
    const y = 3 * mt * mt * t * y1 + 3 * mt * t * t * y2 + t * t * t * y3;
    len += Math.hypot(x - px0, y - py0);
    px0 = x; py0 = y;
  }
  return Math.round(len * 100) / 100;
}

function deriveWitnessSpec(ch) {
  const h = crypto.createHash("sha256").update(`VB_W4_SPEC|${ch}`, "utf8").digest();
  return {
    c2d: [40 + (h[0] % 176), 40 + (h[1] % 176), 40 + (h[2] % 176)],
    gl: [40 + (h[3] % 176), 40 + (h[4] % 176), 40 + (h[5] % 176)],
    dom: [12 + (h[6] % 40), 16 + (h[7] % 40), 64 + (h[8] % 64), 32 + (h[9] % 48)],
  };
}
function expectedC2d(ch) {
  const [r, g, b] = deriveWitnessSpec(ch).c2d;
  const px = Buffer.allocUnsafe(16 * 16 * 4);
  for (let i = 0; i < px.length; i += 4) { px[i] = r; px[i + 1] = g; px[i + 2] = b; px[i + 3] = 255; }
  return crypto.createHash("sha256").update(`C2D|${ch}|`, "utf8").update(px).digest("hex").slice(0, 32);
}
function expectedGl(ch) {
  const [r, g, b] = deriveWitnessSpec(ch).gl;
  const px = Buffer.allocUnsafe(16 * 16 * 4);
  for (let i = 0; i < px.length; i += 4) { px[i] = r; px[i + 1] = g; px[i + 2] = b; px[i + 3] = 255; }
  return crypto.createHash("sha256").update(`GL|${ch}|`, "utf8").update(px).digest("hex").slice(0, 32);
}
function expectedAud(ch) {
  return crypto.createHash("sha256").update(`AUD|${ch}|`, "utf8").update(Buffer.alloc(512 * 4)).digest("hex").slice(0, 32);
}
function expectedDom(ch) {
  const [lx, ly, lw, lh] = deriveWitnessSpec(ch).dom;
  return sha256HexStr(`DOM|${ch}|${lx.toFixed(4)}|${ly.toFixed(4)}|${lw.toFixed(4)}|${lh.toFixed(4)}`).slice(0, 32);
}

/**
 * Parses operator hardness overrides cleanly from environment variables.
 */
function parseHardnessOverridesFromEnv(env = process.env) {
  const level = normalizeHardnessLevel(env.SHIELD_HARDNESS || env.VS_HARDNESS, "hardened");
  const ov = {};
  const boolEnv = (name, key) => {
    if (env[name] === "1" || env[name] === "true") ov[key] = true;
    else if (env[name] === "0" || env[name] === "false") ov[key] = false;
  };
  const intEnv = (name, key) => {
    if (env[name] !== undefined && String(env[name]).trim() !== "") {
      const n = Number(env[name]);
      if (Number.isFinite(n)) ov[key] = n;
    }
  };
  boolEnv("SHIELD_REQUIRE_HUMAN", "requireHumanKinematics");
  boolEnv("SHIELD_BLOCK_SW_WEBGL", "blockSoftwareWebgl");
  boolEnv("SHIELD_GPU_TIMING", "requireGpuTiming");
  boolEnv("SHIELD_COALESCED_POINTER", "requireCoalescedPointer");
  boolEnv("SHIELD_OBFUSCATE", "obfuscateStage1");
  boolEnv("SHIELD_PENALIZE_BANNED_HITS", "penalizeBannedHits");
  intEnv("SHIELD_POW_BITS", "powBits");
  intEnv("SHIELD_MAX_POW_BITS", "maxPowBits");
  intEnv("SHIELD_MAX_PAUSE_MS", "maxAuditBurstMs");
  intEnv("SHIELD_MAX_DRIFT_MS", "maxWorkerDriftMs");
  intEnv("SHIELD_GPU_MAX_MS", "gpuTimingMaxMs");
  intEnv("SHIELD_IP_HARD_THRESHOLD", "ipHardThreshold");
  intEnv("SHIELD_UA_THRESHOLD", "uaLockoutThreshold");
  intEnv("SHIELD_SUBNET_THRESHOLD", "subnetHardThreshold");
  intEnv("SHIELD_TARPIT_MS", "tarpitMs");
  intEnv("SHIELD_WINDOW_MS", "windowMs");
  intEnv("SHIELD_BAN_MEMORY_MS", "banMemoryMs");
  if (env.SHIELD_BAN_SCHEDULE) ov.lockoutScheduleMs = env.SHIELD_BAN_SCHEDULE;
  return resolveHardnessProfile(level, ov);
}

/**
 * Single-use per-navigation polymorphic ticket store.
 * Every navigation receives unique ephemeral script URL, handshake URL,
 * Worker-only attestation HMAC key, Worker-only telemetry encryption key,
 * PoW salt prefix, randomized wire field names, dual shader witness coords, and self-hash.
 */
function createPolymorphicTicketStore({
  basePath = "/_s",
  maxTickets = 8_192,
  scriptTtlMs = 12_000,
  handshakeTtlMs = 60_000,
} = {}) {
  const normBase = String(basePath || "/_s").replace(/\/+$/, "") || "/_s";
  const byTicket = new Map();
  const byHs = new Map();

  function prune(now = Date.now()) {
    for (const [tid, t] of byTicket) {
      const dead = (!t.scriptFetched && now > t.scriptExp) || now > t.hsExp;
      if (dead) {
        byTicket.delete(tid);
        byHs.delete(t.hsId);
      }
    }
    while (byTicket.size > maxTickets) {
      const oldest = byTicket.keys().next().value;
      if (!oldest) break;
      const rec = byTicket.get(oldest);
      byTicket.delete(oldest);
      if (rec) byHs.delete(rec.hsId);
    }
  }

  function mint({ ip, uaHash, routeKey = "/", difficulty = 14, now = Date.now() }) {
    if (byTicket.size >= maxTickets) {
      prune(now);
      while (byTicket.size >= maxTickets) {
        const oldest = byTicket.keys().next().value;
        if (!oldest) break;
        const evict = byTicket.get(oldest);
        byTicket.delete(oldest);
        if (evict) byHs.delete(evict.hsId);
      }
    }
    const ticketId = crypto.randomBytes(12).toString("hex");
    const hsId = crypto.randomBytes(12).toString("hex");
    const attestKey = crypto.randomBytes(32);
    const teleKey = crypto.randomBytes(32);
    const powPrefix = crypto.randomBytes(8).toString("hex");
    const challenge = crypto.randomBytes(16).toString("hex");
    const xorKey = crypto.randomBytes(32);
    const wireKeys = generateWireKeys();
    const varPrefix = `_${randomIdent(3)}`;
    const rb = crypto.randomBytes(12);
    const glC1 = Math.round((0.15 + (rb[0] / 255) * 0.70) * 10000) / 10000;
    const glC2 = Math.round((0.15 + (rb[1] / 255) * 0.70) * 10000) / 10000;
    const glX2 = 64 + (rb[2] % 384);
    const glY2 = 64 + (rb[3] % 384);
    const bz = [
      20 + (rb[4] % 70),
      15 + (rb[5] % 75),
      90 + (rb[6] % 80),
      20 + (rb[7] % 80),
      180 + (rb[8] % 90),
      10 + (rb[9] % 70),
    ];
    const expectedSvgLen = computeExpectedBezierLen(bz);
    const isBlankStr = typeof difficulty === "string" && difficulty.trim() === "";
    const rawDiff =
      difficulty === undefined || difficulty === null || isBlankStr || typeof difficulty === "boolean"
        ? 14
        : Number(difficulty);
    const normDiff = !Number.isFinite(rawDiff) || rawDiff < 0
      ? 14
      : rawDiff === 0
        ? 0
        : Math.max(8, Math.min(22, Math.floor(rawDiff)));
    const rec = {
      ticketId,
      hsId,
      scriptPath: `${normBase}/g/${ticketId}.js`,
      hsPath: `${normBase}/x/${hsId}`,
      attestKey,
      teleKey,
      powPrefix,
      challenge,
      difficulty: normDiff,
      xorKey,
      wireKeys,
      varPrefix,
      glC1,
      glC2,
      glX2,
      glY2,
      bz,
      expectedSvgLen,
      expectedGlPx: computeExpectedShaderPx(glC1, glC2, 256, 256, 512),
      expectedGlPx2: computeExpectedShaderPx(glC1, glC2, glX2, glY2, 512),
      ip: String(ip || ""),
      uaHash: String(uaHash || ""),
      routeKey: String(routeKey || "/"),
      issuedAt: now,
      scriptExp: now + scriptTtlMs,
      hsExp: now + handshakeTtlMs,
      scriptFetched: false,
      hsUsed: false,
      scriptBuf: null,
      expectedSelfHash: "",
    };
    byTicket.set(ticketId, rec);
    byHs.set(hsId, rec);
    return rec;
  }

  function consumeScript(ticketId, { ip, uaHash, allowRebind = false, now = Date.now() }) {
    const rec = byTicket.get(String(ticketId || ""));
    if (!rec) return { ok: false, reason: "UNKNOWN_SCRIPT_TICKET" };
    if (rec.scriptFetched) {
      byTicket.delete(rec.ticketId);
      byHs.delete(rec.hsId);
      return { ok: false, reason: "SCRIPT_TICKET_REUSED" };
    }
    if (now > rec.scriptExp || now > rec.hsExp) {
      byTicket.delete(rec.ticketId);
      byHs.delete(rec.hsId);
      return { ok: false, reason: "SCRIPT_TICKET_EXPIRED" };
    }
    const reqIp = String(ip || "");
    const reqUaHash = String(uaHash || "");
    if (rec.ip !== reqIp || rec.uaHash !== reqUaHash) {
      if (allowRebind) {
        rec.ip = reqIp;
        rec.uaHash = reqUaHash;
      } else {
        byTicket.delete(rec.ticketId);
        byHs.delete(rec.hsId);
        return { ok: false, reason: "SCRIPT_TICKET_BINDING_MISMATCH" };
      }
    }
    rec.scriptFetched = true;
    rec.scriptFetchedAt = now;
    const buf = rec.scriptBuf;
    rec.scriptBuf = null; // Free RAM immediately once delivered
    return { ok: true, ticket: rec, scriptBuf: buf };
  }

  function consumeHandshake(hsId, { ip, uaHash, now = Date.now() }) {
    const rec = byHs.get(String(hsId || ""));
    if (!rec) return { ok: false, reason: "UNKNOWN_HS_ENDPOINT" };
    // Always burn on first attempt (single-use!)
    byHs.delete(rec.hsId);
    byTicket.delete(rec.ticketId);
    if (!rec.scriptFetched) return { ok: false, reason: "HS_WITHOUT_SCRIPT" };
    if (rec.hsUsed) return { ok: false, reason: "HS_REPLAYED" };
    if (now > rec.hsExp) return { ok: false, reason: "HS_EXPIRED" };
    if (rec.ip !== String(ip || "") || rec.uaHash !== String(uaHash || "")) {
      return { ok: false, reason: "HS_BINDING_MISMATCH" };
    }
    rec.hsUsed = true;
    return { ok: true, ticket: rec };
  }

  return {
    mint,
    consumeScript,
    consumeHandshake,
    prune,
    size: () => byTicket.size,
  };
}

/**
 * Mints a short-lived HMAC-SHA256 capability cookie value bound to (ip, uaHash, routeKey).
 */
const MAX_CAP_COOKIE_LEN = 512;

function signCapabilityCookie(secret, { ip, uaHash, routeKey, ttlMs = 45_000, now = Date.now() }) {
  if (!secret || (typeof secret !== "string" && !Buffer.isBuffer(secret)) || secret.length === 0) {
    throw new RangeError("signCapabilityCookie requires a non-empty secret");
  }
  const safeNow = Number.isFinite(now) ? Math.floor(now) : Date.now();
  const safeTtl = Number.isFinite(ttlMs) ? Math.floor(ttlMs) : 45_000;
  const exp = safeNow + Math.max(5_000, Math.min(300_000, safeTtl));
  const nonce = crypto.randomBytes(8).toString("hex");
  const routeB64 = Buffer.from(String(routeKey || "/"), "utf8").toString("base64url");
  const payload = `${exp}.${routeB64}.${nonce}`;
  const sig = crypto
    .createHmac("sha256", secret)
    .update(`PS_CAP_V1|${payload}|${ip}|${uaHash}`)
    .digest("base64url");
  const cookie = `${payload}.${sig}`;
  if (cookie.length > MAX_CAP_COOKIE_LEN) {
    throw new RangeError(`Capability cookie exceeds maximum length (${MAX_CAP_COOKIE_LEN})`);
  }
  return cookie;
}

function verifyCapabilityCookie(secret, cookieVal, { ip, uaHash, now = Date.now() }) {
  if (!secret || (typeof secret !== "string" && !Buffer.isBuffer(secret)) || secret.length === 0) {
    return { ok: false, reason: "CAP_BAD_SECRET" };
  }
  if (!Number.isFinite(now)) return { ok: false, reason: "CAP_BAD_TIME" };
  if (typeof cookieVal !== "string" || cookieVal.length < 24 || cookieVal.length > MAX_CAP_COOKIE_LEN) {
    return { ok: false, reason: "CAP_MISSING" };
  }
  const parts = cookieVal.split(".");
  if (parts.length !== 4) return { ok: false, reason: "CAP_MALFORMED" };
  const [expStr, routeB64, nonce, sig] = parts;
  if (!/^\d{1,16}$/.test(expStr)) return { ok: false, reason: "CAP_MALFORMED" };
  const exp = Number(expStr);
  if (!Number.isFinite(exp) || exp <= now) return { ok: false, reason: "CAP_EXPIRED" };
  if (!/^[A-Za-z0-9_-]{1,440}$/.test(routeB64)) return { ok: false, reason: "CAP_BAD_ROUTE" };
  if (!/^[0-9a-f]{16}$/i.test(nonce)) return { ok: false, reason: "CAP_BAD_NONCE" };
  const payload = `${expStr}.${routeB64}.${nonce}`;
  const expectedSig = crypto
    .createHmac("sha256", secret)
    .update(`PS_CAP_V1|${payload}|${ip}|${uaHash}`)
    .digest("base64url");
  if (!safeEqualBuf(Buffer.from(sig, "utf8"), Buffer.from(expectedSig, "utf8"))) {
    return { ok: false, reason: "CAP_BAD_SIG" };
  }
  let routeKey = "/";
  try {
    routeKey = Buffer.from(routeB64, "base64url").toString("utf8");
  } catch {
    return { ok: false, reason: "CAP_BAD_ROUTE" };
  }
  return { ok: true, routeKey, exp };
}

/**
 * Verifies organic human interaction kinematics telemetry (100% server-side).
 */
function verifyHumanKinematics(
  kin,
  { minMoves = 5, minPathPx = 16, minSpanMs = 40, requireCoalescedPointer = false, isChromiumDesktop = false } = {}
) {
  if (!kin || typeof kin !== "object" || Array.isArray(kin)) {
    return { ok: false, reason: "KINEMATICS_MISSING", hard: true };
  }
  if (kin.tr !== 1) return { ok: false, reason: "KINEMATICS_UNTRUSTED", hard: true };
  const kind = String(kin.k || "");
  if (kind === "p") {
    const n = Number(kin.n);
    const path = Number(kin.pl);
    const span = Number(kin.sp);
    const maxDev = Number(kin.md);
    const dtCv = Number(kin.cv);
    if (
      !Number.isFinite(n) ||
      !Number.isFinite(path) ||
      !Number.isFinite(span) ||
      n < minMoves ||
      path < minPathPx ||
      span < minSpanMs ||
      span > 120_000
    ) {
      return { ok: false, reason: "KINEMATICS_INSUFFICIENT_POINTER", hard: false };
    }
    if (n >= 10 && path >= 80 && (!Number.isFinite(maxDev) || maxDev < 0.15) && (!Number.isFinite(dtCv) || dtCv < 0.03)) {
      return { ok: false, reason: "KINEMATICS_SYNTHETIC_LINEAR", hard: false };
    }
    if (requireCoalescedPointer && isChromiumDesktop) {
      // Fail closed if coalesced pointer telemetry is omitted or shows synthetic 0-coalesced/0-movement CDP dispatch
      const co = typeof kin.co === "number" ? kin.co : Number.NaN;
      const mv = Number(kin.mv);
      if (!Number.isFinite(co) || co < 0 || (co === 0 && (!Number.isFinite(mv) || mv === 0))) {
        return { ok: false, reason: "KINEMATICS_CDP_SYNTHETIC_POINTER", hard: true };
      }
    }
    return { ok: true, kind };
  }
  if (kind === "t") {
    return kin.tc === 1 ? { ok: true, kind } : { ok: false, reason: "KINEMATICS_BAD_TOUCH", hard: true };
  }
  if (kind === "w") {
    const n = Number(kin.n);
    const dy = Number(kin.pl);
    return Number.isFinite(n) && Number.isFinite(dy) && n >= 1 && dy >= 4
      ? { ok: true, kind }
      : { ok: false, reason: "KINEMATICS_BAD_WHEEL", hard: false };
  }
  if (kind === "k") {
    const n = Number(kin.n);
    return Number.isFinite(n) && n >= 1 ? { ok: true, kind } : { ok: false, reason: "KINEMATICS_BAD_KEY", hard: false };
  }
  if (kind === "c") {
    const dwell = typeof kin.dw === "number" ? kin.dw : Number.NaN;
    if (!Number.isFinite(dwell) || dwell < 0) {
      return { ok: false, reason: "KINEMATICS_SYNTHETIC_CLICK", hard: true };
    }
    if (dwell < 12) {
      // Soft strike only: MacBook/Precision tap-to-click & keyboard activation can emit 0-6ms dwell!
      return { ok: false, reason: "KINEMATICS_SYNTHETIC_CLICK", hard: false };
    }
    return { ok: true, kind };
  }
  return { ok: false, reason: "KINEMATICS_UNKNOWN_KIND", hard: true };
}

/**
 * Verifies WebGL renderer, dual-coordinate 512x512 fragment shader pixel witness,
 * and hardware GPU timing + Worker CPU contention coherence (catches SwiftShader + GPU string spoofing).
 */
function verifyWebglGpuCoherence({
  wr = "",
  workerWr = "",
  glMs = -1,
  workerGpuMs = -1,
  cpuRatio = 1,
  glPx = null,
  glPx2 = null,
  expectedPx = [119, 126, 96, 255],
  expectedPx2 = null,
  blockSoftwareWebgl = true,
  strictWindowsBasicDriver = false,
  requireShaderWitness = true,
  requireGpuTiming = false,
  gpuTimingMaxMs = 52,
  gpuCpuContentionRatio = 0.86,
  maxTimingSkewMs = 220,
  isMobile = false,
} = {}) {
  const renderer = String(wr || "");
  const wRenderer = String(workerWr || "");
  const swRe = strictWindowsBasicDriver ? SOFTWARE_WEBGL_RE : HEADLESS_SW_WEBGL_RE;
  const classifyGpuApiFamily = (s) => {
    if (/Direct3D|D3D11|D3D9/i.test(s)) return "d3d";
    if (/Apple GPU|Apple M\d|Metal/i.test(s)) return "apple";
    if (/\bMesa\b/i.test(s)) return "mesa";
    return "";
  };
  if (blockSoftwareWebgl) {
    if (swRe.test(renderer) || (wRenderer && swRe.test(wRenderer))) {
      return { ok: false, reason: "HEADLESS_SOFTWARE_WEBGL" };
    }
    if (wRenderer && renderer) {
      const mApi = classifyGpuApiFamily(renderer);
      const wApi = classifyGpuApiFamily(wRenderer);
      if (mApi && wApi && mApi !== wApi) {
        return { ok: false, reason: "WEBGL_WORKER_RENDERER_MISMATCH" };
      }
    }
  }
  if (requireShaderWitness) {
    const validVec4 = (vec) => Array.isArray(vec) && vec.length === 4 && vec.every((n) => typeof n === "number" && Number.isFinite(n));
    if (!validVec4(expectedPx)) {
      return { ok: false, reason: "WEBGL_SHADER_EXPECTED_INVALID" };
    }
    if (!Array.isArray(glPx) || glPx.length !== 4) {
      return { ok: false, reason: "WEBGL_SHADER_WITNESS_MISSING" };
    }
    for (let i = 0; i < 4; i++) {
      const v = Number(glPx[i]);
      if (!Number.isInteger(v) || Math.abs(v - expectedPx[i]) > 6) {
        return { ok: false, reason: "WEBGL_SHADER_WITNESS_MISMATCH" };
      }
    }
    if (expectedPx2 !== null && expectedPx2 !== undefined) {
      if (!validVec4(expectedPx2)) {
        return { ok: false, reason: "WEBGL_SHADER_EXPECTED2_INVALID" };
      }
      if (!Array.isArray(glPx2) || glPx2.length !== 4) {
        return { ok: false, reason: "WEBGL_SHADER_WITNESS2_MISSING" };
      }
      for (let i = 0; i < 4; i++) {
        const v = Number(glPx2[i]);
        if (!Number.isInteger(v) || Math.abs(v - expectedPx2[i]) > 6) {
          return { ok: false, reason: "WEBGL_SHADER_WITNESS2_MISMATCH" };
        }
      }
    }
  }
  const ms = typeof glMs === "number" ? glMs : Number.NaN;
  const wMs = typeof workerGpuMs === "number" ? workerGpuMs : Number.NaN;
  const ratio = typeof cpuRatio === "number" ? cpuRatio : Number.NaN;
  if (blockSoftwareWebgl && Number.isFinite(wMs) && wMs > 0) {
    // Catches main-thread omitting/corrupting glMs or forging it while Worker recorded real wall duration!
    if (!Number.isFinite(ms) || ms < 0 || Math.abs(wMs - ms) > Math.max(80, maxTimingSkewMs)) {
      return { ok: false, reason: "WEBGL_TIMING_TAMPER" };
    }
  }
  const effectiveMs =
    Number.isFinite(wMs) && wMs > 0
      ? (Number.isFinite(ms) && ms >= 0 ? Math.max(ms, wMs) : wMs)
      : ms;
  if (blockSoftwareWebgl && !isMobile) {
    if (requireGpuTiming && (!Number.isFinite(effectiveMs) || effectiveMs < 0)) {
      return { ok: false, reason: "WEBGL_GPU_TIMING_MISSING" };
    }
    if (Number.isFinite(effectiveMs)) {
      if (effectiveMs > 140 && HIGH_END_GPU_RE.test(renderer)) {
        return { ok: false, reason: "WEBGL_GPU_TIMING_LIE" };
      }
      if (
        requireGpuTiming &&
        effectiveMs > gpuTimingMaxMs &&
        DESKTOP_HW_GPU_RE.test(renderer) &&
        Number.isFinite(ratio) &&
        ratio < gpuCpuContentionRatio
      ) {
        return { ok: false, reason: "WEBGL_SW_CPU_CONTENTION" };
      }
    }
  }
  return { ok: true };
}

/**
 * 100% SERVER-SIDE BLIND TELEMETRY JUDGE.
 *
 * The client sends ONLY raw unjudged physical/browser observations encrypted and
 * HMAC-signed inside the Dedicated Web Worker. Zero scores, zero failure bitmasks,
 * zero regexes, and zero policy thresholds exist in client JS.
 */
function evaluateBlindTelemetry(raw, ticket, ctx = {}, profileInput = null) {
  const profile =
    profileInput && typeof profileInput === "object" && profileInput.level
      ? profileInput
      : resolveHardnessProfile(typeof profileInput === "string" ? profileInput : "hardened");

  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { ok: false, score: 100, flags: 1, hard: true, reason: "TELEMETRY_MALFORMED" };
  }

  const ua = String(ctx.ua || "");
  const isMobile = /Android|iPhone|iPad|iPod|Mobile/i.test(ua);
  const isIosWebView = /(?:iPhone|iPad|iPod)/i.test(ua) && !/Version\/[\d.]+.*Safari\//i.test(ua);
  const isIos = /(?:iPhone|iPad|iPod)/i.test(ua);
  const isMobileIab = isMobile && (MOBILE_IAB_RE.test(ua) || isIosWebView);
  const isFirefox = /Firefox\//.test(ua);
  const isChromium = /(?:Chrome|Chromium|Edg)\//.test(ua) && !isFirefox;

  const w = raw.w; // Worker-sealed block (main thread never sees or edits these!)
  const m = raw.m; // Main-thread raw probe observations
  const k = raw.k; // Raw kinematics
  if (!w || typeof w !== "object" || !m || typeof m !== "object") {
    return { ok: false, score: 100, flags: 1, hard: true, reason: "TELEMETRY_MISSING_SECTIONS" };
  }

  // Defer soft findings until all hard checks have run so a soft spike/anomaly can never mask a hard attack.
  let softFailure = null;
  const deferSoft = (verdict) => {
    if (!softFailure) softFailure = verdict;
  };

  // 1) Worker-vs-Main Anti-Debugger Pause Physics (defeats CDP Debugger.setBreakpoint!)
  const strictFields = profile.level === "strict" || profile.level === "hardened" || profile.level === "fortress";
  const wTotal = typeof w.wt === "number" ? w.wt : Number.NaN;
  const mTotal = typeof m.mt === "number" ? m.mt : Number.NaN;
  const dTotal = typeof m.dt === "number" ? m.dt : Number.NaN;
  const wMaxGap = typeof w.wm === "number" ? w.wm : Number.NaN;
  const mobilePad = isMobile ? 1800 : 0;
  if (!Number.isFinite(wTotal) || !Number.isFinite(mTotal) || wTotal < 1 || mTotal < 0) {
    return { ok: false, score: 20, flags: 1, hard: true, reason: "TIMING_INVALID" };
  }
  // Note: allow small negative dTotal from backwards NTP wall-clock steps (bounded below by Math.abs(wTotal - dTotal))!
  if (strictFields && (!Number.isFinite(dTotal) || !Number.isFinite(wMaxGap) || wMaxGap < 0)) {
    return { ok: false, score: 20, flags: 1, hard: true, reason: "TIMING_FIELDS_MISSING" };
  }
  if (wTotal > profile.maxAuditBurstMs + mobilePad) {
    return {
      ok: false,
      score: 20,
      flags: 2,
      hard: true,
      reason: `DEBUGGER_BURST_TOO_SLOW(wt=${Math.round(wTotal)},max=${profile.maxAuditBurstMs + mobilePad})`,
    };
  }
  const driftLimit = profile.maxWorkerDriftMs + (isMobile ? 450 : 0);
  const drift = Math.abs(wTotal - mTotal);
  if (drift > driftLimit) {
    // A single mild Worker<->Main IPC/scheduling hiccup while the overall burst is fast and
    // main-thread Date.now() agrees with performance.now() gets a deferred soft strike instead of
    // an instant lockout (parity with WORKER_GAP_STALL below), without ever masking hard attacks.
    const clocksAgree = !Number.isFinite(dTotal) || Math.abs(dTotal - mTotal) <= 120;
    const mildIpcJitter =
      profile.level !== "fortress" &&
      wTotal <= profile.maxAuditBurstMs + mobilePad &&
      drift <= driftLimit * 2 &&
      clocksAgree;
    const driftVerdict = {
      ok: false,
      score: 20,
      flags: 4,
      hard: !mildIpcJitter,
      reason: `DEBUGGER_WORKER_DRIFT(wt=${Math.round(wTotal)},mt=${Math.round(mTotal)})`,
    };
    if (driftVerdict.hard) return driftVerdict;
    deferSoft(driftVerdict);
  }
  if (Number.isFinite(dTotal) && Math.abs(wTotal - dTotal) > Math.max(300, profile.maxWorkerDriftMs * 2) + mobilePad) {
    return {
      ok: false,
      score: 20,
      flags: 8,
      hard: true,
      reason: `CLOCK_SKEW_TAMPER(wt=${Math.round(wTotal)},dt=${Math.round(dTotal)})`,
    };
  }
  const gapLimit = profile.maxWorkerGapMs + mobilePad;
  if (Number.isFinite(wMaxGap) && wMaxGap > gapLimit) {
    // A single mild CPU/shader-compile scheduler spike with clean Worker-vs-Main drift
    // gets a deferred soft strike so Windows ANGLE laptops don't suffer instant 15m IP bans,
    // without ever masking hard failures detected later in this evaluation.
    const mildCpuSpike =
      profile.level !== "fortress" &&
      wMaxGap <= gapLimit * 2 &&
      Math.abs(wTotal - mTotal) <= 120;
    const gapVerdict = {
      ok: false,
      score: 20,
      flags: 16,
      hard: !mildCpuSpike,
      reason: `WORKER_GAP_STALL(gap=${Math.round(wMaxGap)})`,
    };
    if (gapVerdict.hard) return gapVerdict;
    deferSoft(gapVerdict);
  }

  // 2) Native Function, ShadowRoot Iframe Realm, WebDriver, Automation Globals, CDP (Main + Worker)
  const nt = Array.isArray(m.nt) ? m.nt : [];
  if (nt[0] !== 1 || nt[1] !== 1 || nt[2] !== 0) {
    return { ok: false, score: 12, flags: 1024, hard: true, reason: "NATIVE_TOSTRING_TAMPER" };
  }
  const ifr = Array.isArray(m.if) ? m.if : [];
  if (ifr.length < 6) {
    return { ok: false, score: 12, flags: 1024, hard: true, reason: "IFRAME_REALM_HOOK" };
  }
  const netHookBad = ifr.length >= 7 && ifr[6] !== 0 && !isMobileIab && !isIos;
  if (ifr[0] !== 1 || ifr[1] !== 1 || ifr[3] !== 0 || netHookBad) {
    return { ok: false, score: 12, flags: 1024, hard: true, reason: "IFRAME_REALM_HOOK" };
  }
  if (ifr[2] === 1 || m.wd === 1 || w.wd === 1) {
    return { ok: false, score: 12, flags: 64, hard: true, reason: "WEBDRIVER_ACTIVE" };
  }
  if (ifr[4] !== 0 || ifr[5] !== 0) {
    return { ok: false, score: 12, flags: 512, hard: true, reason: "NAVIGATOR_PROTO_SPOOF" };
  }
  if (m.au === 1) {
    return { ok: false, score: 12, flags: 256, hard: true, reason: "AUTOMATION_GLOBAL_PRESENT" };
  }
  const cp = Array.isArray(m.cp) ? m.cp : [];
  if (cp[0] === 1 || ((!isMobileIab && !isIos) && cp[1] === 1) || w.cdp === 1) {
    return { ok: false, score: 14, flags: 128, hard: true, reason: `CDP_ACTIVE(m=${cp[0]},t=${cp[1]},w=${w.cdp})` };
  }
  if (!w.ua || w.sd !== 1 || !isWorkerUaCoherent(ua, w.ua, isMobileIab)) {
    return { ok: false, score: 14, flags: 2048, hard: true, reason: "WORKER_INTEGRITY_FAILED" };
  }
  const pl = String(m.pl || "");
  if (w.pl && (!pl || w.pl !== pl)) {
    return { ok: false, score: 14, flags: 2048, hard: true, reason: "WORKER_PLATFORM_MISMATCH" };
  }

  // 3) Viewport Geometry (100% Server-Side, mobile/fullscreen/Firefox/Wayland-safe)
  const gm = Array.isArray(m.gm) ? m.gm : [];
  if (strictFields && (gm.length < 10 || gm.slice(0, 10).some((v) => typeof v !== "number" || !Number.isFinite(v)))) {
    return { ok: false, score: 10, flags: 4096, hard: true, reason: "VIEWPORT_GEOMETRY_MISSING" };
  }
  if (gm.length >= 10) {
    const [ow, oh, iw, ih, sw, sh, , , mtp, fs] = gm.map(Number);
    const mobileGeom = isMobile || mtp > 1;
    if (!mobileGeom && !fs && sw >= 600 && sh >= 400) {
      // Multi-monitor, fractional-DPI (125%/150%), zoomed-out desktop pages (Chrome min 25% zoom
      // scales CSS innerWidth/Height up to 4x outerWidth/Height), and Chromium Linux Wayland /
      // unfocused tabs (where outerWidth/outerHeight can legitimately report 0 while innerWidth/Height
      // are valid) are legitimate. Guard impossibleInner with positive outer bounds so ow===0 never FPs.
      const neg = ow < 0 || oh < 0 || iw < 0 || ih < 0;
      const zeroInner = iw === 0 || ih === 0;
      const impossibleInner = (ow > 0 && iw > ow * 4 + 64) || (oh > 0 && ih > oh * 4 + 64);
      const extremeOuter = ow > sw * 3 + 128 || oh > sh * 3 + 128;
      if (!isFirefox && (neg || zeroInner || impossibleInner || extremeOuter || (sw === iw && sh === ih && oh > ih))) {
        const geomVerdict = {
          ok: false,
          score: 10,
          flags: 4096,
          hard: neg || impossibleInner || (zeroInner && profile.level === "fortress"),
          reason: "VIEWPORT_GEOMETRY_ANOMALY",
        };
        if (geomVerdict.hard) return geomVerdict;
        deferSoft(geomVerdict);
      }
      if (ow > 0 && ow === iw && oh === ih) {
        return { ok: false, score: 10, flags: 4096, hard: true, reason: "VIEWPORT_HEADLESS_ZERO_CHROME" };
      }
    }
  }

  // 4) SVG Bezier Arc-Length Witness (mandatory)
  const svNum = Number(m.sv);
  if (!Number.isFinite(svNum) || Math.abs(svNum - ticket.expectedSvgLen) > 2.5) {
    return { ok: false, score: 12, flags: 32, hard: true, reason: `SVG_WITNESS_MISMATCH(got=${m.sv},exp=${ticket.expectedSvgLen})` };
  }

  // 5) Hardware Witnesses (Canvas2D, WebGL Clear, Audio, DOMRect — iOS Private Browsing & privacy-farbling tolerant)
  let wOk = 0;
  let nonGlOk = 0;
  const c2 = Array.isArray(m.c2) ? m.c2 : [];
  if (c2.length >= 3) {
    const [ch, md, ba] = c2;
    const mdNum = Number(md);
    if (typeof ch === "string" && ch) {
      if (!safeEqualHexStr(ch, expectedC2d(ticket.challenge))) {
        return { ok: false, score: 12, flags: 1, hard: true, reason: "WITNESS_C2D_MISMATCH" };
      }
      wOk++;
      nonGlOk++;
    } else if (mdNum > 10 || Number(ba) !== 0) {
      return { ok: false, score: 8, flags: 1, hard: true, reason: "CANVAS2D_POISONED" };
    } else if (Number.isFinite(mdNum) && mdNum > 0 && mdNum <= 4 && Number(ba) === 0) {
      // Mild +/-1..4 LSB privacy farbling (Brave Shields / Safari Private) around exact challenge RGB
      wOk++;
      nonGlOk++;
    }
  }

  const gl = Array.isArray(m.gl) ? m.gl : [];
  const glClearH = gl[0];
  const glMd = Number(gl[1]);
  const wrStr = String(gl[2] || "");
  const glMs = typeof gl[4] === "number" ? gl[4] : Number.NaN;
  const glPx = gl[5];
  const glPx2 = gl[6];
  if (typeof glClearH === "string" && glClearH) {
    if (!safeEqualHexStr(glClearH, expectedGl(ticket.challenge))) {
      return { ok: false, score: 12, flags: 2, hard: true, reason: "WITNESS_GL_MISMATCH" };
    }
    wOk++;
  } else if (Number.isFinite(glMd) && glMd > 0 && glMd <= 4 && Array.isArray(glPx)) {
    wOk++;
  }

  const ad = Array.isArray(m.ad) ? m.ad : [];
  if (ad.length >= 3) {
    const [ah, nz, ma] = ad;
    if (typeof ah === "string" && ah) {
      if (!safeEqualHexStr(ah, expectedAud(ticket.challenge))) {
        return { ok: false, score: 12, flags: 4, hard: true, reason: "WITNESS_AUD_MISMATCH" };
      }
      wOk++;
      nonGlOk++;
    } else if (Number(nz) > 0 && Number(ma) > 1e-2) {
      return { ok: false, score: 8, flags: 4, hard: true, reason: "AUDIO_POISONED" };
    }
  }

  const dm = Array.isArray(m.dm) ? m.dm : [];
  if (dm.length >= 2) {
    const [dh, errD, errDim] = dm;
    if (typeof dh === "string" && dh) {
      if (!safeEqualHexStr(dh, expectedDom(ticket.challenge))) {
        return { ok: false, score: 12, flags: 8, hard: true, reason: "WITNESS_DOM_MISMATCH" };
      }
      wOk++;
      nonGlOk++;
    } else if (Number(errD) > 1.0) {
      // On iOS Safari / WebKit with viewport-fit=cover, position:fixed top/left can shift by
      // safe-area/toolbar insets during initial layout while width/height stay exact (errDim <= 0.01).
      // Real DOMRect noise poisoners perturb box dimensions too, so only tolerate exact-dimension
      // position shifts on iOS (or legacy 2-element payloads when another hardware witness passed).
      const hasExactDim = dm.length >= 3 && Number.isFinite(Number(errDim)) && Number(errDim) <= 0.01;
      const iosSafePosShift = isIos && (hasExactDim || (dm.length === 2 && wOk >= 1));
      if (!iosSafePosShift) {
        return { ok: false, score: 8, flags: 8, hard: true, reason: "DOMRECT_POISONED" };
      }
    }
  }

  if (wOk < 1) {
    const anyWitnessRan =
      (c2.length >= 2 && Number(c2[1]) >= 0) ||
      (gl.length >= 2 && Number(gl[1]) >= 0) ||
      (ad.length >= 2 && Number(ad[1]) > 0);
    const witVerdict = { ok: false, score: 12, flags: 15, hard: !anyWitnessRan, reason: "WITNESS_INSUFFICIENT" };
    if (witVerdict.hard) return witVerdict;
    deferSoft(witVerdict);
  }

  // OS Core Fonts (Win / MacIntel non-touch)
  const fn = Array.isArray(m.fn) ? m.fn : [];
  if (fn.length >= 3) {
    const [baseW, sansW, mt] = fn.map(Number);
    const isWinPl = pl.startsWith("Win");
    const isMacPl = pl === "MacIntel" && !isMobile;
    if ((isWinPl || isMacPl) && baseW > 0 && sansW > 0 && sansW !== baseW && mt === 0) {
      return { ok: false, score: 8, flags: 16, hard: true, reason: "OS_FONTS_MISSING" };
    }
  }

  // 6) OS-vs-Platform & OS-vs-GPU Coherence
  const uaWin = /Windows NT/i.test(ua);
  const uaMac = /Macintosh|Mac OS X/i.test(ua) && !/iPhone|iPad/i.test(ua);
  const uaLinux = /Linux/i.test(ua) && !/Android/i.test(ua);
  const effPl = pl || String(w.pl || "");
  if (strictFields && (uaWin || uaMac || uaLinux) && !effPl) {
    return { ok: false, score: 12, flags: 512, hard: true, reason: "OS_PLATFORM_MISSING" };
  }
  if (
    (uaLinux && (effPl.startsWith("Win") || effPl === "MacIntel")) ||
    (uaWin && (effPl.startsWith("Linux") || effPl === "MacIntel")) ||
    (uaMac && (effPl.startsWith("Win") || effPl.startsWith("Linux")))
  ) {
    return { ok: false, score: 12, flags: 512, hard: true, reason: "OS_PLATFORM_LIE" };
  }
  if (
    (uaWin && /Intel Iris OpenGL Engine|Apple GPU|Apple M\d/i.test(wrStr)) ||
    ((uaLinux || uaMac) && /Direct3D11|D3D11|Direct3D9/i.test(wrStr))
  ) {
    return { ok: false, score: 12, flags: 512, hard: true, reason: "GPU_OS_LIE" };
  }

  // 7) Dual-Coord 512x512 WebGL Shader Witness + Software GPU + Worker CPU Contention Physics
  const wp = Number(w.wp) || 0;
  const wl = Number(w.wl) || 0;
  const cpuRatio = wp > 0 && wl > 0 ? wl / wp : 1;
  const workerGpuMs = typeof w.wg === "number" ? w.wg : Number.NaN;
  // Genuine WebGL context unavailability (GPU process restart, tab context cap, or WebGL disabled by user)
  // requires zero main-thread AND zero Worker WebGL/GPU evidence (positive w.wg contradicts unavailability):
  // allow only if >=2 independent non-WebGL hardware witnesses plus SVG Bezier, Worker, & realm checks passed.
  const webglUnavailable =
    !glClearH &&
    (!Number.isFinite(glMd) || glMd < 0) &&
    !wrStr &&
    !String(w.wr || "") &&
    (!Number.isFinite(glMs) || glMs < 0) &&
    (!Number.isFinite(workerGpuMs) || workerGpuMs <= 0) &&
    glPx === null &&
    glPx2 === null;
  if (!(webglUnavailable && profile.level !== "fortress" && nonGlOk >= 2)) {
    const gpuCheck = verifyWebglGpuCoherence({
      wr: wrStr,
      workerWr: String(w.wr || ""),
      glMs,
      workerGpuMs,
      cpuRatio,
      glPx,
      glPx2,
      expectedPx: ticket.expectedGlPx,
      expectedPx2: ticket.expectedGlPx2,
      blockSoftwareWebgl: profile.blockSoftwareWebgl,
      strictWindowsBasicDriver: profile.level === "fortress",
      requireShaderWitness: true,
      requireGpuTiming: profile.requireGpuTiming,
      gpuTimingMaxMs: profile.gpuTimingMaxMs,
      gpuCpuContentionRatio: profile.gpuCpuContentionRatio,
      maxTimingSkewMs:
        profile.level === "fortress"
          ? Math.min(profile.maxWorkerDriftMs, 140)
          : profile.level === "strict" || profile.level === "hardened"
            ? Math.min(profile.maxWorkerDriftMs, 250)
            : profile.maxWorkerDriftMs,
      isMobile,
    });
    if (!gpuCheck.ok) {
      const gpuVerdict = {
        ok: false,
        score: 14,
        flags: 32768,
        hard: profile.level === "fortress" || !webglUnavailable,
        reason: `${gpuCheck.reason}(wr=${wrStr.slice(0, 28)},wwr=${String(w.wr || "").slice(0, 20)},ms=${glMs},wms=${w.wg},rat=${cpuRatio.toFixed(2)})`,
      };
      if (gpuVerdict.hard) return gpuVerdict;
      deferSoft(gpuVerdict);
    }
  }

  // 8) Organic Human Kinematics (soft strike on short linear mouse flicks so real vsync monitors never IP-ban!)
  if (profile.requireHumanKinematics) {
    const kinCheck = verifyHumanKinematics(k, {
      requireCoalescedPointer: profile.requireCoalescedPointer,
      isChromiumDesktop: isChromium && !isMobile,
    });
    if (!kinCheck.ok) {
      const kinVerdict = {
        ok: false,
        score: 8,
        flags: 65536,
        hard: Boolean(kinCheck.hard),
        reason: kinCheck.reason,
      };
      if (kinVerdict.hard) return kinVerdict;
      deferSoft(kinVerdict);
    }
  }

  if (softFailure) return softFailure;
  return { ok: true, score: 0, flags: 0, hard: false, reason: "OK" };
}

module.exports = {
  SOFTWARE_WEBGL_RE,
  HEADLESS_SW_WEBGL_RE,
  WINDOWS_BASIC_SW_RE,
  MOBILE_IAB_RE,
  SOCIAL_PREVIEW_CRAWLER_RE,
  SEARCH_INDEX_CRAWLER_RE,
  isWorkerUaCoherent,
  HARDNESS_PROFILES,
  VALID_HARDNESS_LEVELS,
  normalizeHardnessLevel,
  parseScheduleMs,
  resolveHardnessProfile,
  parseHardnessOverridesFromEnv,
  computeExpectedShaderPx,
  computeExpectedBezierLen,
  createPolymorphicTicketStore,
  xorEncodeBytes,
  xorEncodeJson,
  decryptTelemetryBlob,
  signCapabilityCookie,
  verifyCapabilityCookie,
  verifyHumanKinematics,
  verifyWebglGpuCoherence,
  evaluateBlindTelemetry,
};
