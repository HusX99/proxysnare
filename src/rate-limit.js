"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const net = require("node:net");
const path = require("node:path");

const DEFAULT_LOCKOUT_SCHEDULE_MS = Object.freeze([
  60_000,      // Tier 1: 1 min
  300_000,     // Tier 2: 5 min
  900_000,     // Tier 3: 15 min
  3_600_000,   // Tier 4: 1 hour
  7_200_000,   // Tier 5+: 2 hours
]);

/**
 * Parameterized hardness profiles so operators choose the exact security vs.
 * friction posture (every single field can also be overridden individually).
 */
const HARDNESS_PROFILES = Object.freeze({
  relaxed: Object.freeze({
    level: "relaxed",
    powBits: 12,
    powStepBits: 1,
    maxPowBits: 16,
    requireHumanKinematics: false,
    blockSoftwareWebgl: false,
    requireGpuTiming: false,
    gpuTimingMaxMs: 220,
    gpuCpuContentionRatio: 0.72,
    requireCoalescedPointer: false,
    maxAuditBurstMs: 4_000,
    maxWorkerDriftMs: 1_500,
    maxWorkerGapMs: 1_500,
    obfuscateStage1: true,
    serverSideJudgeOnly: true,
    windowMs: 10 * 60_000,
    banMemoryMs: 60 * 60_000,
    uaLockoutThreshold: 4,
    ipHardThreshold: 3,
    maxTrialsPerWindow: 16,
    subnetHardThreshold: 0,
    lockoutScheduleMs: Object.freeze([30_000, 120_000, 600_000]),
    penalizeBannedHits: false,
    banHitExtendMs: 0,
    tarpitMs: 0,
    abandonedScriptThreshold: 8,
  }),
  standard: Object.freeze({
    level: "standard",
    powBits: 14,
    powStepBits: 2,
    maxPowBits: 18,
    requireHumanKinematics: true,
    blockSoftwareWebgl: true,
    requireGpuTiming: false,
    gpuTimingMaxMs: 180,
    gpuCpuContentionRatio: 0.80,
    requireCoalescedPointer: false,
    maxAuditBurstMs: 2_000,
    maxWorkerDriftMs: 650,
    maxWorkerGapMs: 700,
    obfuscateStage1: true,
    serverSideJudgeOnly: true,
    windowMs: 30 * 60_000,
    banMemoryMs: 12 * 3_600_000,
    uaLockoutThreshold: 2,
    ipHardThreshold: 2,
    maxTrialsPerWindow: 10,
    subnetHardThreshold: 0,
    lockoutScheduleMs: Object.freeze([120_000, 900_000, 3_600_000, 21_600_000]),
    penalizeBannedHits: false,
    banHitExtendMs: 0,
    tarpitMs: 0,
    abandonedScriptThreshold: 5,
  }),
  strict: Object.freeze({
    level: "strict",
    powBits: 15,
    powStepBits: 2,
    maxPowBits: 20,
    requireHumanKinematics: true,
    blockSoftwareWebgl: true,
    requireGpuTiming: true,
    gpuTimingMaxMs: 150,
    gpuCpuContentionRatio: 0.84,
    requireCoalescedPointer: false,
    maxAuditBurstMs: 1_400,
    maxWorkerDriftMs: 500,
    maxWorkerGapMs: 600,
    obfuscateStage1: true,
    serverSideJudgeOnly: true,
    windowMs: 60 * 60_000,
    banMemoryMs: 48 * 3_600_000,
    uaLockoutThreshold: 2,
    ipHardThreshold: 1,
    maxTrialsPerWindow: 6,
    subnetHardThreshold: 4,
    lockoutScheduleMs: Object.freeze([600_000, 3_600_000, 21_600_000, 86_400_000]),
    penalizeBannedHits: true,
    banHitExtendMs: 60_000,
    tarpitMs: 0,
    abandonedScriptThreshold: 4,
  }),
  hardened: Object.freeze({
    level: "hardened",
    powBits: 16,
    powStepBits: 2,
    maxPowBits: 20,
    requireHumanKinematics: true,
    blockSoftwareWebgl: true,
    requireGpuTiming: true,
    gpuTimingMaxMs: 135,
    gpuCpuContentionRatio: 0.86,
    requireCoalescedPointer: false,
    maxAuditBurstMs: 1_100,
    maxWorkerDriftMs: 500,
    maxWorkerGapMs: 550,
    obfuscateStage1: true,
    serverSideJudgeOnly: true,
    windowMs: 4 * 3_600_000,
    banMemoryMs: 7 * 86_400_000,
    uaLockoutThreshold: 2,
    ipHardThreshold: 1,
    maxTrialsPerWindow: 4,
    subnetHardThreshold: 3,
    // 15m -> 2h -> 24h -> 7d (defeats sleep-and-retry AI probing loops)
    lockoutScheduleMs: Object.freeze([900_000, 7_200_000, 86_400_000, 604_800_000]),
    penalizeBannedHits: true,
    banHitExtendMs: 120_000,
    tarpitMs: 0,
    abandonedScriptThreshold: 3,
  }),
  fortress: Object.freeze({
    level: "fortress",
    powBits: 18,
    powStepBits: 2,
    maxPowBits: 22,
    requireHumanKinematics: true,
    blockSoftwareWebgl: true,
    requireGpuTiming: true,
    gpuTimingMaxMs: 95,
    gpuCpuContentionRatio: 0.89,
    requireCoalescedPointer: true,
    maxAuditBurstMs: 550,
    maxWorkerDriftMs: 140,
    maxWorkerGapMs: 160,
    obfuscateStage1: true,
    serverSideJudgeOnly: true,
    windowMs: 24 * 3_600_000,
    banMemoryMs: 30 * 86_400_000,
    uaLockoutThreshold: 1,
    ipHardThreshold: 1,
    maxTrialsPerWindow: 3,
    subnetHardThreshold: 2,
    // 1h -> 24h -> 7d -> 30d
    lockoutScheduleMs: Object.freeze([3_600_000, 86_400_000, 604_800_000, 2_592_000_000]),
    penalizeBannedHits: true,
    banHitExtendMs: 300_000,
    tarpitMs: 650,
    abandonedScriptThreshold: 2,
  }),
});

const VALID_HARDNESS_LEVELS = Object.freeze(Object.keys(HARDNESS_PROFILES));

function normalizeHardnessLevel(level, fallback = "standard") {
  const s = String(level || "").trim().toLowerCase();
  if (Object.prototype.hasOwnProperty.call(HARDNESS_PROFILES, s)) return s;
  return fallback;
}

function parseScheduleMs(raw) {
  if (Array.isArray(raw)) {
    const clean = raw
      .map((v) => Number(v))
      .filter((v) => Number.isFinite(v) && v >= 1_000)
      .map((v) => Math.floor(v));
    return clean.length > 0 ? Object.freeze(clean) : null;
  }
  if (typeof raw === "string" && raw.trim()) {
    const parts = raw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
      .map((tok) => {
        const m = tok.match(/^(\d+(?:\.\d+)?)(ms|s|m|h|d)?$/i);
        if (!m) return NaN;
        const n = Number(m[1]);
        const u = (m[2] || "ms").toLowerCase();
        if (u === "d") return n * 86_400_000;
        if (u === "h") return n * 3_600_000;
        if (u === "m") return n * 60_000;
        if (u === "s") return n * 1_000;
        return n;
      })
      .filter((v) => Number.isFinite(v) && v >= 1_000)
      .map((v) => Math.floor(v));
    return parts.length > 0 ? Object.freeze(parts) : null;
  }
  return null;
}

function resolveHardnessProfile(level = "standard", overrides = {}) {
  const base = HARDNESS_PROFILES[normalizeHardnessLevel(level, "standard")];
  const ov = overrides && typeof overrides === "object" ? overrides : {};
  const merged = { ...base };

  const boolKeys = [
    "requireHumanKinematics",
    "blockSoftwareWebgl",
    "requireGpuTiming",
    "requireCoalescedPointer",
    "obfuscateStage1",
    "serverSideJudgeOnly",
    "penalizeBannedHits",
  ];
  for (const k of boolKeys) {
    if (typeof ov[k] === "boolean") merged[k] = ov[k];
  }

  const intSpecs = [
    ["powBits", 0, 24],
    ["powStepBits", 0, 8],
    ["maxPowBits", 0, 24],
    ["gpuTimingMaxMs", 10, 5_000],
    ["maxAuditBurstMs", 100, 30_000],
    ["maxWorkerDriftMs", 40, 10_000],
    ["maxWorkerGapMs", 40, 10_000],
    ["windowMs", 1_000, 365 * 86_400_000],
    ["banMemoryMs", 60_000, 365 * 86_400_000],
    ["uaLockoutThreshold", 1, 1_000],
    ["ipHardThreshold", 1, 1_000],
    ["maxTrialsPerWindow", 1, 10_000],
    ["subnetHardThreshold", 0, 1_000],
    ["banHitExtendMs", 0, 86_400_000],
    ["tarpitMs", 0, 10_000],
    ["abandonedScriptThreshold", 1, 1_000],
  ];
  for (const [k, lo, hi] of intSpecs) {
    if (ov[k] !== undefined && ov[k] !== null && Number.isFinite(Number(ov[k]))) {
      merged[k] = Math.max(lo, Math.min(hi, Math.floor(Number(ov[k]))));
    }
  }
  if (ov.gpuCpuContentionRatio !== undefined && Number.isFinite(Number(ov.gpuCpuContentionRatio))) {
    merged.gpuCpuContentionRatio = Math.max(0.1, Math.min(0.99, Number(ov.gpuCpuContentionRatio)));
  }
  const sched = parseScheduleMs(ov.lockoutScheduleMs);
  if (sched) merged.lockoutScheduleMs = sched;
  if (merged.maxPowBits < merged.powBits) merged.maxPowBits = merged.powBits;
  return Object.freeze(merged);
}

function parseIpv6Hextets(raw) {
  let s = String(raw || "").trim().toLowerCase().replace(/^\[|\]$/g, "").split("%")[0];
  if (!net.isIPv6(s)) return null;
  const v4Match = s.match(/^(.*:)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (v4Match && net.isIPv4(v4Match[2])) {
    const o = v4Match[2].split(".").map(Number);
    const h1 = ((o[0] << 8) | o[1]).toString(16);
    const h2 = ((o[2] << 8) | o[3]).toString(16);
    s = `${v4Match[1]}${h1}:${h2}`;
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":").map((x) => parseInt(x, 16)) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":").map((x) => parseInt(x, 16)) : [];
  if (halves.length === 1) return left.length === 8 ? left : null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array(missing).fill(0), ...right];
}

function formatCanonicalIpv6(hextets) {
  if (
    hextets[0] === 0 && hextets[1] === 0 && hextets[2] === 0 &&
    hextets[3] === 0 && hextets[4] === 0 && hextets[5] === 0xffff
  ) {
    return `${(hextets[6] >> 8) & 255}.${hextets[6] & 255}.${(hextets[7] >> 8) & 255}.${hextets[7] & 255}`;
  }
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (hextets[i] === 0) {
      if (curStart === -1) curStart = i;
      curLen += 1;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) return hextets.map((h) => h.toString(16)).join(":");
  const pre = hextets.slice(0, bestStart).map((h) => h.toString(16)).join(":");
  const post = hextets.slice(bestStart + bestLen).map((h) => h.toString(16)).join(":");
  return `${pre}::${post}`;
}

function parseAddressKeys(ip) {
  const raw = String(ip || "127.0.0.1").trim().toLowerCase().replace(/^\[|\]$/g, "").split("%")[0];
  if (!raw) return { normIp: "127.0.0.1", subnet: "" };
  if (net.isIPv4(raw)) {
    const o = raw.split(".").map(Number);
    const isLocal =
      o[0] === 0 ||
      o[0] === 10 ||
      o[0] === 127 ||
      (o[0] === 169 && o[1] === 254) ||
      (o[0] === 172 && o[1] >= 16 && o[1] <= 31) ||
      (o[0] === 192 && o[1] === 168);
    return { normIp: raw, subnet: isLocal ? "" : `${o[0]}.${o[1]}.${o[2]}.0/24` };
  }
  const hextets = parseIpv6Hextets(raw);
  if (hextets) {
    const canonical = formatCanonicalIpv6(hextets);
    if (net.isIPv4(canonical)) return parseAddressKeys(canonical);
    const isZeroOrLoopback =
      hextets[0] === 0 && hextets[1] === 0 && hextets[2] === 0 &&
      hextets[3] === 0 && hextets[4] === 0 && hextets[5] === 0 &&
      hextets[6] === 0 && (hextets[7] === 0 || hextets[7] === 1);
    const isUlaOrLinkLocal = (hextets[0] & 0xfe00) === 0xfc00 || (hextets[0] & 0xffc0) === 0xfe80;
    const subnet = isZeroOrLoopback || isUlaOrLinkLocal
      ? ""
      : `${hextets[0].toString(16)}:${hextets[1].toString(16)}:${hextets[2].toString(16)}::/48`;
    return { normIp: canonical, subnet };
  }
  return { normIp: raw.startsWith("::ffff:") ? raw.slice(7) : raw, subnet: "" };
}

function normalizeIpKey(ip) {
  return parseAddressKeys(ip).normIp;
}

function extractSubnetKey(ip) {
  return parseAddressKeys(ip).subnet;
}

function normalizePersistedSubnetKey(rawKey) {
  const k = String(rawKey || "").trim().toLowerCase();
  if (!k) return "";
  if (k.endsWith("/24")) {
    const addr = k.slice(0, -3);
    return net.isIPv4(addr) ? extractSubnetKey(addr) : "";
  }
  if (k.endsWith("/48")) {
    const addr = k.slice(0, -3);
    const h = parseIpv6Hextets(addr);
    if (!h) return "";
    const sub = extractSubnetKey(addr);
    return sub.endsWith("/48") ? sub : "";
  }
  return "";
}

function hashUaKey(ua) {
  return crypto.createHash("sha256").update(String(ua || ""), "utf8").digest("hex").slice(0, 24);
}

function posInt(val, fallback, min = 1, max = Number.MAX_SAFE_INTEGER) {
  if (val === undefined || val === null) return fallback;
  const n = Number(val);
  if (!Number.isFinite(n) || n < min) return fallback;
  return Math.min(max, Math.floor(n));
}

function computeDynamicPowBits(baseBits, strikes = 0, { stepBits = 2, maxBits = 20 } = {}) {
  // Support both positional (baseBits, strikes, opts) and object ({ baseBits, strikes, stepBits, maxBits }) calls
  if (baseBits && typeof baseBits === "object") {
    const o = baseBits;
    return computeDynamicPowBits(o.baseBits, o.strikes || 0, { stepBits: o.stepBits, maxBits: o.maxBits });
  }
  const base = posInt(baseBits, 0, 0, 24);
  if (base <= 0) return 0;
  const s = Math.max(0, Math.floor(Number(strikes) || 0));
  const step = Math.max(0, Math.floor(Number(stepBits) || 0));
  const cap = Math.max(base, Math.min(24, Math.floor(Number(maxBits) || 20)));
  return Math.min(cap, base + s * step);
}

/**
 * Zero-dependency progressive multi-trial rate limiter & persistent quarantine engine.
 *
 * Defends against iterative bypass/probing loops by combining:
 *   1. Scoped `(ip, uaHash)` strike tracking (prevents NAT collateral on first offense),
 *   2. Parameterized hardness profiles (`relaxed` -> `fortress`) + per-field overrides,
 *   3. Cross-UA IP-wide escalation with long repeat-offender memory (`15m -> 2h -> 24h -> 7d`),
 *   4. Optional `/24` (IPv4) and `/48` (IPv6) subnet quarantine on distributed hard failures,
 *   5. Anti-hammering ban extension when a quarantined IP keeps probing while banned,
 *   6. Atomic disk persistence (`persistPath` / `banStorePath`, mode `0600`) across restarts,
 *   7. Dynamic PoW difficulty escalation & bounded O(1)-pruned LRU maps.
 */
function createTrialRateLimiter(options = {}) {
  const hp = options.hardness ? resolveHardnessProfile(options.hardness) : null;

  const windowMs = posInt(options.windowMs, hp ? hp.windowMs : 10 * 60_000, 1_000);
  const banMemoryMs = posInt(options.banMemoryMs, hp ? hp.banMemoryMs : Math.max(windowMs, 24 * 3_600_000), windowMs);
  const uaLockoutThreshold = posInt(options.uaLockoutThreshold, hp ? hp.uaLockoutThreshold : 2, 1, 1_000);
  const ipHardThreshold = posInt(options.ipHardThreshold, hp ? hp.ipHardThreshold : 4, 1, 1_000);
  const maxTrialsPerWindow = posInt(options.maxTrialsPerWindow, hp ? hp.maxTrialsPerWindow : 12, 1, 10_000);
  const subnetHardThreshold = posInt(options.subnetHardThreshold, hp ? hp.subnetHardThreshold : 0, 0, 1_000);
  const penalizeBannedHits =
    typeof options.penalizeBannedHits === "boolean"
      ? options.penalizeBannedHits
      : Boolean(hp && hp.penalizeBannedHits);
  const banHitExtendMs = posInt(options.banHitExtendMs, hp ? hp.banHitExtendMs : 0, 0, 86_400_000);
  const tarpitMs = posInt(options.tarpitMs, hp ? hp.tarpitMs : 0, 0, 10_000);
  const maxEntries = posInt(options.maxEntries, 20_000, 64, 500_000);
  const powStepBits = posInt(options.powStepBits, hp ? hp.powStepBits : 2, 0, 8);
  const maxPowBits = posInt(options.maxPowBits, hp ? hp.maxPowBits : 20, 0, 24);
  const onLockout = typeof options.onLockout === "function" ? options.onLockout : null;
  const persistPath =
    typeof options.persistPath === "string" && options.persistPath.trim()
      ? options.persistPath.trim()
      : typeof options.banStorePath === "string" && options.banStorePath.trim()
        ? options.banStorePath.trim()
        : "";
  const persistDebounceMs = posInt(options.persistDebounceMs, 500, 25, 30_000);

  let schedule = hp ? hp.lockoutScheduleMs : DEFAULT_LOCKOUT_SCHEDULE_MS;
  const parsedSched = parseScheduleMs(options.lockoutScheduleMs);
  if (parsedSched) {
    schedule = parsedSched;
  } else if (Number.isFinite(Number(options.baseLockoutMs)) && Number(options.baseLockoutMs) >= 1_000) {
    const b = Math.floor(Number(options.baseLockoutMs));
    const maxL = posInt(options.maxLockoutMs, Math.max(b * 8, 7_200_000), b);
    schedule = Object.freeze([b, Math.min(maxL, b * 2), Math.min(maxL, b * 4), maxL]);
  }

  // Insertion-ordered Maps for O(1) expired head pruning
  const uaState = new Map();      // key: `${ip}|${uaHash}` -> { strikes, trials, tier, exp }
  const uaBans = new Map();       // key: `${ip}|${uaHash}` -> { exp, tier, reason }
  const ipState = new Map();      // key: ip -> { hardStrikes, trials, tier, exp }
  const ipBans = new Map();       // key: ip -> { exp, tier, reason, hits }
  const subnetOffenders = new Map(); // key: subnet -> { ips: Set<string>, tier, exp }
  const subnetBans = new Map();   // key: subnet -> { exp, tier, reason }

  let totalFailures = 0;
  let totalProbes = 0;
  let totalLockouts = 0;
  let persistTimer = null;
  let dirty = false;
  let persistRetryMs = 0;
  let lastReclaimAt = 0;
  const MAX_PERSIST_BYTES = 16 * 1024 * 1024;
  const MAX_SUBNET_IPS = 4_096;

  function serializeState(now = Date.now()) {
    const outIpBans = [];
    for (const [k, v] of ipBans) if (v && v.exp > now) outIpBans.push([k, v]);
    const outIpState = [];
    for (const [k, v] of ipState) if (v && v.exp > now && (v.tier > 0 || v.hardStrikes > 0)) outIpState.push([k, v]);
    const outSubBans = [];
    for (const [k, v] of subnetBans) if (v && v.exp > now) outSubBans.push([k, v]);
    const outSubOff = [];
    for (const [k, v] of subnetOffenders) {
      if (v && v.exp > now && v.ips && v.ips.size > 0) {
        outSubOff.push([k, { ips: Array.from(v.ips), tier: v.tier, exp: v.exp }]);
      }
    }
    return JSON.stringify({
      v: 2,
      savedAt: now,
      ipBans: outIpBans,
      ipState: outIpState,
      subnetBans: outSubBans,
      subnetOffenders: outSubOff,
    });
  }

  function schedulePersistRetry() {
    if (!persistPath || !dirty || persistTimer) return;
    persistRetryMs = persistRetryMs ? Math.min(60_000, persistRetryMs * 2) : Math.max(250, persistDebounceMs);
    persistTimer = setTimeout(() => {
      persistTimer = null;
      flush();
    }, persistRetryMs);
    if (typeof persistTimer.unref === "function") persistTimer.unref();
  }

  function flush(now = Date.now()) {
    if (persistTimer) {
      clearTimeout(persistTimer);
      persistTimer = null;
    }
    if (!persistPath || !dirty) return false;
    let tmp = "";
    try {
      try {
        if (fs.lstatSync(persistPath).isSymbolicLink()) return false;
      } catch (e) {
        if (e && e.code !== "ENOENT") throw e;
      }
      const payload = serializeState(now);
      if (Buffer.byteLength(payload, "utf8") > MAX_PERSIST_BYTES) return false;
      const dir = path.dirname(persistPath);
      if (dir && !fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      tmp = `${persistPath}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`;
      fs.writeFileSync(tmp, payload, { encoding: "utf8", mode: 0o600, flag: "wx" });
      fs.renameSync(tmp, persistPath);
      tmp = "";
      dirty = false;
      persistRetryMs = 0;
      return true;
    } catch {
      if (tmp) {
        try { fs.unlinkSync(tmp); } catch {}
      }
      schedulePersistRetry();
      return false;
    }
  }

  function schedulePersist() {
    if (!persistPath) return;
    dirty = true;
    if (persistTimer) return;
    persistTimer = setTimeout(() => {
      persistTimer = null;
      flush();
    }, persistDebounceMs);
    if (typeof persistTimer.unref === "function") persistTimer.unref();
  }

  // Hydrate persisted bans & strike tiers on boot (survives restarts!)
  if (persistPath) {
    let fd = -1;
    try {
      const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
      fd = fs.openSync(persistPath, openFlags);
      const st = fs.fstatSync(fd);
      if (st.isFile() && st.size <= MAX_PERSIST_BYTES) {
        const raw = fs.readFileSync(fd, "utf8");
        const parsed = JSON.parse(raw);
        const now = Date.now();
        if (parsed && typeof parsed === "object") {
          if (Array.isArray(parsed.ipBans)) {
            for (const item of parsed.ipBans) {
              if (
                Array.isArray(item) &&
                typeof item[0] === "string" &&
                item[0].trim() &&
                item[1] &&
                typeof item[1].exp === "number" &&
                Number.isFinite(item[1].exp) &&
                item[1].exp > now
              ) {
                const nk = normalizeIpKey(item[0]);
                if (!net.isIP(nk) || (!ipBans.has(nk) && ipBans.size >= maxEntries)) continue;
                const exp = item[1].exp;
                const prev = ipBans.get(nk);
                if (!prev || exp > prev.exp) {
                  ipBans.set(nk, {
                    exp,
                    tier: Math.max(prev ? prev.tier : 1, posInt(item[1].tier, 1, 1, 100)),
                    reason: String(item[1].reason || "IP_TRIAL_LOCKOUT").slice(0, 120),
                    hits: posInt(item[1].hits, 0, 0, 1_000_000),
                  });
                }
              }
            }
          }
          if (Array.isArray(parsed.ipState)) {
            for (const item of parsed.ipState) {
              if (
                Array.isArray(item) &&
                typeof item[0] === "string" &&
                item[0].trim() &&
                item[1] &&
                typeof item[1].exp === "number" &&
                Number.isFinite(item[1].exp) &&
                item[1].exp > now
              ) {
                const nk = normalizeIpKey(item[0]);
                if (!net.isIP(nk) || (!ipState.has(nk) && ipState.size >= maxEntries)) continue;
                const exp = item[1].exp;
                const trialExp =
                  typeof item[1].trialExp === "number" && Number.isFinite(item[1].trialExp)
                    ? item[1].trialExp
                    : Math.min(exp, now + windowMs);
                const prev = ipState.get(nk);
                ipState.set(nk, {
                  hardStrikes: Math.max(prev ? prev.hardStrikes : 0, posInt(item[1].hardStrikes, 0, 0, 10_000)),
                  trials: Math.max(prev ? prev.trials : 0, posInt(item[1].trials, 0, 0, 100_000)),
                  tier: Math.max(prev ? prev.tier : 0, posInt(item[1].tier, 0, 0, 100)),
                  exp: Math.max(prev ? prev.exp : 0, exp),
                  trialExp: Math.max(prev ? prev.trialExp : 0, trialExp),
                });
              }
            }
          }
          if (Array.isArray(parsed.subnetBans)) {
            for (const item of parsed.subnetBans) {
              if (
                Array.isArray(item) &&
                typeof item[0] === "string" &&
                item[1] &&
                typeof item[1].exp === "number" &&
                Number.isFinite(item[1].exp) &&
                item[1].exp > now
              ) {
                const sk = normalizePersistedSubnetKey(item[0]);
                if (!sk || (!subnetBans.has(sk) && subnetBans.size >= maxEntries)) continue;
                const exp = item[1].exp;
                const prev = subnetBans.get(sk);
                if (!prev || exp > prev.exp) {
                  subnetBans.set(sk, {
                    exp,
                    tier: Math.max(prev ? prev.tier : 1, posInt(item[1].tier, 1, 1, 100)),
                    reason: String(item[1].reason || "SUBNET_QUARANTINE").slice(0, 120),
                  });
                }
              }
            }
          }
          if (Array.isArray(parsed.subnetOffenders)) {
            for (const item of parsed.subnetOffenders) {
              if (
                Array.isArray(item) &&
                typeof item[0] === "string" &&
                item[1] &&
                typeof item[1].exp === "number" &&
                Number.isFinite(item[1].exp) &&
                item[1].exp > now &&
                Array.isArray(item[1].ips)
              ) {
                const sk = normalizePersistedSubnetKey(item[0]);
                if (!sk || (!subnetOffenders.has(sk) && subnetOffenders.size >= maxEntries)) continue;
                const prev = subnetOffenders.get(sk);
                const ips = prev ? new Set(prev.ips) : new Set();
                for (const rawIp of item[1].ips) {
                  if (ips.size >= MAX_SUBNET_IPS) break;
                  if (typeof rawIp === "string" && rawIp.trim()) {
                    const nip = normalizeIpKey(rawIp);
                    if (net.isIP(nip)) ips.add(nip);
                  }
                }
                subnetOffenders.set(sk, {
                  ips,
                  tier: Math.max(prev ? prev.tier : 0, posInt(item[1].tier, 0, 0, 100)),
                  exp: Math.max(prev ? prev.exp : 0, item[1].exp),
                });
              }
            }
          }
        }
      }
    } catch {}
    finally {
      if (fd >= 0) {
        try { fs.closeSync(fd); } catch {}
      }
    }
  }

  function reclaimExpired(map, now) {
    for (const [k, v] of map) {
      if (!v || v.exp <= now) map.delete(k);
    }
  }

  function ensureBanCapacity(map, key, now) {
    if (map.has(key) || map.size < maxEntries) return true;
    reclaimExpired(map, now);
    if (map.size < maxEntries) return true;
    let soonestKey = null;
    let soonestExp = Infinity;
    for (const [k, v] of map) {
      if (v && v.exp < soonestExp) {
        soonestExp = v.exp;
        soonestKey = k;
      }
    }
    if (soonestKey !== null) map.delete(soonestKey);
    return true;
  }

  function pruneMap(map, now) {
    if (map.size < maxEntries) return;
    reclaimExpired(map, now);
    if (map.size >= maxEntries) {
      const drop = map.size - Math.floor(maxEntries * 0.85);
      let n = 0;
      for (const k of map.keys()) {
        map.delete(k);
        if (++n >= drop) break;
      }
    }
  }

  function lockoutDurationForTier(tier) {
    const idx = Math.max(0, Math.min(schedule.length - 1, tier - 1));
    return schedule[idx];
  }

  function keysFor(ip, userAgent) {
    const { normIp, subnet } = parseAddressKeys(ip);
    const uaHash = hashUaKey(userAgent);
    return { normIp, uaHash, uaKey: `${normIp}|${uaHash}`, subnet };
  }

  function check({ ip = "127.0.0.1", userAgent = "", now = Date.now(), recordHit = false } = {}) {
    const { normIp, uaKey, subnet } = keysFor(ip, userAgent);
    const ipBan = ipBans.get(normIp);
    if (ipBan) {
      if (ipBan.exp > now) {
        let extendedByMs = 0;
        if (recordHit && penalizeBannedHits && banHitExtendMs > 0) {
          ipBan.hits = (ipBan.hits || 0) + 1;
          const capExp = now + schedule[schedule.length - 1];
          const prevExp = ipBan.exp;
          ipBan.exp = Math.max(prevExp, Math.min(capExp, prevExp + banHitExtendMs));
          extendedByMs = Math.max(0, ipBan.exp - prevExp);
          if (extendedByMs > 0) schedulePersist();
        }
        return {
          allowed: false,
          blocked: true,
          scope: "ip",
          retryAfterMs: ipBan.exp - now,
          extendedByMs,
          tier: ipBan.tier,
          reason: ipBan.reason || "IP_TRIAL_LOCKOUT",
          uaStrikes: 0,
          ipStrikes: (ipState.get(normIp)?.trials || 0),
          extraPowBits: 0,
          tarpitMs,
        };
      }
      ipBans.delete(normIp);
      schedulePersist();
    }

    if (subnet) {
      const sBan = subnetBans.get(subnet);
      if (sBan) {
        if (sBan.exp > now) {
          return {
            allowed: false,
            blocked: true,
            scope: "subnet",
            retryAfterMs: sBan.exp - now,
            tier: sBan.tier,
            reason: sBan.reason || "SUBNET_QUARANTINE",
            uaStrikes: 0,
            ipStrikes: (ipState.get(normIp)?.trials || 0),
            extraPowBits: 0,
            tarpitMs,
          };
        }
        subnetBans.delete(subnet);
        schedulePersist();
      }
    }

    const uaBan = uaBans.get(uaKey);
    if (uaBan) {
      if (uaBan.exp > now) {
        return {
          allowed: false,
          blocked: true,
          scope: "ua",
          retryAfterMs: uaBan.exp - now,
          tier: uaBan.tier,
          reason: uaBan.reason || "UA_TRIAL_LOCKOUT",
          uaStrikes: (uaState.get(uaKey)?.strikes || 0),
          ipStrikes: (ipState.get(normIp)?.trials || 0),
          extraPowBits: 0,
          tarpitMs,
        };
      }
      uaBans.delete(uaKey);
    }

    const uRec = uaState.get(uaKey);
    const uaTrialAlive = Boolean(uRec && (uRec.trialExp ?? uRec.exp) > now);
    const uaStrikes = uaTrialAlive ? uRec.strikes : 0;
    const uaTier = uRec && uRec.exp > now ? uRec.tier : 0;
    const iRec = ipState.get(normIp);
    const ipTrialAlive = Boolean(iRec && (iRec.trialExp ?? iRec.exp) > now);
    const ipTrials = ipTrialAlive ? iRec.trials : 0;
    const ipTier = iRec && iRec.exp > now ? iRec.tier : 0;
    const effLevel = Math.max(uaStrikes, uaTier, ipTier);
    const extraPowBits =
      effLevel > 0
        ? effLevel * powStepBits
        : ipTrials >= 3
          ? powStepBits
          : 0;

    return {
      allowed: true,
      blocked: false,
      scope: "none",
      retryAfterMs: 0,
      tier: Math.max(uaTier, ipTier),
      reason: "",
      uaStrikes,
      ipStrikes: ipTrials,
      extraPowBits,
      tarpitMs: 0,
    };
  }

  function computePowBits(baseBits, { ip = "127.0.0.1", userAgent = "", now = Date.now() } = {}) {
    const base = posInt(baseBits, 0, 0, 24);
    if (base <= 0) return 0;
    const st = check({ ip, userAgent, now });
    return Math.min(Math.max(base, maxPowBits), base + st.extraPowBits);
  }

  function maybeReclaimBans(now) {
    if (now < lastReclaimAt || now - lastReclaimAt >= 1_000) {
      lastReclaimAt = now;
      reclaimExpired(uaBans, now);
      reclaimExpired(ipBans, now);
      reclaimExpired(subnetBans, now);
    }
  }

  function recordFailure({
    ip = "127.0.0.1",
    userAgent = "",
    weight,
    hard = false,
    reason = "TRIAL_FAILED",
    now = Date.now(),
  } = {}) {
    totalFailures += 1;
    const { normIp, uaHash, uaKey, subnet } = keysFor(ip, userAgent);
    pruneMap(uaState, now);
    pruneMap(ipState, now);
    pruneMap(subnetOffenders, now);
    maybeReclaimBans(now);

    const w = posInt(weight, hard ? 2 : 1, 1, 100);

    const prevU = uaState.get(uaKey);
    const activeUTier = Boolean(prevU && prevU.exp > now);
    const activeUTrial = Boolean(prevU && (prevU.trialExp ?? prevU.exp) > now);
    let nextUaStrikes = (activeUTrial ? prevU.strikes : 0) + w;
    let nextUaTrials = (activeUTrial ? prevU.trials : 0) + 1;
    let nextUaTier = activeUTier ? prevU.tier : 0;

    const prevI = ipState.get(normIp);
    const activeITier = Boolean(prevI && prevI.exp > now);
    const activeITrial = Boolean(prevI && (prevI.trialExp ?? prevI.exp) > now);
    let nextIpHard = (activeITrial ? prevI.hardStrikes : 0) + (hard ? 1 : 0);
    let nextIpTrials = (activeITrial ? prevI.trials : 0) + 1;
    let nextIpTier = activeITier ? prevI.tier : 0;

    let blocked = false;
    let scope = "none";
    let tier = 0;
    let lockoutMs = 0;
    const reportedUaStrikes = nextUaStrikes;
    const reportedIpTrials = nextIpTrials;

    // Repeat-offender escalation: once an IP has already been banned within `banMemoryMs`,
    // ANY subsequent hard failure escalates immediately to the next lockout tier.
    // Once a UA key has already been banned within its state TTL, ANY subsequent failure
    // escalates immediately to the next UA lockout tier.
    // Counters are cleared for the locked-out scope while `tier` is retained as long-term memory.
    if (nextIpHard >= ipHardThreshold || nextIpTrials >= maxTrialsPerWindow || (hard && nextIpTier > 0)) {
      nextIpTier += 1;
      lockoutMs = lockoutDurationForTier(nextIpTier);
      ensureBanCapacity(ipBans, normIp, now);
      ipBans.delete(normIp);
      ipBans.set(normIp, { exp: now + lockoutMs, tier: nextIpTier, reason, hits: 0 });
      blocked = true;
      scope = "ip";
      tier = nextIpTier;
      totalLockouts += 1;
      nextIpHard = 0;
      nextIpTrials = 0;
      nextUaStrikes = 0;
      nextUaTrials = 0;

      if (subnetHardThreshold > 0 && subnet && hard) {
        const prevS = subnetOffenders.get(subnet);
        const sRec = prevS && prevS.exp > now
          ? prevS
          : { ips: new Set(), tier: prevS && prevS.exp > now ? prevS.tier : 0, exp: now + windowMs };
        if (sRec.ips.size < MAX_SUBNET_IPS) sRec.ips.add(normIp);
        sRec.exp = now + Math.max(windowMs, lockoutMs * 2);
        subnetOffenders.delete(subnet);
        subnetOffenders.set(subnet, sRec);
        if (sRec.ips.size >= subnetHardThreshold) {
          sRec.tier = Math.min(100, sRec.tier + 1);
          const sLock = lockoutDurationForTier(sRec.tier);
          ensureBanCapacity(subnetBans, subnet, now);
          subnetBans.delete(subnet);
          subnetBans.set(subnet, { exp: now + sLock, tier: sRec.tier, reason: `SUBNET:${reason}` });
          scope = "subnet";
          tier = sRec.tier;
          lockoutMs = Math.max(lockoutMs, sLock);
        }
      }
      schedulePersist();
    } else if (nextUaStrikes >= uaLockoutThreshold || nextUaTier > 0) {
      nextUaTier += 1;
      lockoutMs = lockoutDurationForTier(nextUaTier);
      ensureBanCapacity(uaBans, uaKey, now);
      uaBans.delete(uaKey);
      uaBans.set(uaKey, { exp: now + lockoutMs, tier: nextUaTier, reason });
      blocked = true;
      scope = "ua";
      tier = nextUaTier;
      totalLockouts += 1;
      nextUaStrikes = 0;
      nextUaTrials = 0;
    }

    const stateTtl = Math.max(windowMs, lockoutMs * 2);
    const ipStateTtl = Math.max(stateTtl, nextIpTier > 0 ? banMemoryMs : windowMs);
    const trialExp = now + windowMs;
    uaState.delete(uaKey);
    uaState.set(uaKey, { strikes: nextUaStrikes, trials: nextUaTrials, tier: nextUaTier, exp: now + stateTtl, trialExp });
    ipState.delete(normIp);
    ipState.set(normIp, { hardStrikes: nextIpHard, trials: nextIpTrials, tier: nextIpTier, exp: now + ipStateTtl, trialExp });
    if (nextIpTier > 0 || hard) schedulePersist();

    if (blocked && onLockout) {
      try {
        onLockout({
          ip: normIp,
          uaHash,
          subnet,
          scope,
          tier,
          lockoutMs,
          reason,
          uaStrikes: reportedUaStrikes,
          ipStrikes: reportedIpTrials,
        });
      } catch {}
    }

    return {
      blocked,
      subnetBlocked: scope === "subnet",
      scope,
      tier,
      lockoutMs,
      retryAfterMs: lockoutMs,
      uaStrikes: reportedUaStrikes,
      ipStrikes: reportedIpTrials,
    };
  }

  function recordProbe({ ip = "127.0.0.1", userAgent = "", path: reqPath = "", reason = "PROBE_DETECTED", hard = false, now = Date.now() } = {}) {
    totalProbes += 1;
    return recordFailure({
      ip,
      userAgent,
      weight: hard ? 2 : 1,
      hard: Boolean(hard),
      reason: reqPath ? `${reason}:${String(reqPath).slice(0, 64)}` : reason,
      now,
    });
  }

  function recordSuccess({ ip = "127.0.0.1", userAgent = "", now = Date.now() } = {}) {
    const { uaKey } = keysFor(ip, userAgent);
    const activeBan = uaBans.get(uaKey);
    if (activeBan && activeBan.exp > now) return false;
    const prev = uaState.get(uaKey);
    if (prev && prev.strikes > 0) {
      uaState.delete(uaKey);
      uaState.set(uaKey, { ...prev, strikes: Math.max(0, prev.strikes - 1) });
    }
    return true;
  }

  function ban({ ip = "127.0.0.1", userAgent = "", subnet = "", ttlMs, reason = "MANUAL_BAN", now = Date.now() } = {}) {
    const dur = posInt(ttlMs, lockoutDurationForTier(2), 1_000);
    if (subnet) {
      const sk = normalizePersistedSubnetKey(subnet);
      if (!sk) return { ok: false, scope: "subnet", exp: now };
      ensureBanCapacity(subnetBans, sk, now);
      subnetBans.delete(sk);
      subnetBans.set(sk, { exp: now + dur, tier: 1, reason });
      totalLockouts += 1;
      schedulePersist();
      return { ok: true, scope: "subnet", exp: now + dur };
    }
    const { normIp, uaKey } = keysFor(ip, userAgent);
    if (userAgent) {
      ensureBanCapacity(uaBans, uaKey, now);
      uaBans.delete(uaKey);
      uaBans.set(uaKey, { exp: now + dur, tier: 1, reason });
    } else {
      ensureBanCapacity(ipBans, normIp, now);
      ipBans.delete(normIp);
      ipBans.set(normIp, { exp: now + dur, tier: 1, reason, hits: 0 });
      schedulePersist();
    }
    totalLockouts += 1;
    return { ok: true, scope: userAgent ? "ua" : "ip", exp: now + dur };
  }

  function unban({ ip = "127.0.0.1", userAgent = "", subnet = "" } = {}) {
    if (subnet) {
      const sk = normalizePersistedSubnetKey(subnet);
      if (sk) {
        subnetBans.delete(sk);
        subnetOffenders.delete(sk);
      }
      subnetBans.delete(subnet);
      subnetOffenders.delete(subnet);
      schedulePersist();
      return true;
    }
    const { normIp, uaKey, subnet: sub } = keysFor(ip, userAgent);
    if (userAgent) {
      uaBans.delete(uaKey);
      uaState.delete(uaKey);
    } else {
      ipBans.delete(normIp);
      ipState.delete(normIp);
      if (sub) {
        const sr = subnetOffenders.get(sub);
        if (sr) sr.ips.delete(normIp);
      }
      const prefix = `${normIp}|`;
      for (const k of Array.from(uaBans.keys())) if (k.startsWith(prefix)) uaBans.delete(k);
      for (const k of Array.from(uaState.keys())) if (k.startsWith(prefix)) uaState.delete(k);
      schedulePersist();
    }
    return true;
  }

  function stats(now = Date.now()) {
    let activeUaBans = 0;
    for (const [k, v] of uaBans) {
      if (v.exp > now) activeUaBans += 1;
      else uaBans.delete(k);
    }
    let activeIpBans = 0;
    for (const [k, v] of ipBans) {
      if (v.exp > now) activeIpBans += 1;
      else ipBans.delete(k);
    }
    let activeSubnetBans = 0;
    for (const [k, v] of subnetBans) {
      if (v.exp > now) activeSubnetBans += 1;
      else subnetBans.delete(k);
    }
    return {
      activeUaBans,
      activeIpBans,
      activeSubnetBans,
      trackedUaKeys: uaState.size,
      trackedIps: ipState.size,
      totalFailures,
      totalProbes,
      totalLockouts,
    };
  }

  function reset() {
    uaState.clear();
    uaBans.clear();
    ipState.clear();
    ipBans.clear();
    subnetOffenders.clear();
    subnetBans.clear();
    totalFailures = 0;
    totalProbes = 0;
    totalLockouts = 0;
    schedulePersist();
  }

  return {
    hardness: hp ? hp.level : "custom",
    profile: hp || null,
    windowMs,
    banMemoryMs,
    uaLockoutThreshold,
    ipHardThreshold,
    maxTrialsPerWindow,
    subnetHardThreshold,
    tarpitMs,
    lockoutScheduleMs: schedule,
    persistPath,
    check,
    computePowBits,
    recordFailure,
    recordProbe,
    recordSuccess,
    ban,
    unban,
    flush,
    stats,
    reset,
  };
}

module.exports = {
  DEFAULT_LOCKOUT_SCHEDULE_MS,
  HARDNESS_PROFILES,
  VALID_HARDNESS_LEVELS,
  normalizeHardnessLevel,
  parseScheduleMs,
  resolveHardnessProfile,
  extractSubnetKey,
  computeDynamicPowBits,
  createTrialRateLimiter,
};
