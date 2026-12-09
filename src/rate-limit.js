"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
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
    maxAuditBurstMs: 1_100,
    maxWorkerDriftMs: 320,
    maxWorkerGapMs: 350,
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
    maxAuditBurstMs: 850,
    maxWorkerDriftMs: 220,
    maxWorkerGapMs: 240,
    obfuscateStage1: true,
    serverSideJudgeOnly: true,
    windowMs: 4 * 3_600_000,
    banMemoryMs: 7 * 86_400_000,
    uaLockoutThreshold: 1,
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

function normalizeIpKey(ip) {
  const raw = String(ip || "127.0.0.1").trim().toLowerCase();
  if (!raw) return "127.0.0.1";
  return raw.startsWith("::ffff:") ? raw.slice(7) : raw;
}

function extractSubnetKey(ip) {
  const norm = normalizeIpKey(ip);
  // IPv4 -> /24
  const v4 = norm.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}$/);
  if (v4) {
    if (v4[1] === "127" || v4[1] === "10") return ""; // Never subnet-ban loopback/local
    return `${v4[1]}.${v4[2]}.${v4[3]}.0/24`;
  }
  // IPv6 -> /48 (first 3 hextets)
  if (norm.includes(":")) {
    if (norm === "::1") return "";
    const parts = norm.split(":").filter((p) => p.length > 0);
    if (parts.length >= 3) return `${parts[0]}:${parts[1]}:${parts[2]}::/48`;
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

  function flush(now = Date.now()) {
    if (persistTimer) {
      clearTimeout(persistTimer);
      persistTimer = null;
    }
    if (!persistPath || !dirty) return false;
    try {
      const dir = path.dirname(persistPath);
      if (dir && !fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      const tmp = `${persistPath}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`;
      fs.writeFileSync(tmp, serializeState(now), { encoding: "utf8", mode: 0o600 });
      fs.renameSync(tmp, persistPath);
      dirty = false;
      return true;
    } catch {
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
    try {
      if (fs.existsSync(persistPath)) {
        const raw = fs.readFileSync(persistPath, "utf8");
        const parsed = JSON.parse(raw);
        const now = Date.now();
        if (parsed && typeof parsed === "object") {
          if (Array.isArray(parsed.ipBans)) {
            for (const item of parsed.ipBans) {
              if (Array.isArray(item) && typeof item[0] === "string" && item[1] && item[1].exp > now) {
                ipBans.set(item[0], {
                  exp: Number(item[1].exp),
                  tier: posInt(item[1].tier, 1, 1, 100),
                  reason: String(item[1].reason || "IP_TRIAL_LOCKOUT").slice(0, 120),
                  hits: posInt(item[1].hits, 0, 0, 1_000_000),
                });
              }
            }
          }
          if (Array.isArray(parsed.ipState)) {
            for (const item of parsed.ipState) {
              if (Array.isArray(item) && typeof item[0] === "string" && item[1] && item[1].exp > now) {
                ipState.set(item[0], {
                  hardStrikes: posInt(item[1].hardStrikes, 0, 0, 10_000),
                  trials: posInt(item[1].trials, 0, 0, 100_000),
                  tier: posInt(item[1].tier, 0, 0, 100),
                  exp: Number(item[1].exp),
                });
              }
            }
          }
          if (Array.isArray(parsed.subnetBans)) {
            for (const item of parsed.subnetBans) {
              if (Array.isArray(item) && typeof item[0] === "string" && item[1] && item[1].exp > now) {
                subnetBans.set(item[0], {
                  exp: Number(item[1].exp),
                  tier: posInt(item[1].tier, 1, 1, 100),
                  reason: String(item[1].reason || "SUBNET_QUARANTINE").slice(0, 120),
                });
              }
            }
          }
          if (Array.isArray(parsed.subnetOffenders)) {
            for (const item of parsed.subnetOffenders) {
              if (Array.isArray(item) && typeof item[0] === "string" && item[1] && item[1].exp > now && Array.isArray(item[1].ips)) {
                subnetOffenders.set(item[0], {
                  ips: new Set(item[1].ips.filter((x) => typeof x === "string")),
                  tier: posInt(item[1].tier, 0, 0, 100),
                  exp: Number(item[1].exp),
                });
              }
            }
          }
        }
      }
    } catch {}
  }

  function pruneMap(map, now) {
    if (map.size < maxEntries) return;
    for (const [k, v] of map) {
      if (!v || v.exp <= now) map.delete(k);
      else break;
    }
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
    const normIp = normalizeIpKey(ip);
    const uaHash = hashUaKey(userAgent);
    const subnet = extractSubnetKey(normIp);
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
          ipBan.exp = Math.min(capExp, ipBan.exp + banHitExtendMs);
          extendedByMs = Math.max(0, ipBan.exp - prevExp);
          schedulePersist();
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
    const uaStrikes = uRec && uRec.exp > now ? uRec.strikes : 0;
    const iRec = ipState.get(normIp);
    const ipTrials = iRec && iRec.exp > now ? iRec.trials : 0;
    const ipTier = iRec && iRec.exp > now ? iRec.tier : 0;
    const extraPowBits =
      uaStrikes > 0
        ? uaStrikes * powStepBits
        : ipTier > 0
          ? ipTier * powStepBits
          : ipTrials >= 3
            ? powStepBits
            : 0;

    return {
      allowed: true,
      blocked: false,
      scope: "none",
      retryAfterMs: 0,
      tier: Math.max(uRec && uRec.exp > now ? uRec.tier : 0, ipTier),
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
    pruneMap(uaBans, now);
    pruneMap(ipState, now);
    pruneMap(ipBans, now);
    pruneMap(subnetOffenders, now);
    pruneMap(subnetBans, now);

    const w = posInt(weight, hard ? 2 : 1, 1, 100);

    const prevU = uaState.get(uaKey);
    const activeU = prevU && prevU.exp > now;
    const nextUaStrikes = (activeU ? prevU.strikes : 0) + w;
    const nextUaTrials = (activeU ? prevU.trials : 0) + 1;
    let nextUaTier = activeU ? prevU.tier : 0;

    const prevI = ipState.get(normIp);
    const activeI = prevI && prevI.exp > now;
    const nextIpHard = (activeI ? prevI.hardStrikes : 0) + (hard ? 1 : 0);
    const nextIpTrials = (activeI ? prevI.trials : 0) + 1;
    let nextIpTier = activeI ? prevI.tier : 0;

    let blocked = false;
    let scope = "none";
    let tier = 0;
    let lockoutMs = 0;

    // Repeat-offender escalation: once an IP has already been banned within `banMemoryMs`,
    // ANY subsequent hard failure escalates immediately to the next lockout tier.
    if (nextIpHard >= ipHardThreshold || nextIpTrials >= maxTrialsPerWindow || (hard && nextIpTier > 0)) {
      nextIpTier += 1;
      lockoutMs = lockoutDurationForTier(nextIpTier);
      ipBans.delete(normIp);
      ipBans.set(normIp, { exp: now + lockoutMs, tier: nextIpTier, reason, hits: 0 });
      blocked = true;
      scope = "ip";
      tier = nextIpTier;
      totalLockouts += 1;

      if (subnetHardThreshold > 0 && subnet && hard) {
        const prevS = subnetOffenders.get(subnet);
        const sRec = prevS && prevS.exp > now
          ? prevS
          : { ips: new Set(), tier: prevS && prevS.exp > now ? prevS.tier : 0, exp: now + windowMs };
        sRec.ips.add(normIp);
        sRec.exp = now + Math.max(windowMs, lockoutMs * 2);
        subnetOffenders.delete(subnet);
        subnetOffenders.set(subnet, sRec);
        if (sRec.ips.size >= subnetHardThreshold) {
          sRec.tier += 1;
          const sLock = lockoutDurationForTier(sRec.tier);
          subnetBans.delete(subnet);
          subnetBans.set(subnet, { exp: now + sLock, tier: sRec.tier, reason: `SUBNET:${reason}` });
          scope = "subnet";
          tier = sRec.tier;
          lockoutMs = Math.max(lockoutMs, sLock);
        }
      }
      schedulePersist();
    } else if (nextUaStrikes >= uaLockoutThreshold) {
      nextUaTier += 1;
      lockoutMs = lockoutDurationForTier(nextUaTier);
      uaBans.delete(uaKey);
      uaBans.set(uaKey, { exp: now + lockoutMs, tier: nextUaTier, reason });
      blocked = true;
      scope = "ua";
      tier = nextUaTier;
      totalLockouts += 1;
    }

    const stateTtl = Math.max(windowMs, lockoutMs * 2);
    const ipStateTtl = Math.max(stateTtl, nextIpTier > 0 ? banMemoryMs : windowMs);
    uaState.delete(uaKey);
    uaState.set(uaKey, { strikes: nextUaStrikes, trials: nextUaTrials, tier: nextUaTier, exp: now + stateTtl });
    ipState.delete(normIp);
    ipState.set(normIp, { hardStrikes: nextIpHard, trials: nextIpTrials, tier: nextIpTier, exp: now + ipStateTtl });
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
          uaStrikes: nextUaStrikes,
          ipStrikes: nextIpTrials,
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
      uaStrikes: nextUaStrikes,
      ipStrikes: nextIpTrials,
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
      pruneMap(subnetBans, now);
      subnetBans.delete(subnet);
      subnetBans.set(subnet, { exp: now + dur, tier: 1, reason });
      totalLockouts += 1;
      schedulePersist();
      return { ok: true, scope: "subnet", exp: now + dur };
    }
    const { normIp, uaKey } = keysFor(ip, userAgent);
    if (userAgent) {
      pruneMap(uaBans, now);
      uaBans.delete(uaKey);
      uaBans.set(uaKey, { exp: now + dur, tier: 1, reason });
    } else {
      pruneMap(ipBans, now);
      ipBans.delete(normIp);
      ipBans.set(normIp, { exp: now + dur, tier: 1, reason, hits: 0 });
      schedulePersist();
    }
    totalLockouts += 1;
    return { ok: true, scope: userAgent ? "ua" : "ip", exp: now + dur };
  }

  function unban({ ip = "127.0.0.1", userAgent = "", subnet = "" } = {}) {
    if (subnet) {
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
