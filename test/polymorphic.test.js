"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const path = require("node:path");

const {
  createProxySnareEngine,
} = require("../src/index.js");

const {
  CHROME_UA,
} = require("./helpers.js");

test("Blind-Spot Server-Side Telemetry Judge, Hardness Profiles & Persistent Hard IP/Subnet Penalties", async () => {
  const fs = require("node:fs");
  const os = require("node:os");
  const { execFileSync } = require("node:child_process");
  const {
    HARDNESS_PROFILES,
    VALID_HARDNESS_LEVELS,
    resolveHardnessProfile,
    parseScheduleMs,
    parseHardnessOverridesFromEnv,
    createTrialRateLimiter,
    createPolymorphicTicketStore,
    xorEncodeJson,
    decryptTelemetryBlob,
    evaluateBlindTelemetry,
  } = require("../src/index.js");

  // 1) All 5 hardness profiles & overrides
  assert.deepEqual(VALID_HARDNESS_LEVELS, ["relaxed", "standard", "strict", "hardened", "fortress"]);
  for (const lvl of VALID_HARDNESS_LEVELS) {
    const p = resolveHardnessProfile(lvl);
    assert.equal(p.level, lvl);
    assert.ok(Array.isArray(p.lockoutScheduleMs) && p.lockoutScheduleMs.length >= 3);
  }
  assert.deepEqual(parseScheduleMs("15m,2h,24h,7d"), [900_000, 7_200_000, 86_400_000, 604_800_000]);
  const envProf = parseHardnessOverridesFromEnv({
    SHIELD_HARDNESS: "strict",
    SHIELD_POW_BITS: "19",
    SHIELD_SUBNET_THRESHOLD: "2",
    SHIELD_BAN_SCHEDULE: "30m,6h,3d",
    SHIELD_REQUIRE_HUMAN: "0",
  });
  assert.equal(envProf.level, "strict");
  assert.equal(envProf.powBits, 19);
  assert.equal(envProf.subnetHardThreshold, 2);
  assert.equal(envProf.requireHumanKinematics, false);
  assert.deepEqual(envProf.lockoutScheduleMs, [1_800_000, 21_600_000, 259_200_000]);

  // 2) Persistent disk ban ledger + repeat-offender tier escalation + /24 & /48 subnet quarantine + anti-hammering
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ps-ban-test-"));
  const banFile = path.join(tmpDir, "bans.json");
  try {
    let now = Date.now();
    const rl1 = createTrialRateLimiter({
      hardness: "hardened",
      persistPath: banFile,
      persistDebounceMs: 0,
    });
    assert.equal(rl1.profile.level, "hardened");
    assert.deepEqual(rl1.profile.lockoutScheduleMs, [900_000, 7_200_000, 86_400_000, 604_800_000]);

    // First hard strike -> immediate 15m IP ban (tier 1)
    const r1 = rl1.recordFailure({ ip: "198.51.100.10", userAgent: "atk-1", hard: true, reason: "CDP_ACTIVE", now });
    assert.equal(r1.blocked, true);
    assert.equal(r1.scope, "ip");
    assert.equal(r1.tier, 1);
    assert.equal(r1.lockoutMs, 900_000);

    // Anti-hammering: hitting while banned with recordHit:true extends ban by banHitExtendMs (120s)
    const c1 = rl1.check({ ip: "198.51.100.10", userAgent: "atk-2", now: now + 5_000, recordHit: true });
    assert.equal(c1.blocked, true);
    assert.equal(c1.extendedByMs, 120_000);
    assert.ok(c1.retryAfterMs >= 900_000 - 5_000 + 120_000 - 10);

    // Flush & reload in a brand-new limiter instance (simulates server restart!)
    rl1.flush();
    assert.ok(fs.existsSync(banFile));
    if (process.platform !== "win32") {
      const st = fs.statSync(banFile);
      assert.equal(st.mode & 0o777, 0o600, "Ban store file MUST be 0600");
    }

    const rl2 = createTrialRateLimiter({
      hardness: "hardened",
      persistPath: banFile,
      persistDebounceMs: 0,
    });
    assert.equal(rl2.check({ ip: "198.51.100.10", userAgent: "fresh-ua", now: now + 10_000 }).blocked, true, "IP ban MUST survive restart");

    // After first 15m+2m ban expires, repeat offense escalates to Tier 2 (2 hours = 7,200,000 ms)!
    const tAfter1 = now + 1_200_000;
    assert.equal(rl2.check({ ip: "198.51.100.10", userAgent: "fresh-ua", now: tAfter1 }).allowed, true);
    const r2 = rl2.recordFailure({ ip: "198.51.100.10", userAgent: "fresh-ua", hard: true, reason: "DEBUGGER_BURST_TOO_SLOW", now: tAfter1 });
    assert.equal(r2.blocked, true);
    assert.equal(r2.tier, 2);
    assert.equal(r2.lockoutMs, 7_200_000);

    // /24 subnet quarantine after 3 hard offenders in same /24 (hardened subnetHardThreshold = 3)
    rl2.recordFailure({ ip: "203.0.113.11", userAgent: "bot-a", hard: true, reason: "SW", now });
    rl2.recordFailure({ ip: "203.0.113.12", userAgent: "bot-b", hard: true, reason: "SW", now: now + 100 });
    const subHit = rl2.recordFailure({ ip: "203.0.113.13", userAgent: "bot-c", hard: true, reason: "SW", now: now + 200 });
    assert.equal(subHit.subnetBlocked, true);
    assert.equal(rl2.check({ ip: "203.0.113.99", userAgent: "new-ip-same-24", now: now + 300 }).blocked, true, "4th IP in poisoned /24 MUST be quarantined");
    assert.equal(rl2.check({ ip: "203.0.113.99", userAgent: "new-ip-same-24", now: now + 300 }).scope, "subnet");

    // /48 IPv6 subnet quarantine
    rl2.recordFailure({ ip: "2001:db8:abcd:1::1", userAgent: "v6-a", hard: true, reason: "SW", now });
    rl2.recordFailure({ ip: "2001:db8:abcd:2::2", userAgent: "v6-b", hard: true, reason: "SW", now: now + 100 });
    rl2.recordFailure({ ip: "2001:db8:abcd:3::3", userAgent: "v6-c", hard: true, reason: "SW", now: now + 200 });
    assert.equal(rl2.check({ ip: "2001:db8:abcd:ffff::9", userAgent: "v6-d", now: now + 300 }).scope, "subnet");

    // Verify tier-2 ban persisted to disk BEFORE unbanning, then verify unban persists across reload!
    rl2.flush();
    const rl2Verify = createTrialRateLimiter({ hardness: "hardened", persistPath: banFile, persistDebounceMs: 0 });
    assert.equal(rl2Verify.check({ ip: "198.51.100.10", userAgent: "fresh-ua", now: tAfter1 + 1000 }).blocked, true, "Tier-2 ban MUST be persisted on disk before unban");
    rl2Verify.unban({ ip: "198.51.100.10" });
    rl2Verify.flush();
    const rl3 = createTrialRateLimiter({ hardness: "hardened", persistPath: banFile, persistDebounceMs: 0 });
    assert.equal(rl3.check({ ip: "198.51.100.10", userAgent: "fresh-ua", now: tAfter1 + 1000 }).allowed, true);

    // IPv6 /48 compressed/expanded canonicalization & private IPv4 exclusion
    const { extractSubnetKey } = require("../src/rate-limit.js");
    assert.equal(extractSubnetKey("2001:db8::1"), "2001:db8:0::/48");
    assert.equal(extractSubnetKey("2001:0db8:0000:0000:0000:0000:0000:0001"), "2001:db8:0::/48");
    assert.equal(extractSubnetKey("2001:db8:1::5"), "2001:db8:1::/48");
    assert.equal(extractSubnetKey("::2"), "0:0:0::/48");
    assert.equal(extractSubnetKey("192.168.10.2"), "");
    assert.equal(extractSubnetKey("172.16.0.5"), "");
    assert.equal(extractSubnetKey("169.254.1.1"), "");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // 3) 100% Server-Side Blind Telemetry Judge (evaluateBlindTelemetry + decryptTelemetryBlob)
  const tStore = createPolymorphicTicketStore();
  const ticket = tStore.mint({ ip: "198.51.100.20", uaHash: "u1", routeKey: "/" });
  assert.ok(Array.isArray(ticket.bz) && ticket.bz.length === 6);
  assert.ok(ticket.expectedSvgLen > 50);
  assert.ok(Array.isArray(ticket.expectedGlPx) && ticket.expectedGlPx.length === 4);
  assert.ok(Array.isArray(ticket.expectedGlPx2) && ticket.expectedGlPx2.length === 4);

  // Derive valid witnesses matching ticket.challenge
  const specH = crypto.createHash("sha256").update(`VB_W4_SPEC|${ticket.challenge}`, "utf8").digest();
  const c2Buf = Buffer.allocUnsafe(16 * 16 * 4);
  for (let i = 0; i < c2Buf.length; i += 4) {
    c2Buf[i] = 40 + (specH[0] % 176); c2Buf[i + 1] = 40 + (specH[1] % 176); c2Buf[i + 2] = 40 + (specH[2] % 176); c2Buf[i + 3] = 255;
  }
  const c2Hex = crypto.createHash("sha256").update(`C2D|${ticket.challenge}|`, "utf8").update(c2Buf).digest("hex").slice(0, 32);
  const glBuf = Buffer.allocUnsafe(16 * 16 * 4);
  for (let i = 0; i < glBuf.length; i += 4) {
    glBuf[i] = 40 + (specH[3] % 176); glBuf[i + 1] = 40 + (specH[4] % 176); glBuf[i + 2] = 40 + (specH[5] % 176); glBuf[i + 3] = 255;
  }
  const glHex = crypto.createHash("sha256").update(`GL|${ticket.challenge}|`, "utf8").update(glBuf).digest("hex").slice(0, 32);
  const audHex = crypto.createHash("sha256").update(`AUD|${ticket.challenge}|`, "utf8").update(Buffer.alloc(512 * 4)).digest("hex").slice(0, 32);
  const dX = 12 + (specH[6] % 40), dY = 16 + (specH[7] % 40), dW = 64 + (specH[8] % 64), dH = 32 + (specH[9] % 48);
  const domHex = crypto.createHash("sha256").update(`DOM|${ticket.challenge}|${dX.toFixed(4)}|${dY.toFixed(4)}|${dW.toFixed(4)}|${dH.toFixed(4)}`, "utf8").digest("hex").slice(0, 32);

  const makeCleanRaw = () => ({
    w: {
      wt: 48,
      wg: 11.5,
      wp: 8200,
      wl: 8050,
      wm: 14,
      ua: CHROME_UA,
      pl: "Linux x86_64",
      hw: 8,
      wd: 0,
      cdp: 0,
      sd: 1,
      wr: "ANGLE (Intel, Mesa Intel(R) UHD Graphics 630, OpenGL 4.6)",
    },
    m: {
      mt: 45,
      dt: 47,
      nt: [1, 1, 0],
      if: [1, 1, 0, 0, 0, 0],
      wd: 0,
      au: 0,
      cp: [0, 0],
      gm: [1440, 900, 1440, 812, 1920, 1080, 1, 1, 0, 0],
      c2: [c2Hex, 0, 0],
      gl: [glHex, 0, "ANGLE (Intel, Mesa Intel(R) UHD Graphics 630, OpenGL 4.6)", "Google Inc. (Intel)", 11.2, ticket.expectedGlPx, ticket.expectedGlPx2],
      ad: [audHex, 0, 0],
      dm: [domHex, 0],
      fn: [0, 0, -1],
      sv: ticket.expectedSvgLen,
      pl: "Linux x86_64",
    },
    k: { k: "p", tr: 1, n: 12, pl: 140, sp: 240, md: 8.4, cv: 0.28, co: 16, mv: 12 },
  });

  // Encrypted round-trip via Worker telemetry key
  const cleanRaw = makeCleanRaw();
  const encBlob = xorEncodeJson(cleanRaw, ticket.teleKey);
  const dec = decryptTelemetryBlob(encBlob, ticket.teleKey);
  assert.deepEqual(dec, cleanRaw);

  const profHard = resolveHardnessProfile("hardened");
  const okRes = evaluateBlindTelemetry(dec, ticket, { ua: CHROME_UA }, profHard);
  assert.equal(okRes.ok, true, `Clean real Chrome telemetry MUST pass: ${okRes.reason}`);

  // iOS Safari Private Browsing tolerance (small +/-2 Canvas2D noise + empty Audio, valid WebGL + DOM + touch)
  const iosUa = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1";
  const iosRaw = makeCleanRaw();
  iosRaw.w.ua = iosUa; iosRaw.w.pl = "iPhone"; iosRaw.w.wr = "Apple GPU";
  iosRaw.m.pl = "iPhone"; iosRaw.m.gm = [390, 844, 390, 844, 390, 844, 3, 1, 5, 0];
  iosRaw.m.c2 = ["", 2, 0]; // Safari Private Browsing adds tiny +/-2 RGB noise -> empty hash, md=2 <= 10
  iosRaw.m.ad = ["", 0, 0];
  iosRaw.m.gl[2] = "Apple GPU";
  iosRaw.m.gl[4] = 95; // Mobile GPU timing exempted!
  iosRaw.w.wg = 98;
  iosRaw.k = { k: "t", tr: 1, tc: 1 };
  const iosOk = evaluateBlindTelemetry(iosRaw, ticket, { ua: iosUa }, profHard);
  assert.equal(iosOk.ok, true, `iOS Safari Private Browsing MUST pass 0-FP: ${iosOk.reason}`);

  // Attack A: CDP Debugger.setBreakpoint pause (Worker wall-clock > maxAuditBurstMs)
  const atkPause = makeCleanRaw();
  atkPause.w.wt = 1250;
  atkPause.m.mt = 1245;
  const rPause = evaluateBlindTelemetry(atkPause, ticket, { ua: CHROME_UA }, profHard);
  assert.equal(rPause.ok, false);
  assert.equal(rPause.hard, true);
  assert.ok(rPause.reason.startsWith("DEBUGGER_BURST_TOO_SLOW"));

  // Attack B: Main-thread spoofs performance.now() (mt=40 while Date.now()=720 and Worker wt=720) -> hard fail
  const atkDrift = makeCleanRaw();
  atkDrift.w.wt = 720;
  atkDrift.m.mt = 40;
  atkDrift.m.dt = 720;
  const rDrift = evaluateBlindTelemetry(atkDrift, ticket, { ua: CHROME_UA }, profHard);
  assert.equal(rDrift.ok, false);
  assert.equal(rDrift.hard, true);
  assert.ok(rDrift.reason.startsWith("DEBUGGER_WORKER_DRIFT"));

  // Attack B2: Extreme drift (> 2x driftLimit) even if both main clocks spoofed -> hard fail
  const atkHugeDrift = makeCleanRaw();
  atkHugeDrift.w.wt = 1080;
  atkHugeDrift.m.mt = 40;
  atkHugeDrift.m.dt = 40;
  const rHugeDrift = evaluateBlindTelemetry(atkHugeDrift, ticket, { ua: CHROME_UA }, profHard);
  assert.equal(rHugeDrift.ok, false);
  assert.equal(rHugeDrift.hard, true);
  assert.ok(rHugeDrift.reason.startsWith("DEBUGGER_WORKER_DRIFT"));

  // Real-human desktop IPC jitter (<= 500ms) MUST pass 0-FP on hardened
  const humanJitterOk = makeCleanRaw();
  humanJitterOk.w.wt = 484;
  humanJitterOk.m.mt = 88;
  humanJitterOk.m.dt = 88;
  assert.equal(
    evaluateBlindTelemetry(humanJitterOk, ticket, { ua: CHROME_UA }, profHard).ok,
    true,
    "Normal desktop IPC jitter (<=500ms) MUST pass 0-FP on hardened",
  );

  // Mild transient IPC drift (> 500ms, <= 2x limit) with coherent main clocks -> deferred soft retry (no instant lockout)
  const mildDrift = makeCleanRaw();
  mildDrift.w.wt = 638;
  mildDrift.m.mt = 117;
  mildDrift.m.dt = 117;
  const rMildDrift = evaluateBlindTelemetry(mildDrift, ticket, { ua: CHROME_UA }, profHard);
  assert.equal(rMildDrift.ok, false);
  assert.equal(rMildDrift.hard, false, "Mild coherent IPC jitter MUST soft-fail on hardened");
  assert.ok(rMildDrift.reason.startsWith("DEBUGGER_WORKER_DRIFT"));

  // End-to-end check with hardened trial rate limiter: 1 soft drift allows a clean retry, 2nd soft strike locks out UA
  const rlSoft = createTrialRateLimiter({ hardness: "hardened" });
  const nowSoft = Date.now();
  const s1 = rlSoft.recordFailure({ ip: "198.51.100.77", userAgent: CHROME_UA, hard: rMildDrift.hard, reason: rMildDrift.reason, now: nowSoft });
  assert.equal(s1.blocked, false, "Single mild drift soft strike MUST NOT trigger instant 15m UA lockout in hardened");
  assert.equal(rlSoft.check({ ip: "198.51.100.77", userAgent: CHROME_UA, now: nowSoft + 1_000 }).allowed, true);
  const s2 = rlSoft.recordFailure({ ip: "198.51.100.77", userAgent: CHROME_UA, hard: rMildDrift.hard, reason: rMildDrift.reason, now: nowSoft + 2_000 });
  assert.equal(s2.blocked, true, "Repeated soft drift strike MUST lock out UA in hardened");
  assert.equal(s2.scope, "ua");

  // Mild drift MUST NEVER mask a hard bot signal evaluated later
  const mildDriftPlusWd = JSON.parse(JSON.stringify(mildDrift));
  mildDriftPlusWd.m.wd = 1;
  const rMildWd = evaluateBlindTelemetry(mildDriftPlusWd, ticket, { ua: CHROME_UA }, profHard);
  assert.equal(rMildWd.ok, false);
  assert.equal(rMildWd.hard, true);
  assert.equal(rMildWd.reason, "WEBDRIVER_ACTIVE");

  // Fortress profile STILL hard-blocks mild drift even when wt <= fortress maxAuditBurstMs (550ms)
  const fortDrift = makeCleanRaw();
  fortDrift.w.wt = 340;
  fortDrift.m.mt = 100;
  fortDrift.m.dt = 100;
  const rFortDrift = evaluateBlindTelemetry(fortDrift, ticket, { ua: CHROME_UA }, resolveHardnessProfile("fortress"));
  assert.equal(rFortDrift.ok, false);
  assert.equal(rFortDrift.hard, true);
  assert.ok(rFortDrift.reason.startsWith("DEBUGGER_WORKER_DRIFT"));

  // Attack C: SwiftShader disguised by rewriting main-thread wr while Worker OffscreenCanvas reports SwiftShader
  const atkSwWorker = makeCleanRaw();
  atkSwWorker.w.wr = "ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero)), SwiftShader driver)";
  const rSwWorker = evaluateBlindTelemetry(atkSwWorker, ticket, { ua: CHROME_UA }, profHard);
  assert.equal(rSwWorker.ok, false);
  assert.equal(rSwWorker.hard, true);
  assert.ok(rSwWorker.reason.startsWith("HEADLESS_SOFTWARE_WEBGL"));

  // Attack D: SwiftShader disguised in BOTH wr & w.wr, caught by CPU contention physics (glMs=145ms, cpuRatio=0.78 < 0.86)
  const atkSwContention = makeCleanRaw();
  atkSwContention.m.gl[4] = 145;
  atkSwContention.w.wg = 148;
  atkSwContention.w.wp = 8200;
  atkSwContention.w.wl = 6400; // ratio 0.78
  const rCont = evaluateBlindTelemetry(atkSwContention, ticket, { ua: CHROME_UA }, profHard);
  assert.equal(rCont.ok, false);
  assert.equal(rCont.hard, true);
  assert.ok(rCont.reason.startsWith("WEBGL_SW_CPU_CONTENTION"));

  // Real cold-clock NVIDIA desktop GPU (48.5ms) MUST NOT false-positive!
  const realNv = makeCleanRaw();
  realNv.m.gl[2] = "ANGLE (NVIDIA Corporation, NVIDIA GeForce RTX 3060/PCIe/SSE2, OpenGL 4.5)";
  realNv.w.wr = realNv.m.gl[2];
  realNv.m.gl[4] = 48.5; realNv.w.wg = 49.4;
  realNv.w.wp = 8200; realNv.w.wl = 7900;
  assert.equal(evaluateBlindTelemetry(realNv, ticket, { ua: CHROME_UA }, profHard).ok, true, "Real NVIDIA desktop GPU at 48.5ms MUST pass 0-FP!");

  // Attack E: Main-thread edits glMs from 72ms down to 8ms while Worker recorded wg=260ms
  const atkGlTamper = makeCleanRaw();
  atkGlTamper.m.gl[4] = 8;
  atkGlTamper.w.wg = 260;
  const rTamper = evaluateBlindTelemetry(atkGlTamper, ticket, { ua: CHROME_UA }, profHard);
  assert.equal(rTamper.ok, false);
  assert.equal(rTamper.hard, true);
  assert.ok(rTamper.reason.startsWith("WEBGL_TIMING_TAMPER"));

  // Attack F: Dual-coordinate shader pixel 2 spoofed
  const atkPx2 = makeCleanRaw();
  atkPx2.m.gl[6] = [0, 0, 0, 255];
  const rPx2 = evaluateBlindTelemetry(atkPx2, ticket, { ua: CHROME_UA }, profHard);
  assert.equal(rPx2.ok, false);
  assert.ok(rPx2.reason.startsWith("WEBGL_SHADER_WITNESS2_MISMATCH"));

  // Attack G: Fortress profile catches CDP Input.dispatchMouseEvent (co=0, mv=0)
  const atkCdpMouse = makeCleanRaw();
  atkCdpMouse.k.co = 0; atkCdpMouse.k.mv = 0;
  const rFort = evaluateBlindTelemetry(atkCdpMouse, ticket, { ua: CHROME_UA }, resolveHardnessProfile("fortress"));
  assert.equal(rFort.ok, false);
  assert.equal(rFort.reason, "KINEMATICS_CDP_SYNTHETIC_POINTER");

  // Social Media In-App Browser (iOS Instagram WKWebView + Android FB IAB) zero-FP + anti-spoof checks
  const igIosUa = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/22B83 Instagram 358.0.0.21.90 (iPhone15,2; iOS 18_1)";
  const igRaw = makeCleanRaw();
  igRaw.w.ua = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/22B83"; // WKWebView blob worker omits Instagram suffix!
  igRaw.w.pl = "iPhone"; igRaw.w.wr = ""; igRaw.w.wt = 1150; igRaw.m.mt = 1120; igRaw.m.dt = 1130;
  igRaw.m.pl = "iPhone"; igRaw.m.gm = [390, 844, 390, 844, 390, 844, 3, 1, 5, 0];
  igRaw.m.if = [1, 1, 0, 0, 0, 0, 1]; // Meta iab.js hooks window.fetch/Response, core crypto clean!
  igRaw.m.cp = [0, 1]; // Native WKWebView bridge wraps console.debug (hit=0)
  igRaw.m.gl[2] = "Apple GPU"; igRaw.m.gl[4] = 85; igRaw.w.wg = 88;
  igRaw.k = { k: "t", tr: 1, tc: 1 };
  const igOk = evaluateBlindTelemetry(igRaw, ticket, { ua: igIosUa }, profHard);
  assert.equal(igOk.ok, true, `iOS Instagram In-App Browser MUST pass 0-FP: ${igOk.reason}`);

  // Spoofing Instagram iOS UA from Linux attacker MUST STILL be blocked!
  const spoofIg = JSON.parse(JSON.stringify(igRaw));
  spoofIg.w.ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
  const spoofIgRes = evaluateBlindTelemetry(spoofIg, ticket, { ua: igIosUa }, profHard);
  assert.equal(spoofIgRes.ok, false);
  assert.equal(spoofIgRes.reason, "WORKER_INTEGRITY_FAILED");

  // Core SubtleCrypto/WASM hook inside IAB MUST STILL be blocked!
  const hookCryptoIg = JSON.parse(JSON.stringify(igRaw));
  hookCryptoIg.m.if = [1, 1, 0, 1, 0, 0, 0];
  assert.equal(evaluateBlindTelemetry(hookCryptoIg, ticket, { ua: igIosUa }, profHard).reason, "IFRAME_REALM_HOOK");

  // iOS Safari proper (non-IAB): tamp + net-realm noise tolerated exactly like IAB (iOS-scoped availability),
  // while a real debugger hit (cp[0]) and core realm hooks stay HARD-BLOCKED with zero anti-tamper loss.
  const iosSafariTamp = JSON.parse(JSON.stringify(iosRaw));
  iosSafariTamp.m.cp = [0, 1]; // iOS WebKit console.debug native-string quirk (tamp only, no debugger hit)
  iosSafariTamp.m.if = [1, 1, 0, 0, 0, 0, 1];
  const iosSafariTampRes = evaluateBlindTelemetry(iosSafariTamp, ticket, { ua: iosUa }, profHard);
  assert.equal(iosSafariTampRes.ok, true, `iOS Safari tamp-only telemetry MUST pass: ${iosSafariTampRes.reason}`);

  const iosHit = JSON.parse(JSON.stringify(iosRaw));
  iosHit.m.cp = [1, 0];
  const iosHitRes = evaluateBlindTelemetry(iosHit, ticket, { ua: iosUa }, profHard);
  assert.equal(iosHitRes.ok, false);
  assert.equal(iosHitRes.hard, true);
  assert.ok(iosHitRes.reason.startsWith("CDP_ACTIVE"), `iOS debugger HIT must still hard-block: ${iosHitRes.reason}`);

  const iosHook = JSON.parse(JSON.stringify(iosRaw));
  iosHook.m.if = [1, 1, 0, 1, 0, 0, 0];
  assert.equal(evaluateBlindTelemetry(iosHook, ticket, { ua: iosUa }, profHard).reason, "IFRAME_REALM_HOOK");

  // Desktop tamp tolerance is NOT widened: non-iOS tamp-only telemetry must still hard-block.
  const deskTamp = makeCleanRaw();
  deskTamp.m.cp = [0, 1];
  const deskTampRes = evaluateBlindTelemetry(deskTamp, ticket, { ua: CHROME_UA }, profHard);
  assert.equal(deskTampRes.ok, false);
  assert.equal(deskTampRes.hard, true);
  assert.ok(deskTampRes.reason.startsWith("CDP_ACTIVE"), `Desktop tamp must still hard-block: ${deskTampRes.reason}`);

  // iOS Safari viewport-fit=cover / toolbar position shift (exact box dimensions errDim=0) must NOT false-ban,
  // while actual DOMRect dimension noise on iOS or any >1px DOMRect error on desktop stays HARD-BLOCKED.
  const iosSafeAreaDomShift = JSON.parse(JSON.stringify(iosRaw));
  iosSafeAreaDomShift.m.dm = ["", 59, 0];
  const iosSafeAreaDomRes = evaluateBlindTelemetry(iosSafeAreaDomShift, ticket, { ua: iosUa }, profHard);
  assert.equal(iosSafeAreaDomRes.ok, true, `iOS exact-dim position shift MUST pass: ${iosSafeAreaDomRes.reason}`);

  const iosDomNoise = JSON.parse(JSON.stringify(iosRaw));
  iosDomNoise.m.dm = ["", 4.5, 2.1];
  const iosDomNoiseRes = evaluateBlindTelemetry(iosDomNoise, ticket, { ua: iosUa }, profHard);
  assert.equal(iosDomNoiseRes.ok, false);
  assert.equal(iosDomNoiseRes.hard, true);
  assert.equal(iosDomNoiseRes.reason, "DOMRECT_POISONED");

  const deskDomShift = makeCleanRaw();
  deskDomShift.m.dm = ["", 59, 0];
  const deskDomShiftRes = evaluateBlindTelemetry(deskDomShift, ticket, { ua: CHROME_UA }, profHard);
  assert.equal(deskDomShiftRes.ok, false);
  assert.equal(deskDomShiftRes.hard, true);
  assert.equal(deskDomShiftRes.reason, "DOMRECT_POISONED");

  // Windows Microsoft Basic Render Driver: allowed for real Windows users in hardened, blocked in fortress
  const winBasicUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
  const winBasic = makeCleanRaw();
  winBasic.w.ua = winBasicUa; winBasic.w.pl = "Win32"; winBasic.m.pl = "Win32";
  winBasic.m.gl[2] = "ANGLE (Microsoft, Microsoft Basic Render Driver Direct3D11 vs_5_0 ps_5_0, D3D11)";
  winBasic.w.wr = winBasic.m.gl[2];
  winBasic.m.gl[4] = 140; winBasic.w.wg = 142; winBasic.w.wl = 2000;
  assert.equal(evaluateBlindTelemetry(winBasic, ticket, { ua: winBasicUa }, profHard).ok, true, "Windows Basic Render Driver should not FP in hardened");
  assert.equal(evaluateBlindTelemetry(winBasic, ticket, { ua: winBasicUa }, resolveHardnessProfile("fortress")).ok, false, "fortress still blocks Microsoft Basic Render Driver");

  // Ticket allowRebind for Meta prefetch IPv6 rotation / WKWebView UA drift stays strictly single-use
  const rebindStore = createPolymorphicTicketStore({ basePath: "/_s" });
  const tMeta = rebindStore.mint({ ip: "2a03:2880:f800:37::", uaHash: "meta-prefetch-ua", routeKey: "/" });
  tMeta.scriptBuf = Buffer.from("console.log(1);");
  const cRebind = rebindStore.consumeScript(tMeta.ticketId, { ip: "205.147.17.29", uaHash: "ios-ig-ua", allowRebind: true });
  assert.equal(cRebind.ok, true);
  assert.equal(cRebind.ticket.ip, "205.147.17.29");
  assert.equal(cRebind.ticket.uaHash, "ios-ig-ua");
  assert.equal(rebindStore.consumeScript(tMeta.ticketId, { ip: "205.147.17.29", uaHash: "ios-ig-ua", allowRebind: true }).reason, "SCRIPT_TICKET_REUSED");

  // Ticket difficulty: explicit 0 MUST remain 0 (zero-PoW verified cross-route sessions), while omitted/invalid/negative defaults to 14
  assert.equal(rebindStore.mint({ ip: "203.0.113.10", uaHash: "u", routeKey: "/docs", difficulty: 0 }).difficulty, 0);
  assert.equal(rebindStore.mint({ ip: "203.0.113.10", uaHash: "u", routeKey: "/docs", difficulty: undefined }).difficulty, 14);
  assert.equal(rebindStore.mint({ ip: "203.0.113.10", uaHash: "u", routeKey: "/docs", difficulty: null }).difficulty, 14);
  assert.equal(rebindStore.mint({ ip: "203.0.113.10", uaHash: "u", routeKey: "/docs", difficulty: "" }).difficulty, 14);
  assert.equal(rebindStore.mint({ ip: "203.0.113.10", uaHash: "u", routeKey: "/docs", difficulty: "   " }).difficulty, 14);
  assert.equal(rebindStore.mint({ ip: "203.0.113.10", uaHash: "u", routeKey: "/docs", difficulty: -5 }).difficulty, 14);
  assert.equal(rebindStore.mint({ ip: "203.0.113.10", uaHash: "u", routeKey: "/docs", difficulty: Number.NaN }).difficulty, 14);
  assert.equal(rebindStore.mint({ ip: "203.0.113.10", uaHash: "u", routeKey: "/docs", difficulty: 4 }).difficulty, 8);
  assert.equal(rebindStore.mint({ ip: "203.0.113.10", uaHash: "u", routeKey: "/docs", difficulty: 30 }).difficulty, 22);

  // Real-world availability vs. security regression checks (from production log audit):
  // A) WebGL genuinely unavailable (e.g., GPU restart / tab WebGL context cap / WebGL disabled) on desktop
  //    MUST pass in hardened when >=2 non-WebGL witnesses + SVG + Worker + realm checks pass,
  //    while fortress still hard-blocks, <2 witnesses soft-fails, and SwiftShader/shader-mismatch stay HARD-BLOCKED!
  const noGlRaw = makeCleanRaw();
  noGlRaw.w.wr = ""; noGlRaw.w.wg = 0;
  noGlRaw.m.gl = ["", -1, "", "", -1, null, null];
  const noGlOk = evaluateBlindTelemetry(noGlRaw, ticket, { ua: CHROME_UA }, profHard);
  assert.equal(noGlOk.ok, true, `WebGL-unavailable real desktop with >=2 other witnesses MUST pass in hardened: ${noGlOk.reason}`);
  const noGlFort = evaluateBlindTelemetry(noGlRaw, ticket, { ua: CHROME_UA }, resolveHardnessProfile("fortress"));
  assert.equal(noGlFort.ok, false, "fortress MUST still reject WebGL-unavailable");
  assert.equal(noGlFort.hard, true);
  const noGlWeak = JSON.parse(JSON.stringify(noGlRaw));
  noGlWeak.m.ad = ["", 0, 0]; noGlWeak.m.dm = ["", -1, -1]; // only 1 non-GL witness (c2)
  const noGlWeakRes = evaluateBlindTelemetry(noGlWeak, ticket, { ua: CHROME_UA }, profHard);
  assert.equal(noGlWeakRes.ok, false, "WebGL-unavailable with <2 witnesses MUST reject");
  assert.equal(noGlWeakRes.hard, false, "WebGL-unavailable rejection must be soft so single GPU hiccup doesn't IP-ban CGNAT");

  // B) Multi-monitor / fractional-DPI / zoomed-out desktop (e.g. 80% zoom: ow=1280, iw=1600) MUST NOT false-ban,
  //    while impossible inner > 4x outer, zero bounds, or headless zero-chrome MUST remain HARD-BLOCKED!
  const multiMon = makeCleanRaw();
  multiMon.m.gm = [2560, 1440, 2560, 1340, 1920, 1080, 1.25, 1, 0, 0];
  assert.equal(evaluateBlindTelemetry(multiMon, ticket, { ua: CHROME_UA }, profHard).ok, true, "Multi-monitor desktop MUST pass 0-FP");
  const zoom80 = makeCleanRaw();
  zoom80.m.gm = [1280, 720, 1600, 790, 1920, 1080, 0.8, 1, 0, 0];
  assert.equal(evaluateBlindTelemetry(zoom80, ticket, { ua: CHROME_UA }, profHard).ok, true, "80% Chrome desktop zoom (iw > ow) MUST pass 0-FP");
  const badInner = makeCleanRaw();
  badInner.m.gm = [1280, 720, 6000, 3200, 1920, 1080, 1, 1, 0, 0];
  const badInnerRes = evaluateBlindTelemetry(badInner, ticket, { ua: CHROME_UA }, profHard);
  assert.equal(badInnerRes.ok, false);
  assert.equal(badInnerRes.hard, true);
  assert.equal(badInnerRes.reason, "VIEWPORT_GEOMETRY_ANOMALY");
  const headlessZero = makeCleanRaw();
  headlessZero.m.gm = [1280, 720, 1280, 720, 1920, 1080, 1, 1, 0, 0];
  const headlessZeroRes = evaluateBlindTelemetry(headlessZero, ticket, { ua: CHROME_UA }, profHard);
  assert.equal(headlessZeroRes.ok, false);
  assert.equal(headlessZeroRes.hard, true);
  assert.equal(headlessZeroRes.reason, "VIEWPORT_HEADLESS_ZERO_CHROME");

  // Chromium Linux Wayland outerWidth/outerHeight === 0 with valid innerWidth/innerHeight MUST pass 0-FP
  const waylandZeroOuter = makeCleanRaw();
  waylandZeroOuter.m.gm = [0, 0, 1920, 960, 1920, 1080, 1, 1, 0, 0];
  assert.equal(
    evaluateBlindTelemetry(waylandZeroOuter, ticket, { ua: CHROME_UA }, profHard).ok,
    true,
    "Chromium Wayland outerWidth/outerHeight===0 with valid inner bounds MUST pass 0-FP",
  );

  // Background/prerendered 0x0 inner viewport defers as soft retry on hardened, stays hard on fortress
  const bgZeroInner = makeCleanRaw();
  bgZeroInner.m.gm = [0, 0, 0, 0, 1920, 1080, 1, 1, 0, 0];
  const bgZeroRes = evaluateBlindTelemetry(bgZeroInner, ticket, { ua: CHROME_UA }, profHard);
  assert.equal(bgZeroRes.ok, false);
  assert.equal(bgZeroRes.hard, false, "Transient 0x0 background/prerender viewport MUST soft-fail on hardened");
  assert.equal(bgZeroRes.reason, "VIEWPORT_GEOMETRY_ANOMALY");
  const bgZeroFort = evaluateBlindTelemetry(bgZeroInner, ticket, { ua: CHROME_UA }, resolveHardnessProfile("fortress"));
  assert.equal(bgZeroFort.ok, false);
  assert.equal(bgZeroFort.hard, true);

  // Negative viewport dimensions MUST still fail hard
  const negGeom = makeCleanRaw();
  negGeom.m.gm = [-1, 720, 1280, 640, 1920, 1080, 1, 1, 0, 0];
  const negGeomRes = evaluateBlindTelemetry(negGeom, ticket, { ua: CHROME_UA }, profHard);
  assert.equal(negGeomRes.ok, false);
  assert.equal(negGeomRes.hard, true);
  assert.equal(negGeomRes.reason, "VIEWPORT_GEOMETRY_ANOMALY");

  // C) Windows ANGLE HLSL first-run shader compile Worker gap (~291ms) MUST pass in hardened,
  //    mild spike (700ms with clean drift) is soft-blocked, while huge stall (>1100ms) stays HARD-BLOCKED!
  const winAngle = makeCleanRaw();
  winAngle.w.wm = 291; winAngle.w.wt = 420; winAngle.m.mt = 410; winAngle.m.dt = 418;
  assert.equal(evaluateBlindTelemetry(winAngle, ticket, { ua: CHROME_UA }, profHard).ok, true, "291ms ANGLE compile gap MUST pass");
  const mildGap = makeCleanRaw();
  mildGap.w.wm = 700; mildGap.w.wt = 740; mildGap.m.mt = 720; mildGap.m.dt = 735;
  const mildGapRes = evaluateBlindTelemetry(mildGap, ticket, { ua: CHROME_UA }, profHard);
  assert.equal(mildGapRes.ok, false);
  assert.equal(mildGapRes.hard, false, "Mild CPU gap with clean drift should soft-fail, not instant IP-ban");
  const hugeGap = makeCleanRaw();
  hugeGap.w.wm = 1500; hugeGap.w.wt = 900; hugeGap.m.mt = 880; hugeGap.m.dt = 895;
  const hugeGapRes = evaluateBlindTelemetry(hugeGap, ticket, { ua: CHROME_UA }, profHard);
  assert.equal(hugeGapRes.ok, false);
  assert.equal(hugeGapRes.hard, true, "Severe Worker gap stall MUST still hard-ban");

  // D) Windows 125% DPI (dm skipped) + mild +/-2 privacy farbling on Canvas2D MUST pass (no WITNESS_INSUFFICIENT),
  //    while stubbed/missing witnesses remain HARD-BLOCKED and poisoned Canvas (>10) stays HARD-BLOCKED!
  const braveWin = makeCleanRaw();
  braveWin.m.c2 = ["", 2, 0];
  braveWin.m.gl[0] = ""; braveWin.m.gl[1] = 2;
  braveWin.m.ad = ["", 0, 0];
  braveWin.m.dm = ["", -1, -1];
  assert.equal(evaluateBlindTelemetry(braveWin, ticket, { ua: CHROME_UA }, profHard).ok, true, "Privacy-farbled Canvas/WebGL on 125% DPI Windows MUST pass");
  const allStubbed = makeCleanRaw();
  allStubbed.m.c2 = ["", -1, 0]; allStubbed.m.gl = ["", -1, "", "", -1, null, null]; allStubbed.m.ad = ["", 0, 0]; allStubbed.m.dm = ["", -1, -1];
  const allStubbedRes = evaluateBlindTelemetry(allStubbed, ticket, { ua: CHROME_UA }, profHard);
  assert.equal(allStubbedRes.ok, false);
  assert.equal(allStubbedRes.hard, true);
  assert.equal(allStubbedRes.reason, "WITNESS_INSUFFICIENT");

  // E) Search index crawler regex matches Googlebot/Bingbot without matching AI scrapers
  const { SEARCH_INDEX_CRAWLER_RE, isAiCrawlerRequest } = require("../src/index.js");
  assert.equal(SEARCH_INDEX_CRAWLER_RE.test("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"), true);
  assert.equal(SEARCH_INDEX_CRAWLER_RE.test("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)"), true);
  assert.equal(SEARCH_INDEX_CRAWLER_RE.test("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0"), false);
  assert.equal(isAiCrawlerRequest({ "user-agent": "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0" }), true);

  // F) Security invariants: (1) positive Worker GPU timing contradicts WebGL unavailability -> HARD-BLOCKED;
  //    (2) a soft worker-gap or extreme-outer viewport finding MUST NEVER mask a later hard failure (WebDriver/CDP/SwiftShader)!
  const forgedNoGl = JSON.parse(JSON.stringify(noGlRaw));
  forgedNoGl.w.wg = 30; // Worker saw 30ms GPU run while main thread stripped m.gl!
  const forgedNoGlRes = evaluateBlindTelemetry(forgedNoGl, ticket, { ua: CHROME_UA }, profHard);
  assert.equal(forgedNoGlRes.ok, false, "Positive Worker GPU timing MUST defeat WebGL-unavailable exemption");
  assert.equal(forgedNoGlRes.hard, true);
  const softMaskHardGap = JSON.parse(JSON.stringify(mildGap));
  softMaskHardGap.m.wd = 1;
  const softMaskHardGapRes = evaluateBlindTelemetry(softMaskHardGap, ticket, { ua: CHROME_UA }, profHard);
  assert.equal(softMaskHardGapRes.ok, false);
  assert.equal(softMaskHardGapRes.hard, true, "Mild worker gap MUST NOT mask later WEBDRIVER_ACTIVE hard failure");
  assert.equal(softMaskHardGapRes.reason, "WEBDRIVER_ACTIVE");
  const softMaskHardGeom = makeCleanRaw();
  softMaskHardGeom.m.gm = [7000, 1000, 1440, 812, 1920, 1080, 1, 1, 0, 0]; // soft extremeOuter
  softMaskHardGeom.m.gl[6] = [0, 0, 0, 255]; // later hard shader mismatch
  const softMaskHardGeomRes = evaluateBlindTelemetry(softMaskHardGeom, ticket, { ua: CHROME_UA }, profHard);
  assert.equal(softMaskHardGeomRes.ok, false);
  assert.equal(softMaskHardGeomRes.hard, true, "Soft extremeOuter viewport MUST NOT mask later shader mismatch hard failure");
  assert.ok(softMaskHardGeomRes.reason.startsWith("WEBGL_SHADER_WITNESS2_MISMATCH"));

  // 4) Engine hardness option & CLI help flags check
  const engHard = createProxySnareEngine({ secret: Buffer.alloc(32, 0x42), hardness: "hardened" });
  assert.ok(engHard.rateLimiter);
  assert.equal(engHard.rateLimiter.profile.level, "hardened");

  const helpOut = execFileSync(process.execPath, [path.resolve(__dirname, "../bin/proxysnare.js"), "--help"], { encoding: "utf8" });
  assert.ok(helpOut.includes("--hardness"));
  assert.ok(helpOut.includes("--ban-file"));
  assert.ok(helpOut.includes("--ban-schedule"));
  assert.ok(helpOut.includes("--subnet-threshold"));
  assert.ok(helpOut.includes("--tarpit-ms"));
});
