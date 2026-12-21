"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");

const {
  createProxySnareEngine,
  createUnifiedShield,
  createTrialRateLimiter,
} = require("../src/index.js");

const {
  vm,
  CHROME_UA,
  makeBrowserHeaders,
} = require("./helpers.js");

test("69. Round-2 Hardening: progressive multi-trial rate limiter utility, maxRequestsPerSession=1, scriptPaths Referer/Sec-CH-UA/Wappalyzer 0-FP, honeytrap IP lockouts & zero telltale guard strings", async () => {
  const { createTrialRateLimiter, computeDynamicPowBits, DEFAULT_LOCKOUT_SCHEDULE_MS } = require("../src/rate-limit.js");
  const rootMod = require("../src/index.js");
  const veilbreak = require("../../veilbreak/src/index.js");

  assert.strictEqual(rootMod.createTrialRateLimiter, createTrialRateLimiter);
  assert.strictEqual(rootMod.computeDynamicPowBits, computeDynamicPowBits);
  assert.strictEqual(rootMod.DEFAULT_LOCKOUT_SCHEDULE_MS, DEFAULT_LOCKOUT_SCHEDULE_MS);
  assert.equal(computeDynamicPowBits(14, 2, { stepBits: 2, maxBits: 18 }), 18);

  // 1) Engine maxRequestsPerSession: 1 burns session immediately after first valid request
  const singleEng = createProxySnareEngine({
    mode: "strict",
    secret: "round2-single-use-session-secret-32b!",
    protectedPaths: ["/__vibeslayer/lease"],
    maxRequestsPerSession: 1,
    requireSignedContext: false,
  });
  const sess1 = singleEng.issueSession({ ip: "127.0.0.1", userAgent: CHROME_UA });
  const ts1 = String(Date.now());
  const proof1 = singleEng.signRequest({
    sessionKeyHex: sess1.sessionKeyHex,
    method: "POST",
    pathWithQuery: "/__vibeslayer/lease",
    seq: 1,
    ts: ts1,
    nonce: "single_nonce_001",
    canary: sess1.canary,
    bodyBytes: Buffer.from("{}"),
  });
  const ev1 = singleEng.inspectRequest({
    method: "POST",
    url: "/__vibeslayer/lease",
    ip: "127.0.0.1",
    headers: makeBrowserHeaders({
      "sec-fetch-site": "same-origin",
      "sec-fetch-mode": "cors",
      "sec-fetch-dest": "empty",
      "x-ps-session": sess1.sessionId,
      "x-ps-seq": "1",
      "x-ps-ts": ts1,
      "x-ps-nonce": "single_nonce_001",
      "x-ps-canary": sess1.canary,
      "x-ps-proof": proof1,
    }),
    rawBody: Buffer.from("{}"),
  });
  assert.equal(ev1.blocked, false, `First lease request MUST pass (reasons=${JSON.stringify(ev1.reasons)})`);
  assert.equal(ev1.nextCanary, null, "Burned single-use session MUST NOT rotate nextCanary");

  // Second request on the same session MUST be rejected (session was burned!)
  const ts2 = String(Date.now());
  const proof2 = singleEng.signRequest({
    sessionKeyHex: sess1.sessionKeyHex,
    method: "POST",
    pathWithQuery: "/__vibeslayer/lease",
    seq: 2,
    ts: ts2,
    nonce: "single_nonce_002",
    canary: sess1.canary,
    bodyBytes: Buffer.from("{}"),
  });
  const ev2 = singleEng.inspectRequest({
    method: "POST",
    url: "/__vibeslayer/lease",
    ip: "127.0.0.1",
    headers: makeBrowserHeaders({
      "sec-fetch-site": "same-origin",
      "sec-fetch-mode": "cors",
      "sec-fetch-dest": "empty",
      "x-ps-session": sess1.sessionId,
      "x-ps-seq": "2",
      "x-ps-ts": ts2,
      "x-ps-nonce": "single_nonce_002",
      "x-ps-canary": sess1.canary,
      "x-ps-proof": proof2,
    }),
    rawBody: Buffer.from("{}"),
  });
  assert.equal(ev2.blocked, true, "Second request on maxRequestsPerSession:1 session MUST be blocked!");
  assert.ok(ev2.reasons.some((r) => r.code === "REPEATER_UNKNOWN_OR_EXPIRED_SESSION"));

  // 2) Full Unified Shield: scriptPaths, requireScriptReferer, requireScriptSecChUa, Wappalyzer 0-FP, honeytrap IP lockouts & zero telltale guard strings
  const origin = http.createServer((req, res) => {
    if (req.url && req.url.startsWith("/__vibeslayer/loader.js")) {
      res.writeHead(200, { "Content-Type": "application/javascript; charset=utf-8" });
      res.end("console.log('loader');");
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end("<!doctype html><html><head><title>R2</title></head><body><div id='app'></div></body></html>");
  });
  await new Promise((r) => origin.listen(0, "127.0.0.1", r));
  const closeOrigin = () =>
    new Promise((resolve) => {
      if (typeof origin.closeAllConnections === "function") origin.closeAllConnections();
      origin.close(() => resolve());
    });
  let shield = null;
  try {
    shield = createUnifiedShield({
      target: `http://127.0.0.1:${origin.address().port}`,
      veilbreak,
      mode: "strict",
      basePath: "/_s",
      veilbreakBasePath: "/_v",
      protectedPaths: ["/__vibeslayer/lease"],
      trustProxy: ["127.0.0.1"],
      secret: "round2-unified-hardening-secret-32b!",
      sri: true,
      handshakePowBits: 8,
      stealthMode: true,
      disableBootEndpoint: true,
      disallowIframeBoot: true,
      enforceScriptFetchDest: true,
      requireScriptReferer: true,
      requireScriptSecChUa: true,
      scriptPaths: ["/__vibeslayer/loader.js"],
      maxRequestsPerSession: 1,
      violationQuarantine: true,
      trialRateLimit: { uaLockoutThreshold: 2, ipHardThreshold: 3, maxTrialsPerWindow: 5, lockoutScheduleMs: [30_000, 120_000] },
      exposeDebugHeaders: false,
      veilbreakOptions: { autoBlockPage: false, requireFetchMetadata: true },
    });
    await shield.listen(0, "127.0.0.1");
    const port = shield.server.address().port;

    const sendReq = (p, headers = {}, method = "GET") =>
      new Promise((resolve, reject) => {
        const r = http.request({ host: "127.0.0.1", port, path: p, method, headers }, (res) => {
          const ch = [];
          res.on("data", (c) => ch.push(c));
          res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(ch).toString("utf8") }));
        });
        r.on("error", reject);
        r.end();
      });

    const chromeUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36";
    const ffUa = "Mozilla/5.0 (X11; Linux x86_64; rv:136.0) Gecko/20100101 Firefox/136.0";
    const hostHdr = `127.0.0.1:${port}`;
    const refHdr = `https://${hostHdr}/`;

    // Real Chrome <script> load on /_s/guard.js & /__vibeslayer/loader.js passes; ZERO telltale strings in stealth guard.js
    const gChrome = await sendReq(`/_s/guard.js?v=${shield.guardVersion}`, {
      Host: hostHdr, "X-Forwarded-For": "198.51.100.1", "X-Forwarded-Proto": "https",
      "User-Agent": chromeUa, "Accept-Language": "en-US",
      "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "script",
      "Sec-CH-UA": '"Chromium";v="146"', Referer: refHdr,
    });
    assert.equal(gChrome.status, 200);
    new vm.Script(gChrome.body);
    for (const pat of ["ProxySnare", "VeilBreak", "PS_GUARD", "collectHandshakeProof", "data-ps-boot", "/boot", "C2D|", "AUD|", "GL|", "DOM|", "VB_HS_V4", "PS_ECDH_V2", "PS_HS_AUTH_V1"]) {
      assert.equal(gChrome.body.toLowerCase().includes(pat.toLowerCase()), false, `Stealth guard.js MUST NOT contain '${pat}'`);
    }

    const lChrome = await sendReq("/__vibeslayer/loader.js?v=4", {
      Host: hostHdr, "X-Forwarded-For": "198.51.100.1", "X-Forwarded-Proto": "https",
      "User-Agent": chromeUa, "Accept-Language": "en-US",
      "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "script",
      "Sec-CH-UA": '"Chromium";v="146"', Referer: refHdr,
    });
    assert.equal(lChrome.status, 200);

    // Real Firefox <script> load without Sec-CH-UA passes (0-FP!)
    const lFf = await sendReq("/__vibeslayer/loader.js?v=4", {
      Host: hostHdr, "X-Forwarded-For": "198.51.100.2", "X-Forwarded-Proto": "https",
      "User-Agent": ffUa, "Accept-Language": "en-US",
      "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "script",
      Referer: refHdr,
    });
    assert.equal(lFf.status, 200, "Firefox without Sec-CH-UA MUST stay 0-FP on scriptPaths");

    // Wappalyzer background/MV3 extension fetch() (Sec-Fetch-Dest: empty + Sec-Fetch-Site: same-origin OR none) gets 403 WITHOUT quarantining real user!
    for (const sfsVal of ["same-origin", "none", "same-origin", "none"]) {
      const wapp = await sendReq(`/_s/guard.js?v=${shield.guardVersion}`, {
        Host: hostHdr, "X-Forwarded-For": "198.51.100.1", "X-Forwarded-Proto": "https",
        "User-Agent": chromeUa, "Accept-Language": "en-US",
        "Sec-Fetch-Site": sfsVal, "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty",
        "Sec-CH-UA": '"Chromium";v="146"', Referer: refHdr,
      });
      assert.equal(wapp.status, 403);
    }
    assert.equal(shield.engine.isQuarantined({ ip: "198.51.100.1", userAgent: chromeUa }), false, "Wappalyzer Sec-Fetch-Dest:empty MUST NOT quarantine real user");

    // Spoofed curl missing Referer OR missing Sec-CH-UA on Chrome HTTPS is blocked 403 AND counts as probe strikes!
    const curlNoRef = await sendReq("/__vibeslayer/loader.js", {
      Host: hostHdr, "X-Forwarded-For": "203.0.113.88", "X-Forwarded-Proto": "https",
      "User-Agent": chromeUa, "Accept-Language": "en-US",
      "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "script",
      "Sec-CH-UA": '"Chromium";v="146"',
    });
    assert.equal(curlNoRef.status, 403, "Spoofed script request missing Referer MUST be blocked");

    const curlNoCh = await sendReq(`/_s/guard.js?v=${shield.guardVersion}`, {
      Host: hostHdr, "X-Forwarded-For": "203.0.113.88", "X-Forwarded-Proto": "https",
      "User-Agent": chromeUa, "Accept-Language": "en-US",
      "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "script",
      Referer: refHdr,
    });
    assert.equal(curlNoCh.status, 403, "Spoofed Chrome HTTPS script request missing Sec-CH-UA MUST be blocked");

    // Honeytrap endpoints (/_s/init, /_v/health, /__proxysnare/boot) return 404 AND trigger IP-wide lockout on the 3rd strike!
    const h1 = await sendReq("/_s/init", { Host: hostHdr, "X-Forwarded-For": "203.0.113.99", "User-Agent": "probe-1" });
    const h2 = await sendReq("/_v/health", { Host: hostHdr, "X-Forwarded-For": "203.0.113.99", "User-Agent": "probe-2" });
    assert.equal(h1.status, 404);
    assert.equal(h2.status, 404);
    assert.equal(shield.engine.isQuarantined({ ip: "203.0.113.99", userAgent: chromeUa }), false, "IP MUST NOT lock out before the 3rd honeytrap strike");
    const h3 = await sendReq("/__proxysnare/boot", { Host: hostHdr, "X-Forwarded-For": "203.0.113.99", "User-Agent": "probe-3" });
    assert.equal(h3.status, 404);
    assert.equal(shield.engine.isQuarantined({ ip: "203.0.113.99", userAgent: chromeUa }), true, "3 honeytrap probes MUST trigger IP-wide lockout across all UAs!");

    // Once IP-locked, even a fully valid <script> request from that IP gets 403!
    const blockedAfterTrap = await sendReq("/__vibeslayer/loader.js", {
      Host: hostHdr, "X-Forwarded-For": "203.0.113.99", "X-Forwarded-Proto": "https",
      "User-Agent": chromeUa, "Accept-Language": "en-US",
      "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "script",
      "Sec-CH-UA": '"Chromium";v="146"', Referer: refHdr,
    });
    assert.equal(blockedAfterTrap.status, 403, "IP-locked client MUST be blocked on scriptPaths even with valid headers");
  } finally {
    if (shield) await shield.close().catch(() => {});
    await closeOrigin();
  }
});

test("1. Repeat UA offender retains tier-based PoW escalation after UA lockout expires (effUaLevel)", () => {
  const rl = createTrialRateLimiter({
    windowMs: 60_000,
    uaLockoutThreshold: 2,
    ipHardThreshold: 5,
    maxTrialsPerWindow: 10,
    lockoutScheduleMs: [5_000, 15_000, 60_000],
    powStepBits: 2,
    maxPowBits: 18,
  });

  const ip = "198.51.100.10";
  const uaOffender = "Mozilla/5.0 Offender/1.0";
  const uaClean = "Mozilla/5.0 CleanNatUser/1.0";
  const t = 1_000_000;

  // First two soft failures trigger Tier-1 UA lockout and reset uaStrikes to 0 while keeping uaTier=1
  assert.equal(rl.recordFailure({ ip, userAgent: uaOffender, hard: false, weight: 1, now: t }).blocked, false);
  const lock1 = rl.recordFailure({ ip, userAgent: uaOffender, hard: false, weight: 1, now: t + 100 });
  assert.equal(lock1.blocked, true);
  assert.equal(lock1.scope, "ua");
  assert.equal(lock1.tier, 1);
  assert.equal(lock1.lockoutMs, 5_000);

  // After Tier-1 lockout expires (still within uaState TTL), uaStrikes is 0 but uaTier is 1 -> PoW MUST stay elevated
  const tAfter1 = t + 6_000;
  const st1 = rl.check({ ip, userAgent: uaOffender, now: tAfter1 });
  assert.equal(st1.allowed, true);
  assert.equal(st1.uaStrikes, 0);
  assert.equal(st1.tier, 1);
  assert.equal(st1.extraPowBits, 2, "Repeat UA offender must not drop back to base PoW after lockout expiry");
  assert.equal(rl.computePowBits(12, { ip, userAgent: uaOffender, now: tAfter1 }), 14);

  // Distinct clean UA behind the same NAT IP must not inherit UA-scoped PoW penalty
  const stClean = rl.check({ ip, userAgent: uaClean, now: tAfter1 });
  assert.equal(stClean.allowed, true);
  assert.equal(stClean.extraPowBits, 0);
  assert.equal(rl.computePowBits(12, { ip, userAgent: uaClean, now: tAfter1 }), 12);
});

test("2. IP-ban escalation clears UA strike/trial counters so post-ban state is not polluted", () => {
  const rl = createTrialRateLimiter({
    windowMs: 60_000,
    uaLockoutThreshold: 3,
    ipHardThreshold: 1,
    maxTrialsPerWindow: 10,
    lockoutScheduleMs: [5_000, 15_000],
    powStepBits: 2,
    maxPowBits: 18,
  });

  const ip = "203.0.113.42";
  const ua = "Mozilla/5.0 Probe/2.0";
  const t = 2_000_000;

  // Soft failure leaves uaStrikes=1, then hard failure triggers IP-wide ban (tier=1)
  assert.equal(rl.recordFailure({ ip, userAgent: ua, hard: false, weight: 1, now: t }).blocked, false);
  const ipLock = rl.recordFailure({ ip, userAgent: ua, hard: true, weight: 2, now: t + 100 });
  assert.equal(ipLock.blocked, true);
  assert.equal(ipLock.scope, "ip");
  assert.equal(ipLock.tier, 1);
  assert.equal(ipLock.uaStrikes, 3);

  // Once the 5s IP ban expires (still within 60s windowMs), uaStrikes MUST have been cleared to 0
  const tAfter = t + 6_000;
  const st = rl.check({ ip, userAgent: ua, now: tAfter });
  assert.equal(st.allowed, true);
  assert.equal(st.uaStrikes, 0, "IP-ban escalation must clear stored uaStrikes");
  assert.equal(st.tier, 1);
  assert.equal(st.extraPowBits, 2, "Post-IP-ban PoW should reflect ipTier=1 (2 bits), not stale uaStrikes");

  // A subsequent single soft failure must start cleanly from uaStrikes=1 rather than firing a stale UA lockout
  const postSoft = rl.recordFailure({ ip, userAgent: ua, hard: false, weight: 1, now: tAfter + 100 });
  assert.equal(postSoft.blocked, false);
  assert.equal(postSoft.scope, "none");
  assert.equal(postSoft.uaStrikes, 1);

  // Escalate IP to Tier 2, wait for ban expiry, then ensure a single soft strike does not lower PoW below ipTier=2
  const ipLock2 = rl.recordFailure({ ip, userAgent: ua, hard: true, weight: 2, now: tAfter + 200 });
  assert.equal(ipLock2.blocked, true);
  assert.equal(ipLock2.scope, "ip");
  assert.equal(ipLock2.tier, 2);
  const tAfter2 = tAfter + 200 + 16_000;
  assert.equal(rl.check({ ip, userAgent: ua, now: tAfter2 }).extraPowBits, 4);
  const postSoft2 = rl.recordFailure({ ip, userAgent: ua, hard: false, weight: 1, now: tAfter2 + 100 });
  assert.equal(postSoft2.blocked, false);
  assert.equal(
    rl.check({ ip, userAgent: ua, now: tAfter2 + 200 }).extraPowBits,
    4,
    "Single soft strike (uaStrikes=1) must not reduce PoW below higher ipTier=2"
  );
});

test("3. Repeat UA offender escalates immediately to next lockout tier on single failure (nextUaTier > 0)", () => {
  const rl = createTrialRateLimiter({
    windowMs: 60_000,
    uaLockoutThreshold: 2,
    ipHardThreshold: 5,
    maxTrialsPerWindow: 10,
    lockoutScheduleMs: [5_000, 15_000, 60_000],
    powStepBits: 2,
    maxPowBits: 18,
  });

  const ip = "198.51.100.77";
  const uaOffender = "Mozilla/5.0 RepeatUA/1.0";
  const uaPeer = "Mozilla/5.0 PeerUA/1.0";
  const t = 3_000_000;

  // Reach Tier-1 UA lockout (2 soft strikes)
  assert.equal(rl.recordFailure({ ip, userAgent: uaOffender, hard: false, weight: 1, now: t }).blocked, false);
  const lock1 = rl.recordFailure({ ip, userAgent: uaOffender, hard: false, weight: 1, now: t + 100 });
  assert.equal(lock1.blocked, true);
  assert.equal(lock1.scope, "ua");
  assert.equal(lock1.tier, 1);
  assert.equal(lock1.lockoutMs, 5_000);

  // After Tier-1 expires, a SINGLE soft failure MUST immediately escalate to Tier-2 (15s)
  const tAfter1 = t + 6_000;
  assert.equal(rl.check({ ip, userAgent: uaOffender, now: tAfter1 }).allowed, true);
  const lock2 = rl.recordFailure({ ip, userAgent: uaOffender, hard: false, weight: 1, now: tAfter1 });
  assert.equal(lock2.blocked, true, "Repeat UA offender must lock out immediately on next failure");
  assert.equal(lock2.scope, "ua");
  assert.equal(lock2.tier, 2);
  assert.equal(lock2.lockoutMs, 15_000);

  // After Tier-2 expires, check PoW reflects tier=2 (4 extra bits), and next single failure escalates to Tier-3 (60s)
  const tAfter2 = tAfter1 + 16_000;
  const st2 = rl.check({ ip, userAgent: uaOffender, now: tAfter2 });
  assert.equal(st2.allowed, true);
  assert.equal(st2.extraPowBits, 4);
  const lock3 = rl.recordFailure({ ip, userAgent: uaOffender, hard: false, weight: 1, now: tAfter2 });
  assert.equal(lock3.blocked, true);
  assert.equal(lock3.scope, "ua");
  assert.equal(lock3.tier, 3);
  assert.equal(lock3.lockoutMs, 60_000);

  // Peer UA on same NAT IP stays unaffected
  assert.equal(rl.check({ ip, userAgent: uaPeer, now: tAfter2 + 100 }).allowed, true);
});

test("4. Tier-2 advisory budget: per-UA cap, per-IP UA-rotation cap, non-reset on clean success, sliding window & fortress zero-tolerance", () => {
  const rl = createTrialRateLimiter({
    hardness: "hardened",
    windowMs: 60 * 60_000,
    advisoryWindowMs: 15 * 60_000,
    maxAdvisoriesPerUa: 2,
    maxAdvisoriesPerIp: 6,
    uaLockoutThreshold: 2,
    ipHardThreshold: 2,
    maxTrialsPerWindow: 4,
    lockoutScheduleMs: [60_000, 300_000],
  });
  const t0 = 5_000_000;
  const ip = "198.51.100.88";
  const ua = "Mozilla/5.0 Human/1.0";

  // 1st and 2nd advisories pass with PoW step-up (+2 bits)
  const r1 = rl.recordAdvisory({ ip, userAgent: ua, reason: "MILD_DRIFT", now: t0 });
  assert.equal(r1.allowed, true);
  assert.equal(r1.uaAdvisories, 1);
  const c1 = rl.check({ ip, userAgent: ua, now: t0 + 1_000 });
  assert.equal(c1.allowed, true);
  assert.equal(c1.uaAdvisories, 1);
  assert.equal(c1.extraPowBits, 2);

  const r2 = rl.recordAdvisory({ ip, userAgent: ua, reason: "MILD_GAP", now: t0 + 2_000 });
  assert.equal(r2.allowed, true);
  assert.equal(r2.uaAdvisories, 2);

  // Clean recordSuccess MUST NOT reset advisories (closes alternating clean/advisory farming!)
  assert.equal(rl.recordSuccess({ ip, userAgent: ua, now: t0 + 3_000 }), true);
  assert.equal(rl.check({ ip, userAgent: ua, now: t0 + 4_000 }).uaAdvisories, 2);

  // 3rd advisory exceeds budget -> denied + soft strike #1; 4th -> UA lockout!
  const r3 = rl.recordAdvisory({ ip, userAgent: ua, reason: "MILD_DRIFT", now: t0 + 5_000 });
  assert.equal(r3.allowed, false);
  assert.equal(r3.exceeded, true);
  assert.equal(r3.blocked, false);
  assert.equal(rl.check({ ip, userAgent: ua, now: t0 + 6_000 }).uaStrikes, 1);

  const r4 = rl.recordAdvisory({ ip, userAgent: ua, reason: "MILD_DRIFT", now: t0 + 7_000 });
  assert.equal(r4.allowed, false);
  assert.equal(r4.blocked, true);
  assert.equal(r4.scope, "ua");

  // While banned, recordAdvisory fails closed without re-counting
  const rBanned = rl.recordAdvisory({ ip, userAgent: ua, reason: "MILD_DRIFT", now: t0 + 8_000 });
  assert.equal(rBanned.allowed, false);
  assert.equal(rBanned.blocked, true);
  assert.equal(rBanned.scope, "ua");

  // After UA lockout expires, repeat offender (uaTier > 0) gets ZERO advisory allowance
  const rPostBan = rl.recordAdvisory({ ip, userAgent: ua, reason: "MILD_DRIFT", now: t0 + 70_000 });
  assert.equal(rPostBan.allowed, false);
  assert.equal(rPostBan.exceeded, true);
  assert.equal(rPostBan.blocked, true);

  // UA rotation from a single IP cannot farm unlimited advisories (capped at maxAdvisoriesPerIp = 6)
  const ipRot = "198.51.100.89";
  for (let i = 0; i < 3; i++) {
    const rotUa = `Mozilla/5.0 Rot/${i}`;
    assert.equal(rl.recordAdvisory({ ip: ipRot, userAgent: rotUa, reason: "ZERO_INNER", now: t0 + i * 100 }).allowed, true);
    assert.equal(rl.recordAdvisory({ ip: ipRot, userAgent: rotUa, reason: "ZERO_INNER", now: t0 + i * 100 + 10 }).allowed, true);
  }
  // 7th advisory from 4th fresh UA on the same IP MUST exceed per-IP budget!
  const rot7 = rl.recordAdvisory({ ip: ipRot, userAgent: "Mozilla/5.0 Rot/3", reason: "ZERO_INNER", now: t0 + 500 });
  assert.equal(rot7.allowed, false);
  assert.equal(rot7.exceeded, true);

  // Sliding expiry: after advisoryWindowMs elapses without new advisories, clean user resets naturally
  const ipExp = "198.51.100.90";
  assert.equal(rl.recordAdvisory({ ip: ipExp, userAgent: ua, reason: "MILD_DRIFT", now: t0 }).allowed, true);
  assert.equal(rl.check({ ip: ipExp, userAgent: ua, now: t0 + 16 * 60_000 }).uaAdvisories, 0);
  assert.equal(rl.check({ ip: ipExp, userAgent: ua, now: t0 + 16 * 60_000 }).extraPowBits, 0);

  // Fortress profile grants ZERO advisory passes
  const rlFort = createTrialRateLimiter({ hardness: "fortress" });
  assert.equal(rlFort.maxAdvisoriesPerUa, 0);
  assert.equal(rlFort.maxAdvisoriesPerIp, 0);
  const f1 = rlFort.recordAdvisory({ ip: "198.51.100.91", userAgent: ua, reason: "MILD_DRIFT", now: t0 });
  assert.equal(f1.allowed, false);
  assert.equal(f1.exceeded, true);
  assert.equal(f1.blocked, true);

  // Active IP hard strike tightens per-IP advisory cap to 2, and ipAdvisories>=2 steps up PoW for fresh UAs
  const rlTight = createTrialRateLimiter({
    hardness: "hardened",
    ipHardThreshold: 2,
    maxAdvisoriesPerUa: 2,
    maxAdvisoriesPerIp: 6,
  });
  rlTight.recordFailure({ ip: "198.51.100.92", userAgent: "UA-BOT", hard: true, reason: "TIER1", now: t0 });
  assert.equal(rlTight.recordAdvisory({ ip: "198.51.100.92", userAgent: "UA-A", reason: "GAP", now: t0 + 10 }).allowed, true);
  assert.equal(rlTight.recordAdvisory({ ip: "198.51.100.92", userAgent: "UA-B", reason: "GAP", now: t0 + 20 }).allowed, true);
  assert.ok(rlTight.check({ ip: "198.51.100.92", userAgent: "UA-C", now: t0 + 30 }).extraPowBits >= 2);
  const tight3 = rlTight.recordAdvisory({ ip: "198.51.100.92", userAgent: "UA-C", reason: "GAP", now: t0 + 40 });
  assert.equal(tight3.allowed, false);
  assert.equal(tight3.exceeded, true);

  // NaN / Infinity / negative timestamps fail closed WITHOUT deleting active bans
  const rlTs = createTrialRateLimiter({ hardness: "hardened", lockoutScheduleMs: [60_000] });
  rlTs.ban({ ip: "198.51.100.93", ttlMs: 60_000, now: t0 });
  assert.equal(rlTs.check({ ip: "198.51.100.93", now: Number.NaN }).blocked, true);
  assert.equal(rlTs.check({ ip: "198.51.100.93", now: Number.POSITIVE_INFINITY }).blocked, true);
  assert.equal(rlTs.check({ ip: "198.51.100.93", now: -100 }).blocked, true);
  assert.equal(rlTs.recordAdvisory({ ip: "198.51.100.93", now: Number.NaN }).allowed, false);
  // Active ban MUST still be intact after invalid-timestamp probes!
  assert.equal(rlTs.check({ ip: "198.51.100.93", now: t0 + 1_000 }).blocked, true);
  assert.equal(rlTs.check({ ip: "198.51.100.93", now: t0 + 1_000 }).scope, "ip");

  // Blank strings / booleans / null options never coerce to 0 (fortress/disable-PoW trap),
  // and valid advisoryWindowMs values clamp cleanly to [1000, windowMs].
  const rlBlank = createTrialRateLimiter({
    hardness: "hardened",
    windowMs: 3_600_000,
    maxAdvisoriesPerUa: "",
    maxAdvisoriesPerIp: "   ",
    advisoryWindowMs: 500,
    powStepBits: false,
  });
  assert.equal(rlBlank.maxAdvisoriesPerUa, 2);
  assert.equal(rlBlank.maxAdvisoriesPerIp, 6);
  assert.equal(rlBlank.advisoryWindowMs, 1_000);
  const rlAdvCap = createTrialRateLimiter({ windowMs: 60_000, advisoryWindowMs: 999_999 });
  assert.equal(rlAdvCap.advisoryWindowMs, 60_000);
  const rlAdvInvalid = createTrialRateLimiter({ windowMs: 3_600_000, advisoryWindowMs: "" });
  assert.equal(rlAdvInvalid.advisoryWindowMs, 900_000);
  const rlNull = createTrialRateLimiter(null);
  assert.equal(rlNull.check(null).allowed, true);
  assert.equal(rlNull.recordAdvisory(null).allowed, true);

  // Tier-preserving eviction: advisory churn at capacity MUST NOT evict tier>0 repeat offenders!
  const rlCap = createTrialRateLimiter({
    hardness: "hardened",
    maxEntries: 64,
    ipHardThreshold: 1,
    lockoutScheduleMs: [1_000, 60_000],
  });
  rlCap.recordFailure({ ip: "198.51.100.200", userAgent: ua, hard: true, reason: "REPEAT", now: t0 });
  assert.equal(rlCap.check({ ip: "198.51.100.200", userAgent: ua, now: t0 + 2_000 }).tier, 1);
  for (let i = 1; i <= 80; i++) {
    rlCap.recordAdvisory({ ip: `198.51.101.${i}`, userAgent: ua, reason: "CHURN", now: t0 + 2_000 + i });
  }
  assert.equal(
    rlCap.check({ ip: "198.51.100.200", userAgent: ua, now: t0 + 3_000 }).tier,
    1,
    "Advisory churn at maxEntries MUST NOT evict tier>0 repeat-offender ipState memory!",
  );
});
