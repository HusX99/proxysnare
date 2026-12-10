"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const ps = require("../src/index.js");

function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

test("1. Runtime exports & package.json subpaths match .d.ts declarations 1:1", () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, "../package.json"), "utf8"));
  for (const [subpath, entry] of Object.entries(pkg.exports)) {
    if (subpath === "./package.json") continue;
    assert.ok(fs.existsSync(path.join(__dirname, "..", entry.default)), `Missing JS subpath ${entry.default}`);
    assert.ok(fs.existsSync(path.join(__dirname, "..", entry.types)), `Missing .d.ts subpath ${entry.types}`);
  }
  const dtsFiles = [
    "presets.d.ts",
    "detector.d.ts",
    "middleware.d.ts",
    "browser-guard.d.ts",
    "unified.d.ts",
    "nl.d.ts",
    "rate-limit.d.ts",
    "polymorphic.d.ts",
  ];
  const declared = new Set();
  for (const f of dtsFiles) {
    const src = fs.readFileSync(path.join(__dirname, "../src", f), "utf8");
    for (const m of src.matchAll(/^export\s+(?:declare\s+)?(?:const|function|let|var)\s+([A-Za-z0-9_$]+)/gm)) {
      declared.add(m[1]);
    }
  }
  for (const name of Object.keys(ps)) {
    assert.ok(declared.has(name), `Runtime export '${name}' missing from src/*.d.ts`);
  }
});

test("2. Deterministic fuzzing of path bypasses, IPv4-mapped IPv6 CIDR & fail-closed XFF", () => {
  const engine = ps.createProxySnareEngine({
    mode: "strict",
    protectedPaths: ["/api"],
    trustProxy: ["10.0.0.0/8", "::1/128"],
  });

  // Bypass variants MUST all be protected (including ///, /\, \/, http:///, and #/%23/%3f tails)
  const bypasses = [
    "//api/secret",
    "//evil.example/api/secret",
    "///evil.example/api/secret",
    "/\\evil.example/api/secret",
    "\\/evil.example/api/secret",
    "\\\\evil.example\\api\\secret",
    "//evil.example/api#frag",
    "//evil.example/api%23frag",
    "//evil.example/api%3fquery",
    "http:///evil.example/api/secret",
    "http:/\\evil.example/api/secret",
    "https:\\/evil.example/api/secret",
    "/public/..%20/api/secret",
    "/public/%2e%2e%20/api/secret",
    "/public/..%09/api/secret",
    "/API/v1/secret",
    "/api%00/secret",
    "/api;/secret",
  ];
  for (const u of bypasses) {
    assert.equal(engine.isPathProtected(u), true, `Must protect bypass URL: ${u}`);
  }

  // Deterministic fuzzing of normalizePathname & isPathProtected
  const rand = mulberry32(0x9501e001);
  const alphabet = ["/", "\\", ".", "%2e", "%20", "%2f", "%00", "?", "#", ";", "a", "p", "i", "x", ":"];
  for (let i = 0; i < 250; i++) {
    let u = "";
    const len = 1 + Math.floor(rand() * 20);
    for (let j = 0; j < len; j++) u += alphabet[Math.floor(rand() * alphabet.length)];
    const norm = ps.normalizePathname(u);
    assert.equal(typeof norm, "string");
    assert.ok(norm.startsWith("/"));
    assert.equal(typeof engine.isPathProtected(u), "boolean");
  }

  // Hex, full, bracketed, and zoned IPv6 canonicalization + leading-zero IPv4 rejection
  assert.equal(engine.trustedProxies.has("0:0:0:0:0:ffff:10.0.0.5"), true);
  assert.equal(engine.trustedProxies.has("::ffff:0a00:0005"), true);
  assert.equal(engine.trustedProxies.has("::1"), true);
  assert.equal(engine.trustedProxies.has("[::1]"), true);
  assert.equal(engine.trustedProxies.has("::1%lo"), true);
  assert.equal(
    engine.extractClientIp({
      socket: { remoteAddress: "0:0:0:0:0:ffff:10.0.0.5" },
      headers: { "x-forwarded-for": "198.51.100.44, [::1]" },
    }),
    "198.51.100.44"
  );
  // Malformed non-IP or leading-zero IPv4 XFF hop MUST fail closed to remoteAddress
  assert.equal(
    engine.extractClientIp({
      socket: { remoteAddress: "10.0.0.5" },
      headers: { "x-forwarded-for": "198.51.100.44, not-a-real-ip" },
    }),
    "10.0.0.5"
  );
  assert.equal(
    engine.extractClientIp({
      socket: { remoteAddress: "10.0.0.5" },
      headers: { "x-forwarded-for": "198.051.100.001" },
    }),
    "10.0.0.5"
  );
});

test("3. Polymorphic blind telemetry, kinematics, GPU coherence & capability cookie invariants", () => {
  assert.throws(() => ps.xorEncodeBytes(Buffer.from("hi"), Buffer.alloc(0)), RangeError);
  assert.throws(() => ps.xorEncodeBytes(Buffer.from("hi"), "string-not-buf"), RangeError);
  assert.equal(ps.decryptTelemetryBlob("dGVzdHRlc3R0ZXN0", Buffer.alloc(0)), null);
  assert.equal(ps.decryptTelemetryBlob("dGVzdHRlc3R0ZXN0", "string-not-buf"), null);

  // Capability cookie validation
  const capSecret = crypto.randomBytes(32);
  assert.throws(() => ps.signCapabilityCookie("", { ip: "1.2.3.4", uaHash: "aa", routeKey: "/" }), RangeError);
  const cVal = ps.signCapabilityCookie(capSecret, { ip: "198.51.100.1", uaHash: "abc123", routeKey: "/docs" });
  assert.equal(ps.verifyCapabilityCookie(capSecret, cVal, { ip: "198.51.100.1", uaHash: "abc123" }).ok, true);
  assert.equal(ps.verifyCapabilityCookie("", cVal, { ip: "198.51.100.1", uaHash: "abc123" }).ok, false);
  assert.equal(ps.verifyCapabilityCookie(capSecret, cVal, { ip: "198.51.100.1", uaHash: "abc123", now: Number.NaN }).ok, false);

  // Kinematics: short click dwell < 12 is soft strike (0-FP on MacBook tap-to-click); negative/NaN dwell is hard; omitted co fails on fortress Chromium desktop
  const shortClick = ps.verifyHumanKinematics({ k: "c", tr: 1, dw: 2, n: 5 });
  assert.equal(shortClick.ok, false);
  assert.equal(shortClick.hard, false);
  assert.equal(ps.verifyHumanKinematics({ k: "c", tr: 1, dw: -1, n: 1 }).hard, true);
  assert.equal(ps.verifyHumanKinematics({ k: "c", tr: 1, dw: 45, n: 1 }).ok, true);
  assert.equal(
    ps.verifyHumanKinematics(
      { k: "p", tr: 1, n: 12, pl: 140, sp: 240, md: 8, cv: 0.25 },
      { requireCoalescedPointer: true, isChromiumDesktop: true }
    ).ok,
    false
  );

  // Seeded kinematics fuzz never crashes
  const rand = mulberry32(0x9501e002);
  const kinds = ["p", "t", "w", "k", "c", "bad", ""];
  for (let i = 0; i < 150; i++) {
    const res = ps.verifyHumanKinematics({
      k: kinds[Math.floor(rand() * kinds.length)],
      tr: rand() < 0.8 ? 1 : 0,
      n: rand() < 0.2 ? Number.NaN : Math.floor(rand() * 20),
      pl: rand() < 0.2 ? Number.POSITIVE_INFINITY : rand() * 300,
      sp: rand() * 2000,
      md: rand() * 10,
      cv: rand(),
      dw: rand() * 50,
      tc: rand() < 0.5 ? 1 : 0,
      co: rand() < 0.3 ? undefined : Math.floor(rand() * 10),
      mv: Math.floor(rand() * 10),
    });
    assert.equal(typeof res.ok, "boolean");
  }

  // GPU coherence: API family mismatch (D3D11 vs Mesa) blocked; Optimus NVIDIA+Intel allowed (0-FP); missing timing blocked when required
  const expPx = [120, 130, 140, 255];
  assert.equal(
    ps.verifyWebglGpuCoherence({
      wr: "ANGLE (NVIDIA, Direct3D11 vs_5_0)",
      workerWr: "Mesa Intel(R) UHD Graphics 630",
      glMs: 12,
      glPx: expPx,
      expectedPx: expPx,
      blockSoftwareWebgl: true,
    }).reason,
    "WEBGL_WORKER_RENDERER_MISMATCH"
  );
  assert.equal(
    ps.verifyWebglGpuCoherence({
      wr: "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Direct3D11)",
      workerWr: "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11)",
      glMs: 12,
      glPx: expPx,
      expectedPx: expPx,
      blockSoftwareWebgl: true,
    }).ok,
    true
  );
  assert.equal(
    ps.verifyWebglGpuCoherence({
      wr: "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Direct3D11)",
      glMs: -1,
      workerGpuMs: -1,
      glPx: expPx,
      expectedPx: expPx,
      blockSoftwareWebgl: true,
      requireGpuTiming: true,
    }).reason,
    "WEBGL_GPU_TIMING_MISSING"
  );
  // NaN/null glMs with slow workerGpuMs MUST fail closed (cannot bypass via Math.max(NaN, 350)!)
  assert.equal(
    ps.verifyWebglGpuCoherence({
      wr: "ANGLE (NVIDIA, NVIDIA GeForce RTX 4090 Direct3D11)",
      glMs: Number.NaN,
      workerGpuMs: 350,
      glPx: expPx,
      expectedPx: expPx,
      blockSoftwareWebgl: true,
      requireGpuTiming: false,
    }).reason,
    "WEBGL_TIMING_TAMPER"
  );
  assert.equal(
    ps.verifyWebglGpuCoherence({
      wr: "ANGLE (NVIDIA, NVIDIA GeForce RTX 4090 Direct3D11)",
      glMs: null,
      workerGpuMs: -1,
      glPx: expPx,
      expectedPx: expPx,
      blockSoftwareWebgl: true,
      requireGpuTiming: true,
    }).reason,
    "WEBGL_GPU_TIMING_MISSING"
  );

  // evaluateBlindTelemetry rejects omitted dt / wm / gm / pl in hardened mode
  const store = ps.createPolymorphicTicketStore();
  const ticket = store.mint({ ip: "198.51.100.1", uaHash: "u1" });
  const ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36";
  const prof = ps.resolveHardnessProfile("hardened");
  const missingDt = ps.evaluateBlindTelemetry(
    {
      w: { wt: 40, wm: 10, ua, pl: "Linux x86_64", wd: 0, cdp: 0, sd: 1 },
      m: { mt: 40, nt: [1, 1, 0], if: [1, 1, 0, 0, 0, 0], gm: [1440, 900, 1440, 812, 1920, 1080, 1, 1, 0, 0], sv: ticket.expectedSvgLen, pl: "Linux x86_64" },
    },
    ticket,
    { ua },
    prof
  );
  assert.equal(missingDt.ok, false);
  assert.equal(missingDt.reason, "TIMING_FIELDS_MISSING");
});

test("4. Rate-limiter IPv6 ULA/persistence hardening, commented-out guard HTML & boot non-burning", () => {
  // IPv6 ULA and link-local must NOT collapse into /48 subnet bans
  assert.equal(ps.extractSubnetKey("fc00::1"), "");
  assert.equal(ps.extractSubnetKey("fd12:3456:789a::1"), "");
  assert.equal(ps.extractSubnetKey("fe80::1234"), "");
  assert.equal(ps.extractSubnetKey("2001:db8:abcd::1"), "2001:db8:abcd::/48");

  // Subnet ban/unban canonicalization + poisoned persistence file rejection
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ps-fuzz-rl-"));
  try {
    const poisoned = path.join(tmpDir, "poisoned.json");
    fs.writeFileSync(
      poisoned,
      JSON.stringify({
        v: 2,
        ipBans: [["198.51.100.9", { exp: "999999999999999", tier: 1 }]],
        subnetBans: [],
        ipState: [],
        subnetOffenders: [],
      })
    );
    const rl = ps.createTrialRateLimiter({ persistPath: poisoned, persistDebounceMs: 25 });
    assert.equal(rl.check({ ip: "198.51.100.9" }).allowed, true, "Non-number string exp MUST be rejected on hydration");
    assert.equal(rl.ban({ subnet: "garbage", ttlMs: 30_000 }).ok, false, "Invalid subnet string must fail cleanly");
    rl.ban({ subnet: "2001:0db8:0000::/48", ttlMs: 30_000 });
    assert.equal(rl.check({ ip: "2001:db8:0::99" }).blocked, true);
    rl.unban({ subnet: "2001:db8:0::/48" });
    assert.equal(rl.check({ ip: "2001:db8:0::99" }).allowed, true);
    rl.flush();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // Commented-out AND comment-stitched <script src="/__proxysnare/guard.js"> MUST NOT suppress injection,
  // while "<!--" inside quoted attributes or raw-text <script> MUST NOT hide an active guard script
  const commentedHtml = '<!doctype html><html><head><!-- <script src="/__proxysnare/guard.js"></script> --></head><body>hi</body></html>';
  const injected = ps.injectGuardIntoHtml(commentedHtml, "/__proxysnare");
  assert.notEqual(injected, commentedHtml);
  assert.match(injected, /<head><script src="\/__proxysnare\/guard\.js"><\/script><!--/);
  const stitchedHtml = '<!doctype html><html><head><scr<!-- -->ipt src="/__proxysnare/guard.js"></script></head><body>hi</body></html>';
  assert.notEqual(ps.injectGuardIntoHtml(stitchedHtml, "/__proxysnare"), stitchedHtml);
  const attrCommentHtml = '<!doctype html><html><head><div data-marker="<!--"></div><script src="/__proxysnare/guard.js"></script></head><body>hi</body></html>';
  assert.equal(ps.injectGuardIntoHtml(attrCommentHtml, "/__proxysnare"), attrCommentHtml);
  const inlineScriptCommentHtml = '<!doctype html><html><head><script>const x="<!--";</script><script src="/__proxysnare/guard.js"></script></head><body>hi</body></html>';
  assert.equal(ps.injectGuardIntoHtml(inlineScriptCommentHtml, "/__proxysnare"), inlineScriptCommentHtml);

  // Long percent-encoded whitespace path MUST stay strictly linear-time (no trailing-\s+ ReDoS)
  const wsEngine = ps.createProxySnareEngine({ paths: ["/api"] });
  const tWs = performance.now();
  assert.equal(wsEngine.isPathProtected("/api/" + "%20".repeat(4000) + "x"), true);
  assert.ok(performance.now() - tWs < 50, "Whitespace-heavy path expansion must remain O(N)");

  // Failed consumeBootChallenge (wrong IP/UA/PoW) MUST NOT burn legitimate client's boot token
  const eng = ps.createProxySnareEngine({ mode: "strict", handshakePowBits: 8 });
  const ua = "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0.0.0 Safari/537.36";
  const boot = eng.issueBootChallenge({ ip: "198.51.100.20", userAgent: ua });
  assert.equal(eng.consumeBootChallenge({ bootToken: boot.bootToken, powNonce: "bad", ip: "203.0.113.99", userAgent: ua }).ok, false);
  assert.equal(eng.consumeBootChallenge({ bootToken: boot.bootToken, powNonce: "bad", ip: "198.51.100.20", userAgent: "other-ua" }).ok, false);
  const validPow = ps.solvePowChallenge(eng.powPrefix, boot.challenge, boot.difficulty);
  assert.equal(eng.consumeBootChallenge({ bootToken: boot.bootToken, powNonce: validPow, ip: "198.51.100.20", userAgent: ua }).ok, true);
  // Second legitimate use IS burned as replay
  assert.equal(eng.consumeBootChallenge({ bootToken: boot.bootToken, powNonce: validPow, ip: "198.51.100.20", userAgent: ua }).ok, false);
});
