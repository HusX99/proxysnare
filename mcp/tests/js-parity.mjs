// SPDX-License-Identifier: Apache-2.0
// Verifies 100% live JS <-> Rust MCP parity for ProxySnare SECURITY_PRESETS,
// HARDNESS_PROFILES, sliding advisory budget & PoW step-up, 2-tier blind telemetry,
// Signal 1-3 request evaluation, live CLI flags, and live v2 bans.json disk format.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const { resolvePreset } = require("../../src/presets.js");
const {
  createTrialRateLimiter,
  resolveHardnessProfile,
  VALID_HARDNESS_LEVELS,
} = require("../../src/rate-limit.js");
const { createProxySnareEngine } = require("../../src/detector.js");
const {
  verifyWebglGpuCoherence,
  verifyHumanKinematics,
  isWorkerUaCoherent,
} = require("../../src/polymorphic.js");

const HERE = path.dirname(fileURLToPath(import.meta.url));
const MCP_DIR = path.resolve(HERE, "..");
const REPO_ROOT = path.resolve(MCP_DIR, "..");
const BIN =
  process.env.PROXYSNARE_MCP_BIN ||
  path.join(
    MCP_DIR,
    "target",
    "release",
    process.platform === "win32" ? "proxysnare-mcp.exe" : "proxysnare-mcp"
  );

function callMcp(requests, extraArgs = []) {
  const BATCH_SIZE = 24;
  const byId = new Map();
  for (let i = 0; i < requests.length; i += BATCH_SIZE) {
    const chunk = requests.slice(i, i + BATCH_SIZE);
    const init =
      [
        JSON.stringify({
          jsonrpc: "2.0",
          id: 0,
          method: "initialize",
          params: { protocolVersion: "2025-11-25" },
        }),
        JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
        ...chunk.map((r) => JSON.stringify(r)),
      ].join("\n") + "\n";

    const res = spawnSync(BIN, ["--root", MCP_DIR, ...extraArgs], {
      input: init,
      encoding: "utf8",
    });
    assert.equal(res.status, 0, `proxysnare-mcp failed: ${res.stderr}`);
    for (const line of res.stdout.trim().split("\n")) {
      const msg = JSON.parse(line);
      if (msg.id !== undefined) byId.set(msg.id, msg);
    }
  }
  return byId;
}

const reqs = [];
let id = 1;
const modes = ["off", "monitor", "balanced", "strict", "paranoid"];

for (const mode of modes) {
  reqs.push({
    jsonrpc: "2.0",
    id: id++,
    method: "tools/call",
    params: { name: "proxysnare_plan_deploy", arguments: { mode, hardness: "none" } },
  });
}

for (const level of VALID_HARDNESS_LEVELS) {
  reqs.push({
    jsonrpc: "2.0",
    id: id++,
    method: "tools/call",
    params: {
      name: "proxysnare_plan_deploy",
      arguments: {
        mode: "strict",
        hardness: level,
        trust_proxy: ["127.0.0.1", "10.0.0.0/8"],
        ban_file: "/var/lib/proxysnare/bans.json",
        pow_bits: 14,
      },
    },
  });
}

// Signal 1-3 request triage parity cases
const reqCases = [
  {
    label: "cors-preflight",
    method: "OPTIONS",
    path: "/api/orders",
    fromTrustedProxy: false,
    headers: {
      origin: "https://app.example.com",
      host: "api.example.com",
      "access-control-request-method": "POST",
      "sec-fetch-mode": "cors",
      "user-agent":
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36",
    },
  },
  {
    label: "cors-same-origin-xfh",
    method: "OPTIONS",
    path: "/api/orders",
    fromTrustedProxy: true,
    headers: {
      origin: "https://app.example.com:443",
      host: "127.0.0.1:8080",
      "x-forwarded-host": "app.example.com",
      "access-control-request-method": "POST",
      "sec-fetch-mode": "cors",
      "user-agent":
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36",
    },
  },
  {
    label: "absolute-form-uri",
    method: "GET",
    path: "http://api.example.com/api/orders",
    fromTrustedProxy: false,
    headers: {
      "user-agent": "curl/8.5.0",
    },
  },
  {
    label: "cl-te-smuggling",
    method: "POST",
    path: "/api/orders",
    fromTrustedProxy: false,
    headers: {
      "content-length": "10",
      "transfer-encoding": "chunked",
      "user-agent": "curl/8.5.0",
    },
  },
  {
    label: "burp-header-leak",
    method: "GET",
    path: "/api/profile",
    fromTrustedProxy: false,
    headers: {
      "x-burp-header": "1",
      "user-agent": "BurpSuite/2025",
    },
  },
  {
    label: "ai-crawler",
    method: "GET",
    path: "/api/catalog",
    fromTrustedProxy: false,
    headers: {
      "user-agent": "FirecrawlAgent/1.0",
    },
  },
  {
    label: "unprotected-health",
    method: "GET",
    path: "/healthz",
    fromTrustedProxy: false,
    headers: {
      "user-agent":
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36",
    },
  },
  {
    label: "protocol-relative-api-bypass",
    method: "GET",
    path: "//evil.com/api/orders",
    headers: {
      "user-agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36",
      "sec-fetch-site": "same-origin",
      "sec-fetch-mode": "cors",
    },
    fromTrustedProxy: false,
  },
  {
    label: "pre-collapse-space-dotdot-bypass",
    method: "GET",
    path: "/public/..%20/api/orders",
    headers: {
      "user-agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36",
      "sec-fetch-site": "same-origin",
      "sec-fetch-mode": "cors",
    },
    fromTrustedProxy: false,
  },
  {
    label: "split-override-header-cap-dos",
    method: "GET",
    path: "/public/home",
    headers: {
      "user-agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36",
      "x-original-url": "/a,/b,/c,/d,/e,/f,/g,/h",
      "x-rewrite-url": "/i,/j,/k,/l,/m,/n,/o,/p",
    },
    fromTrustedProxy: false,
  },
  {
    label: "invalid-origin-port-cors",
    method: "OPTIONS",
    path: "/api/orders",
    headers: {
      "user-agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36",
      host: "api.example.com",
      origin: "http://bad:notaport",
      "access-control-request-method": "POST",
      "sec-fetch-mode": "cors",
    },
    fromTrustedProxy: false,
  },
];

for (const mode of ["monitor", "balanced", "strict", "paranoid"]) {
  for (const rc of reqCases) {
    reqs.push({
      jsonrpc: "2.0",
      id: id++,
      method: "tools/call",
      params: {
        name: "proxysnare_triage_request",
        arguments: {
          mode,
          method: rc.method,
          path: rc.path,
          protected_paths: ["/api"],
          headers: rc.headers,
          from_trusted_proxy: rc.fromTrustedProxy,
        },
      },
    });
  }
}

// Sliding advisory budget + PoW step-up + WebGL/Kinematics/Worker UA telemetry parity
const adv1Id = id++;
reqs.push({
  jsonrpc: "2.0",
  id: adv1Id,
  method: "tools/call",
  params: {
    name: "proxysnare_triage_telemetry",
    arguments: {
      hardness: "hardened",
      user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/135.0.0.0",
      worker_total_ms: 40,
      main_total_ms: 40,
      date_total_ms: 40,
      worker_max_gap_ms: 10,
      webgl_unavailable: true,
      non_gl_witnesses_ok: 3,
      prior_ua_advisories: 0,
      prior_ip_advisories: 0,
    },
  },
});
const adv3Id = id++;
reqs.push({
  jsonrpc: "2.0",
  id: adv3Id,
  method: "tools/call",
  params: {
    name: "proxysnare_triage_telemetry",
    arguments: {
      hardness: "hardened",
      user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/135.0.0.0",
      worker_total_ms: 40,
      main_total_ms: 40,
      date_total_ms: 40,
      worker_max_gap_ms: 10,
      webgl_unavailable: true,
      non_gl_witnesses_ok: 3,
      prior_ua_advisories: 2,
      prior_ip_advisories: 2,
    },
  },
});
const relaxedHardId = id++;
reqs.push({
  jsonrpc: "2.0",
  id: relaxedHardId,
  method: "tools/call",
  params: {
    name: "proxysnare_triage_telemetry",
    arguments: {
      hardness: "relaxed",
      user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/135.0.0.0",
      webdriver: true,
      prior_ua_strikes: 0,
      prior_ip_hard_strikes: 0,
    },
  },
});
const gpuTamperId = id++;
reqs.push({
  jsonrpc: "2.0",
  id: gpuTamperId,
  method: "tools/call",
  params: {
    name: "proxysnare_triage_telemetry",
    arguments: {
      hardness: "hardened",
      user_agent: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
      gl_ms: 5,
      worker_gpu_ms: 400,
    },
  },
});
const workerUaDriftId = id++;
reqs.push({
  jsonrpc: "2.0",
  id: workerUaDriftId,
  method: "tools/call",
  params: {
    name: "proxysnare_triage_telemetry",
    arguments: {
      hardness: "hardened",
      user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/135.0.0.0",
      worker_user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0",
    },
  },
});
const kinWheelId = id++;
reqs.push({
  jsonrpc: "2.0",
  id: kinWheelId,
  method: "tools/call",
  params: {
    name: "proxysnare_triage_telemetry",
    arguments: {
      hardness: "hardened",
      user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/135.0.0.0",
      kinematics_kind: "w",
      kinematics_trusted: true,
      kinematics_moves: 1,
      kinematics_path_px: 2,
    },
  },
});

const byId = callMcp(reqs);
let cursor = 1;

// Live CLI --help flag inventory (every flag emitted by proxysnare_plan_deploy MUST exist!)
const helpOut = execFileSync(process.execPath, [path.join(REPO_ROOT, "bin", "proxysnare.js"), "--help"], {
  encoding: "utf8",
});
const validCliFlags = new Set(helpOut.match(/--[a-z][a-z0-9-]*/g) || []);
let cliChecks = 0;

// 1. SECURITY_PRESETS parity + live CLI flag verification
for (const mode of modes) {
  const js = resolvePreset(mode);
  const plan = byId.get(cursor++).result.structuredContent;
  const rust = plan.preset;
  assert.equal(rust.mode, js.mode);
  assert.equal(rust.threshold, js.threshold);
  assert.equal(rust.freshness_ms, js.freshnessMs);
  assert.equal(rust.handshake_pow_bits, js.handshakePowBits);
  assert.equal(rust.bind_ip, js.bindIp);
  assert.equal(rust.block_ai_crawlers, js.blockAiCrawlers);
  assert.equal(rust.block_console_eval, js.blockConsoleEval);
  assert.equal(rust.block_cdp_active, js.blockCdpActive);
  assert.equal(rust.allow_devtools, js.allowDevTools);
  assert.equal(rust.require_user_gesture_on_mutate, js.requireUserGestureOnMutate);
  assert.equal(rust.require_signed_context, js.requireSignedContext);
  assert.equal(rust.require_guard_integrity, js.requireGuardIntegrity);
  assert.equal(rust.ecdsa_handshake_auth, js.ecdsaHandshakeAuth);
  assert.equal(rust.sri, js.sri);
  assert.equal(rust.user_gesture_window_ms, js.userGestureWindowMs);
  for (const flag of plan.cli_command.match(/--[a-z][a-z0-9-]*/g) || []) {
    assert.ok(validCliFlags.has(flag), `Emitted CLI flag '${flag}' missing from live proxysnare --help`);
  }
  cliChecks++;
}

// 2. HARDNESS_PROFILES parity (all 26 fields!) + live CLI flag verification
for (const level of VALID_HARDNESS_LEVELS) {
  const js = resolveHardnessProfile(level);
  const plan = byId.get(cursor++).result.structuredContent;
  const rust = plan.hardness;
  assert.equal(rust.level, js.level);
  assert.equal(rust.pow_bits, js.powBits);
  assert.equal(rust.pow_step_bits, js.powStepBits);
  assert.equal(rust.max_pow_bits, js.maxPowBits);
  assert.equal(rust.require_human_kinematics, js.requireHumanKinematics);
  assert.equal(rust.block_software_webgl, js.blockSoftwareWebgl);
  assert.equal(rust.require_gpu_timing, js.requireGpuTiming);
  assert.equal(rust.gpu_timing_max_ms, js.gpuTimingMaxMs);
  assert.equal(rust.gpu_cpu_contention_ratio, js.gpuCpuContentionRatio);
  assert.equal(rust.require_coalesced_pointer, js.requireCoalescedPointer);
  assert.equal(rust.max_audit_burst_ms, js.maxAuditBurstMs);
  assert.equal(rust.max_worker_drift_ms, js.maxWorkerDriftMs);
  assert.equal(rust.max_worker_gap_ms, js.maxWorkerGapMs);
  assert.equal(rust.obfuscate_stage1, js.obfuscateStage1);
  assert.equal(rust.server_side_judge_only, js.serverSideJudgeOnly);
  assert.equal(rust.window_ms, js.windowMs);
  assert.equal(rust.ban_memory_ms, js.banMemoryMs);
  assert.equal(rust.ua_lockout_threshold, js.uaLockoutThreshold);
  assert.equal(rust.ip_hard_threshold, js.ipHardThreshold);
  assert.equal(rust.max_trials_per_window, js.maxTrialsPerWindow);
  assert.equal(rust.subnet_hard_threshold, js.subnetHardThreshold);
  assert.deepEqual(rust.lockout_schedule_ms, [...js.lockoutScheduleMs]);
  assert.equal(rust.penalize_banned_hits, js.penalizeBannedHits);
  assert.equal(rust.ban_hit_extend_ms, js.banHitExtendMs);
  assert.equal(rust.tarpit_ms, js.tarpitMs);
  assert.equal(rust.abandoned_script_threshold, js.abandonedScriptThreshold);
  for (const flag of plan.cli_command.match(/--[a-z][a-z0-9-]*/g) || []) {
    assert.ok(validCliFlags.has(flag), `Emitted CLI flag '${flag}' missing from live proxysnare --help`);
  }
  cliChecks++;
}

// 3. Signal 1-3 Request Triage parity against live createProxySnareEngine
for (const mode of ["monitor", "balanced", "strict", "paranoid"]) {
  const engine = createProxySnareEngine({
    mode,
    secret: "test-secret-0123456789abcdef",
    protectedPaths: ["/api"],
  });
  for (const rc of reqCases) {
    const rust = byId.get(cursor++).result.structuredContent;
    const js = engine.inspectRequest({
      method: rc.method,
      url: rc.path,
      headers: rc.headers,
      ip: "203.0.113.5",
      fromTrustedProxy: rc.fromTrustedProxy,
    });
    assert.equal(
      rust.blocked,
      js.blocked,
      `blocked mismatch mode=${mode} case=${rc.label} (rust=${rust.blocked} score=${rust.score} vs js=${js.blocked} score=${js.score})`
    );
    assert.equal(
      rust.score,
      js.score,
      `score mismatch mode=${mode} case=${rc.label} (rust=${rust.score} vs js=${js.score})`
    );
  }
}

// 4. Sliding advisory budget + PoW state transition + polymorphic helper parity
{
  const adv1 = byId.get(adv1Id).result.structuredContent;
  const adv3 = byId.get(adv3Id).result.structuredContent;
  const baseNow = Date.now();
  const rl = createTrialRateLimiter({ hardness: "hardened" });
  const jsAdv1 = rl.recordAdvisory({ ip: "203.0.113.20", userAgent: "ua-a", now: baseNow });
  const jsPow1 = rl.computePowBits(16, { ip: "203.0.113.20", userAgent: "ua-a", now: baseNow + 1 });
  rl.recordAdvisory({ ip: "203.0.113.20", userAgent: "ua-a", now: baseNow + 2 });
  const jsAdv3 = rl.recordAdvisory({ ip: "203.0.113.20", userAgent: "ua-a", now: baseNow + 3 });
  const jsPow3 = rl.computePowBits(16, { ip: "203.0.113.20", userAgent: "ua-a", now: baseNow + 4 });

  assert.equal(adv1.ok, jsAdv1.allowed);
  assert.equal(adv1.advisory_budget_exceeded, jsAdv1.exceeded);
  assert.equal(adv1.next_pow_bits, jsPow1);
  assert.equal(adv3.ok, jsAdv3.allowed);
  assert.equal(adv3.advisory_budget_exceeded, jsAdv3.exceeded);
  assert.equal(adv3.next_pow_bits, jsPow3);

  // Relaxed hard_block PoW transition: weight=2 < uaLockoutThreshold(4) & ipHard(1) < 3 -> effLevel=2 -> 12+2=14
  const rlRel = createTrialRateLimiter({ hardness: "relaxed" });
  rlRel.recordFailure({ ip: "203.0.113.21", userAgent: "ua-b", hard: true, reason: "WEBDRIVER_ACTIVE", now: baseNow });
  const jsPowRel = rlRel.computePowBits(12, { ip: "203.0.113.21", userAgent: "ua-b", now: baseNow + 1 });
  const rustRel = byId.get(relaxedHardId).result.structuredContent;
  assert.equal(rustRel.next_pow_bits, jsPowRel);

  // Mobile WebGL timing tamper parity
  const jsGpu = verifyWebglGpuCoherence({
    glMs: 5,
    workerGpuMs: 400,
    requireShaderWitness: false,
    isMobile: true,
    maxTimingSkewMs: 250,
  });
  const rustGpu = byId.get(gpuTamperId).result.structuredContent;
  assert.equal(jsGpu.ok, false);
  assert.equal(jsGpu.reason, "WEBGL_TIMING_TAMPER");
  assert.equal(rustGpu.reason, "WEBGL_TIMING_TAMPER");

  // Desktop Chrome major Worker UA drift parity
  const jsUa = isWorkerUaCoherent(
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/135.0.0.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0",
    false
  );
  const rustUa = byId.get(workerUaDriftId).result.structuredContent;
  assert.equal(jsUa, false);
  assert.equal(rustUa.reason, "WORKER_INTEGRITY_FAILED");

  // Wheel kinematics parity
  const jsKin = verifyHumanKinematics({ tr: 1, k: "w", n: 1, pl: 2 });
  const rustKin = byId.get(kinWheelId).result.structuredContent;
  assert.equal(jsKin.ok, false);
  assert.equal(jsKin.reason, "KINEMATICS_BAD_WHEEL");
  assert.equal(rustKin.reason, "KINEMATICS_BAD_WHEEL");
  assert.equal(rustKin.hard, false);
}

// 5. Live createTrialRateLimiter({ persistPath }) -> bans.json v2 disk format parity!
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ps-mcp-parity-"));
const banPath = path.join(tmpDir, "bans.json");
try {
  const baseNow = Date.now();
  const rl = createTrialRateLimiter({
    hardness: "hardened",
    persistPath: banPath,
  });
  rl.recordFailure({ ip: "203.0.113.30", userAgent: "bot-a", hard: true, reason: "WEBDRIVER_ACTIVE", now: baseNow });
  rl.recordFailure({ ip: "203.0.113.31", userAgent: "bot-b", hard: true, reason: "WEBDRIVER_ACTIVE", now: baseNow });
  rl.recordFailure({ ip: "203.0.113.32", userAgent: "bot-c", hard: true, reason: "WEBDRIVER_ACTIVE", now: baseNow });
  assert.equal(rl.flush(baseNow), true, "rate limiter must flush v2 bans.json");

  const banResps = callMcp(
    [
      {
        jsonrpc: "2.0",
        id: 500,
        method: "tools/call",
        params: {
          name: "proxysnare_inspect_bans",
          arguments: { path: banPath, filter_ip: "::ffff:203.0.113.30", now_ms: baseNow + 1000 },
        },
      },
    ],
    ["--allow-ban-file", banPath]
  );
  const banOut = banResps.get(500).result.structuredContent;
  assert.equal(banOut.ok, true);
  assert.equal(banOut.schema_version, 2);
  assert.equal(banOut.persisted_advisories_supported, false);
  assert.equal(banOut.active_ip_bans, 3);
  assert.equal(banOut.active_subnet_bans, 1);
  assert.equal(banOut.tracked_subnet_offenders, 1);
  assert.equal(banOut.malformed_entries, 0);
  assert.equal(banOut.ip_lookup.ip, "203.0.113.x");
  assert.equal(banOut.ip_lookup.ip_banned, true);
  assert.equal(banOut.ip_lookup.subnet_banned, true);
  assert.equal(banOut.ip_lookup.untrusted_ip_reason, "WEBDRIVER_ACTIVE");
  assert.equal(banOut.perms_ok_0600, process.platform === "win32" ? null : true);
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

console.log(
  `[proxysnare-mcp js-parity] PASS (${reqs.length + cliChecks + 1} live JS <-> Rust parity checks including Signal 1-3, telemetry, CLI flags, sliding advisory budget, and real v2 bans.json verified)`
);
