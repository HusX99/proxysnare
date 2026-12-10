#!/usr/bin/env node
"use strict";

const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const {
  createProxySnareMiddleware,
  createProxySnareServer,
  createUnifiedMiddleware,
  escapeHtmlAttr,
  compileNaturalLanguage,
  normalizeMode,
  VALID_HARDNESS_LEVELS,
  normalizeHardnessLevel,
  parseScheduleMs,
} = require("../src/index.js");

const pkgVersion = (() => {
  try {
    return require("../package.json").version || "2.2.5";
  } catch {
    return "2.2.5";
  }
})();

function shellQuoteCli(arg) {
  const s = String(arg);
  if (/^[a-zA-Z0-9_./:@=,-]+$/.test(s)) return s;
  return `'${s.replace(/'/g, "'\\''")}'`;
}

function modeReasonDescription(mode) {
  if (mode === "monitor") {
    return "--mode monitor: scores and logs Repeater activity via X-ProxySnare-Score without blocking requests";
  }
  if (mode === "balanced") {
    return "--mode balanced: high-availability preset (score >= 6, 15s freshness, mobile IP-roaming safe, blocks Firecrawl/curl/Repeater)";
  }
  if (mode === "paranoid") {
    return "--mode paranoid: maximum hardening (5s freshness, 14-bit PoW, blocks DevTools/CDP & non-gesture mutations)";
  }
  if (mode === "off") {
    return "--mode off: disables blocking for local development";
  }
  return "--mode strict: blocks curl, Firecrawl, DevTools Console fetch & Repeater (score >= 4, 8s freshness, ECDSA-authenticated PS_ECDH_V2 + SRI)";
}

function printHelp() {
  console.log(`ProxySnare v${pkgVersion} — HTTP Repeater & Intercepting Proxy Defense (PS_ECDH_V2)

Natural-Language Mode:
  node bin/proxysnare.js ask "block caido and burp repeater on http://localhost:3000 on port 8080"
  node bin/proxysnare.js explain "watch for burp repeater without blocking on http://localhost:3000"

Commands:
  node bin/proxysnare.js protect --target <url> [--port 8080] [--host 127.0.0.1]
                         [--mode paranoid|strict|balanced|monitor|observe|off] [--paths /api,/auth]
                         [--freshness-ms 8000] [--threshold 4] [--pow-bits 12]
                         [--trust-proxy 127.0.0.1,10.0.0.0/8] [--secret-file <path>]
                         [--stealth] [--trial-rate-limit] [--hardness relaxed|standard|strict|hardened|fortress]
                         [--max-trials 12] [--lockout-ms 60000] [--ban-schedule 15m,2h,24h,7d]
                         [--ban-file <path>] [--ip-hard-threshold <n>] [--subnet-threshold <n>] [--tarpit-ms <ms>]
                         [--max-requests-per-session <n>] [--disable-boot-endpoint]
                         [--disallow-iframe-boot] [--enforce-script-dest]
                         [--no-inject] [--no-debug-headers]
  node bin/proxysnare.js demo [--port 8088] [--host 127.0.0.1] [--mode paranoid|strict|balanced|monitor|observe|off]
  node bin/proxysnare.js bundle [--mode paranoid|strict|balanced|monitor|observe|off] [--paths /api]
                         [--base-path /__proxysnare] [--unified] [--sri] [--json] [--out <file>]
  node bin/proxysnare.js snippet [--mode paranoid|strict|balanced|monitor|observe|off] [--paths /api]
                         [--base-path /__proxysnare] [--unified] [--sri] [--no-sri] [--json]
  node bin/proxysnare.js ask|do "<plain English>" [--dry-run] [--json]
  node bin/proxysnare.js explain "<plain English>" [--json]

Environment:
  PROXYSNARE_SECRET      HMAC secret (>= 16 bytes; preferred over --secret argv)
`);
}

function parsePortStrict(raw) {
  const s = String(raw ?? "").trim();
  if (!/^\d{1,5}$/.test(s)) {
    throw new Error(`Invalid --port value '${raw}': expected decimal integer 0-65535`);
  }
  const n = Number(s);
  if (!Number.isInteger(n) || n < 0 || n > 65535) {
    throw new Error(`Invalid --port value '${raw}': expected integer 0-65535`);
  }
  return n;
}

function parsePositiveIntFlag(flag, raw) {
  const s = String(raw ?? "").trim();
  if (!/^\d+$/.test(s)) {
    throw new Error(`Invalid ${flag} value '${raw}': expected a positive integer`);
  }
  const n = Number(s);
  if (!Number.isSafeInteger(n) || n <= 0) {
    throw new Error(`Invalid ${flag} value '${raw}': expected a positive integer`);
  }
  return n;
}

function parseNonNegIntFlag(flag, raw, maxVal = 22) {
  const s = String(raw ?? "").trim();
  if (!/^\d+$/.test(s)) {
    throw new Error(`Invalid ${flag} value '${raw}': expected an integer 0-${maxVal}`);
  }
  const n = Number(s);
  if (!Number.isInteger(n) || n < 0 || n > maxVal) {
    throw new Error(`Invalid ${flag} value '${raw}': expected an integer 0-${maxVal}`);
  }
  return n;
}

function parseFlags(args, { allowPositional = false, allowedFlags = null } = {}) {
  const opts = { positionals: [] };
  const valueFlags = new Set([
    "--target",
    "--port",
    "--host",
    "--mode",
    "--paths",
    "--base-path",
    "--veilbreak-base-path",
    "--out",
    "--freshness-ms",
    "--threshold",
    "--pow-bits",
    "--trust-proxy",
    "--secret",
    "--secret-file",
    "--max-trials",
    "--lockout-ms",
    "--hardness",
    "--ban-file",
    "--ban-schedule",
    "--ip-hard-threshold",
    "--subnet-threshold",
    "--tarpit-ms",
    "--max-requests-per-session",
  ]);
  const boolFlags = new Set([
    "--dry-run",
    "--json",
    "--no-inject",
    "--no-debug-headers",
    "--unified",
    "--sri",
    "--no-sri",
    "--stealth",
    "--trial-rate-limit",
    "--disable-boot-endpoint",
    "--disallow-iframe-boot",
    "--enforce-script-dest",
  ]);
  let endOfFlags = false;

  for (let i = 0; i < args.length; i++) {
    let a = args[i];
    if (!endOfFlags && a === "--") {
      endOfFlags = true;
      continue;
    }
    if (!endOfFlags && (a === "--help" || a === "-h")) {
      opts.help = true;
      return opts;
    }
    if (endOfFlags) {
      if (!allowPositional) throw new Error(`Unexpected argument '${a}'. Run with --help for usage.`);
      opts.positionals.push(a);
      continue;
    }

    let inlineVal = null;
    if (a.startsWith("--") && a.includes("=")) {
      const eq = a.indexOf("=");
      inlineVal = a.slice(eq + 1);
      a = a.slice(0, eq);
    }

    if (boolFlags.has(a)) {
      if (allowedFlags && !allowedFlags.has(a)) {
        throw new Error(`Flag '${a}' is not supported for this command. Run with --help for usage.`);
      }
      if (inlineVal !== null) {
        throw new Error(`Flag '${a}' does not accept a value`);
      }
      if (a === "--dry-run") opts.dryRun = true;
      else if (a === "--json") opts.json = true;
      else if (a === "--no-inject") opts.injectGuard = false;
      else if (a === "--no-debug-headers") opts.exposeDebugHeaders = false;
      else if (a === "--unified") opts.unified = true;
      else if (a === "--sri") opts.sri = true;
      else if (a === "--no-sri") opts.sri = false;
      else if (a === "--stealth") opts.stealthMode = true;
      else if (a === "--trial-rate-limit") opts.trialRateLimit = true;
      else if (a === "--disable-boot-endpoint") opts.disableBootEndpoint = true;
      else if (a === "--disallow-iframe-boot") opts.disallowIframeBoot = true;
      else if (a === "--enforce-script-dest") opts.enforceScriptFetchDest = true;
      continue;
    }

    if (valueFlags.has(a)) {
      if (allowedFlags && !allowedFlags.has(a)) {
        throw new Error(`Flag '${a}' is not supported for this command. Run with --help for usage.`);
      }
      const val = inlineVal !== null ? inlineVal : args[++i];
      if (val === undefined || (inlineVal === null && val.startsWith("--"))) {
        throw new Error(`Flag '${a}' requires a value`);
      }
      if (a === "--target") {
        if (!val.trim()) throw new Error("Flag '--target' cannot be empty");
        opts.target = val.trim();
      } else if (a === "--port") {
        opts.port = parsePortStrict(val);
      } else if (a === "--host") {
        if (!val.trim()) throw new Error("Flag '--host' cannot be empty");
        opts.host = val.trim();
      } else if (a === "--mode") {
        opts.mode = normalizeMode(val);
      } else if (a === "--paths") {
        const list = val.split(",").map((s) => s.trim()).filter(Boolean);
        if (list.length === 0) throw new Error("Flag '--paths' must include at least one route prefix");
        opts.protectedPaths = list;
      } else if (a === "--base-path") {
        if (!val.trim()) throw new Error("Flag '--base-path' cannot be empty");
        opts.basePath = val.trim();
      } else if (a === "--veilbreak-base-path") {
        if (!val.trim()) throw new Error("Flag '--veilbreak-base-path' cannot be empty");
        opts.veilbreakBasePath = val.trim();
      } else if (a === "--out") {
        if (!val.trim()) throw new Error("Flag '--out' cannot be empty");
        opts.out = val.trim();
      } else if (a === "--freshness-ms") {
        opts.freshnessMs = parsePositiveIntFlag("--freshness-ms", val);
      } else if (a === "--threshold") {
        opts.threshold = parsePositiveIntFlag("--threshold", val);
      } else if (a === "--pow-bits") {
        opts.handshakePowBits = parseNonNegIntFlag("--pow-bits", val, 22);
      } else if (a === "--trust-proxy") {
        if (!val.trim()) throw new Error("Flag '--trust-proxy' cannot be empty");
        opts.trustProxy = val.trim();
      } else if (a === "--secret") {
        console.error("[proxysnare] Warning: passing --secret on argv exposes it to process listings; prefer PROXYSNARE_SECRET or --secret-file.");
        opts.secret = val;
      } else if (a === "--secret-file") {
        if (!val.trim()) throw new Error("Flag '--secret-file' cannot be empty");
        opts.secret = fs.readFileSync(val.trim(), "utf8").trim();
      } else if (a === "--max-trials") {
        opts.maxTrialsPerWindow = parsePositiveIntFlag("--max-trials", val);
      } else if (a === "--lockout-ms") {
        const ms = parsePositiveIntFlag("--lockout-ms", val);
        if (ms < 1000) throw new Error("Invalid --lockout-ms value: expected >= 1000");
        opts.baseLockoutMs = ms;
      } else if (a === "--hardness") {
        const lvl = String(val || "").trim().toLowerCase();
        if (!VALID_HARDNESS_LEVELS.includes(lvl)) {
          throw new Error(`Invalid --hardness value '${val}': expected one of ${VALID_HARDNESS_LEVELS.join("|")}`);
        }
        opts.hardness = normalizeHardnessLevel(lvl);
      } else if (a === "--ban-file") {
        if (!val.trim()) throw new Error("Flag '--ban-file' cannot be empty");
        opts.banStorePath = val.trim();
      } else if (a === "--ban-schedule") {
        const parsed = parseScheduleMs(val);
        if (!parsed) throw new Error(`Invalid --ban-schedule '${val}': expected comma-separated durations like 15m,2h,24h,7d`);
        opts.lockoutScheduleMs = parsed;
      } else if (a === "--ip-hard-threshold") {
        opts.ipHardThreshold = parsePositiveIntFlag("--ip-hard-threshold", val);
      } else if (a === "--subnet-threshold") {
        opts.subnetHardThreshold = parseNonNegIntFlag("--subnet-threshold", val, 1000);
      } else if (a === "--tarpit-ms") {
        opts.tarpitMs = parseNonNegIntFlag("--tarpit-ms", val, 10000);
      } else if (a === "--max-requests-per-session") {
        opts.maxRequestsPerSession = parsePositiveIntFlag("--max-requests-per-session", val);
      }
      continue;
    }

    if (a.startsWith("-")) {
      throw new Error(`Unknown flag '${a}'. Run with --help to see supported flags.`);
    }
    if (!allowPositional) {
      throw new Error(`Unexpected argument '${a}'. Run with --help for usage.`);
    }
    opts.positionals.push(a);
  }
  return opts;
}

function resolveSecret(cliSecret) {
  if (cliSecret !== undefined) return cliSecret;
  if (typeof process.env.PROXYSNARE_SECRET === "string" && process.env.PROXYSNARE_SECRET.length > 0) {
    return process.env.PROXYSNARE_SECRET;
  }
  return undefined;
}

function attachGracefulShutdown(closers) {
  let closing = false;
  const shutdown = () => {
    if (closing) {
      process.exit(130);
    }
    closing = true;
    const deadline = setTimeout(() => process.exit(0), 3000);
    if (typeof deadline.unref === "function") deadline.unref();
    Promise.all(closers.map((fn) => Promise.resolve().then(fn).catch(() => {}))).finally(() => process.exit(0));
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

async function runDemo(port = 8088, mode = "strict", host = "127.0.0.1", quietStdout = false) {
  const safeMode = normalizeMode(mode);
  const backend = http.createServer((req, res) => {
    const pathname = String(req.url || "/").split("?")[0];
    if (pathname === "/api/transfer" && req.method === "POST") {
      const chunks = [];
      let total = 0;
      const MAX_DEMO_BODY = 64 * 1024;
      let aborted = false;
      req.on("error", () => {
        aborted = true;
        if (!res.headersSent) res.destroy();
      });
      req.on("data", (c) => {
        if (aborted) return;
        total += c.length;
        if (total > MAX_DEMO_BODY) {
          aborted = true;
          req.pause();
          const errPayload = JSON.stringify({ ok: false, error: "BODY_TOO_LARGE" });
          res.writeHead(413, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(errPayload) });
          res.end(errPayload);
          return;
        }
        chunks.push(c);
      });
      req.on("end", () => {
        if (aborted) return;
        const body = Buffer.concat(chunks).toString("utf8");
        const payload = JSON.stringify({ ok: true, message: "Authorized browser API call accepted", echo: body });
        res.writeHead(200, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) });
        res.end(payload);
      });
      return;
    }
    const html = `<!doctype html><html><head><meta charset="utf-8"><title>ProxySnare Live Demo</title></head>
<body style="background:#090d16;color:#e2e8f0;font-family:system-ui;padding:32px;max-width:760px;">
  <h1>ProxySnare Live Repeater Defense Demo (${safeMode})</h1>
  <p>Click the button below from a real browser (passes with <code>score=0</code> over ephemeral <code>PS_ECDH_V2</code>), then capture the POST in <b>Caido</b> or <b>Burp Suite</b>, send it to <b>Repeater</b>, and click Send — ProxySnare blocks it with <code>403 REPEATER_OR_PROXY_BLOCKED</code>.</p>
  <button id="send-btn" style="padding:10px 18px;font-size:16px;cursor:pointer;">Send Signed POST /api/transfer</button>
  <pre id="out" style="margin-top:16px;padding:16px;background:#111827;border-radius:8px;">Ready.</pre>
  <script>
    document.getElementById("send-btn").onclick = async () => {
      const r = await fetch("/api/transfer", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ amount: 42, currency: "USD" }) });
      document.getElementById("out").textContent = r.status + " (X-ProxySnare-Score=" + r.headers.get("X-ProxySnare-Score") + ")\\n" + await r.text();
    };
  </script>
</body></html>`;
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Content-Length": Buffer.byteLength(html) });
    res.end(html);
  });
  await new Promise((resolve, reject) => {
    backend.once("error", reject);
    backend.listen(0, "127.0.0.1", () => {
      backend.removeListener("error", reject);
      resolve();
    });
  });
  const bPort = backend.address().port;
  const closeBackend = () =>
    new Promise((r) => {
      if (typeof backend.closeAllConnections === "function") backend.closeAllConnections();
      backend.close(r);
    });

  let shield;
  let url;
  try {
    shield = createProxySnareServer({
      target: `http://127.0.0.1:${bPort}`,
      mode: safeMode,
      protectedPaths: ["/api"],
      onDetect: (ev) => {
        console.error(
          `[proxysnare] ${ev.blocked ? "BLOCKED" : "FLAGGED"} ${ev.method} ${ev.path} score=${ev.score}/${ev.threshold} reasons=${ev.reasons.map((r) => r.code).join(",")}`
        );
      },
    });
    url = await shield.listen(port, host);
  } catch (err) {
    await closeBackend();
    throw err;
  }
  attachGracefulShutdown([() => shield.close(), closeBackend]);
  if (!quietStdout) {
    console.log(`[proxysnare] Demo active at ${url} (mode=${safeMode}, protected=/api)`);
  }
}

const PROTECT_FLAGS = new Set([
  "--target",
  "--port",
  "--host",
  "--mode",
  "--paths",
  "--freshness-ms",
  "--threshold",
  "--pow-bits",
  "--trust-proxy",
  "--secret",
  "--secret-file",
  "--stealth",
  "--trial-rate-limit",
  "--hardness",
  "--max-trials",
  "--lockout-ms",
  "--ban-file",
  "--ban-schedule",
  "--ip-hard-threshold",
  "--subnet-threshold",
  "--tarpit-ms",
  "--max-requests-per-session",
  "--disable-boot-endpoint",
  "--disallow-iframe-boot",
  "--enforce-script-dest",
  "--no-inject",
  "--no-debug-headers",
]);
const DEMO_FLAGS = new Set(["--port", "--host", "--mode"]);
const ASK_FLAGS = new Set([...PROTECT_FLAGS, "--dry-run", "--json"]);
const EXPLAIN_FLAGS = new Set([...PROTECT_FLAGS, "--json"]);
const BUNDLE_FLAGS = new Set([
  "--mode",
  "--paths",
  "--base-path",
  "--veilbreak-base-path",
  "--unified",
  "--sri",
  "--no-sri",
  "--out",
  "--json",
  "--secret",
  "--secret-file",
]);
const SNIPPET_FLAGS = new Set([
  "--mode",
  "--paths",
  "--base-path",
  "--veilbreak-base-path",
  "--unified",
  "--sri",
  "--no-sri",
  "--json",
  "--secret",
  "--secret-file",
]);

function buildGuardArtifact(f, { forSnippet = false } = {}) {
  const mode = f.mode || "strict";
  const basePath = String(f.basePath || "/__proxysnare").replace(/\/+$/, "") || "/__proxysnare";
  const vbBasePath = String(f.veilbreakBasePath || "/__veilbreak").replace(/\/+$/, "") || "/__veilbreak";
  const protectedPaths = f.protectedPaths || ["/api"];
  const secret = resolveSecret(f.secret);
  // Only embed a pinned server ECDSA public key into static bundles when a persistent secret is provided
  const ecdsaHandshakeAuth = Boolean(secret);
  if (f.unified) {
    const uni = createUnifiedMiddleware({
      mode,
      basePath,
      veilbreakBasePath: vbBasePath,
      protectedPaths,
      ...(secret !== undefined ? { secret } : {}),
      ecdsaHandshakeAuth,
      ...(f.sri !== undefined ? { sri: f.sri } : {}),
    });
    const script = uni.proxysnare._staticGuardJs;
    return {
      mode: uni.mode,
      unified: true,
      basePath,
      script,
      bytes: Buffer.byteLength(script, "utf8"),
      sri: uni.guardSri,
      version: uni.guardVersion,
      guardHash: uni.guardHash,
      snippet: forSnippet ? uni.headTags() : "",
    };
  }
  const mw = createProxySnareMiddleware({
    mode,
    basePath,
    protectedPaths,
    ...(secret !== undefined ? { secret } : {}),
    ecdsaHandshakeAuth,
    ...(f.sri !== undefined ? { sri: f.sri } : {}),
  });
  const script = mw._staticGuardJs;
  const useSri = mw.engine.sri;
  const baseGuardSrc = `${basePath}/guard.js`;
  const guardWithVer = useSri && mw.guardVersion
    ? `${baseGuardSrc}?v=${encodeURIComponent(mw.guardVersion)}`
    : baseGuardSrc;
  const sriAttr = useSri && mw.guardSri ? ` integrity="${escapeHtmlAttr(mw.guardSri)}"` : "";
  const snippet = `<script src="${escapeHtmlAttr(guardWithVer)}"${sriAttr}></script>`;
  return {
    mode: mw.engine.mode,
    unified: false,
    basePath,
    script,
    bytes: Buffer.byteLength(script, "utf8"),
    sri: mw.guardSri,
    version: mw.guardVersion,
    guardHash: mw.guardHash,
    snippet: forSnippet ? snippet : "",
  };
}

async function main() {
  const [, , cmd, ...rest] = process.argv;
  if (!cmd || cmd === "help" || cmd === "--help" || cmd === "-h") {
    printHelp();
    return;
  }

  if (cmd === "ask" || cmd === "do" || cmd === "explain") {
    const forceDry = cmd === "explain";
    const flags = parseFlags(rest, {
      allowPositional: true,
      allowedFlags: forceDry ? EXPLAIN_FLAGS : ASK_FLAGS,
    });
    if (flags.help) {
      printHelp();
      return;
    }
    const plan = compileNaturalLanguage(flags.positionals.join(" "));
    const hasOverrides =
      flags.port !== undefined ||
      flags.mode !== undefined ||
      flags.target !== undefined ||
      flags.protectedPaths !== undefined ||
      flags.trustProxy !== undefined ||
      flags.host !== undefined ||
      flags.freshnessMs !== undefined ||
      flags.threshold !== undefined ||
      flags.handshakePowBits !== undefined ||
      flags.injectGuard === false ||
      flags.exposeDebugHeaders === false ||
      flags.trialRateLimit !== undefined ||
      flags.hardness !== undefined ||
      flags.maxTrialsPerWindow !== undefined ||
      flags.baseLockoutMs !== undefined ||
      flags.lockoutScheduleMs !== undefined ||
      flags.banStorePath !== undefined ||
      flags.ipHardThreshold !== undefined ||
      flags.subnetHardThreshold !== undefined ||
      flags.tarpitMs !== undefined ||
      flags.stealthMode !== undefined ||
      flags.disableBootEndpoint !== undefined ||
      flags.disallowIframeBoot !== undefined ||
      flags.enforceScriptFetchDest !== undefined ||
      flags.maxRequestsPerSession !== undefined;
    if (flags.port !== undefined) plan.options.port = flags.port;
    if (flags.mode !== undefined) {
      plan.options.mode = flags.mode;
      if (Array.isArray(plan.reasons) && plan.reasons.length > 0 && plan.reasons[0].startsWith("--mode ")) {
        plan.reasons[0] = modeReasonDescription(flags.mode);
      }
    }
    if (flags.target !== undefined && plan.intent === "protect") {
      let parsedTarget;
      try {
        parsedTarget = new URL(flags.target);
      } catch {
        throw new Error(`Invalid --target URL '${flags.target}'`);
      }
      if (parsedTarget.protocol !== "http:" && parsedTarget.protocol !== "https:") {
        throw new Error(`Unsupported --target URL scheme '${parsedTarget.protocol}': expected http:// or https://`);
      }
      plan.options.target = parsedTarget.toString().replace(/\/$/, "");
    }
    if (flags.protectedPaths !== undefined && plan.intent === "protect") {
      plan.options.protectedPaths = flags.protectedPaths;
    }
    if (flags.trustProxy !== undefined && plan.intent === "protect") {
      plan.options.trustProxy = flags.trustProxy;
    }
    if (plan.intent === "protect") {
      if (flags.hardness !== undefined) plan.options.hardness = flags.hardness;
      if (flags.banStorePath !== undefined) plan.options.banStorePath = flags.banStorePath;
      if (flags.lockoutScheduleMs !== undefined) plan.options.lockoutScheduleMs = flags.lockoutScheduleMs;
      if (flags.maxTrialsPerWindow !== undefined) plan.options.maxTrialsPerWindow = flags.maxTrialsPerWindow;
      if (flags.baseLockoutMs !== undefined) plan.options.baseLockoutMs = flags.baseLockoutMs;
      if (flags.ipHardThreshold !== undefined) plan.options.ipHardThreshold = flags.ipHardThreshold;
      if (flags.subnetHardThreshold !== undefined) plan.options.subnetHardThreshold = flags.subnetHardThreshold;
      if (flags.tarpitMs !== undefined) plan.options.tarpitMs = flags.tarpitMs;
      if (flags.trialRateLimit !== undefined) plan.options.trialRateLimit = flags.trialRateLimit;
      if (flags.stealthMode !== undefined) plan.options.stealthMode = flags.stealthMode;
      if (flags.disableBootEndpoint !== undefined) plan.options.disableBootEndpoint = flags.disableBootEndpoint;
      if (flags.disallowIframeBoot !== undefined) plan.options.disallowIframeBoot = flags.disallowIframeBoot;
      if (flags.enforceScriptFetchDest !== undefined) plan.options.enforceScriptFetchDest = flags.enforceScriptFetchDest;
      if (flags.maxRequestsPerSession !== undefined) plan.options.maxRequestsPerSession = flags.maxRequestsPerSession;
    }
    if (hasOverrides) {
      const effHost = flags.host || "127.0.0.1";
      const bareV6 = effHost.includes(":") && !effHost.startsWith("[");
      const urlHost = bareV6 ? `[${effHost}]` : effHost;
      if (plan.intent === "demo") {
        plan.goal = `Start the interactive ProxySnare local demo (${plan.options.mode} mode)`;
        const demoParts = [
          "node bin/proxysnare.js demo",
          `--port ${plan.options.port}`,
          `--mode ${plan.options.mode}`,
        ];
        if (flags.host !== undefined) demoParts.push(`--host ${shellQuoteCli(flags.host)}`);
        plan.command = demoParts.join(" ");
      } else {
        plan.goal = `Shield ${plan.options.target} against curl & Repeater tampering on http://${urlHost}:${plan.options.port}`;
        const cmdParts = [
          "node bin/proxysnare.js protect",
          `--target ${shellQuoteCli(plan.options.target)}`,
          `--port ${plan.options.port}`,
        ];
        if (flags.host !== undefined) cmdParts.push(`--host ${shellQuoteCli(flags.host)}`);
        cmdParts.push(`--mode ${plan.options.mode}`);
        cmdParts.push(`--paths ${shellQuoteCli(plan.options.protectedPaths.join(","))}`);
        if (plan.options.trustProxy) cmdParts.push(`--trust-proxy ${shellQuoteCli(plan.options.trustProxy)}`);
        if (flags.freshnessMs !== undefined) cmdParts.push(`--freshness-ms ${flags.freshnessMs}`);
        if (flags.threshold !== undefined) cmdParts.push(`--threshold ${flags.threshold}`);
        if (flags.handshakePowBits !== undefined) cmdParts.push(`--pow-bits ${flags.handshakePowBits}`);
        if (flags.hardness !== undefined) cmdParts.push(`--hardness ${shellQuoteCli(flags.hardness)}`);
        if (flags.trialRateLimit) cmdParts.push("--trial-rate-limit");
        if (flags.maxTrialsPerWindow !== undefined) cmdParts.push(`--max-trials ${flags.maxTrialsPerWindow}`);
        if (flags.baseLockoutMs !== undefined) cmdParts.push(`--lockout-ms ${flags.baseLockoutMs}`);
        if (flags.banStorePath !== undefined) cmdParts.push(`--ban-file ${shellQuoteCli(flags.banStorePath)}`);
        if (flags.lockoutScheduleMs !== undefined) cmdParts.push(`--ban-schedule ${shellQuoteCli(flags.lockoutScheduleMs)}`);
        if (flags.ipHardThreshold !== undefined) cmdParts.push(`--ip-hard-threshold ${flags.ipHardThreshold}`);
        if (flags.subnetHardThreshold !== undefined) cmdParts.push(`--subnet-threshold ${flags.subnetHardThreshold}`);
        if (flags.tarpitMs !== undefined) cmdParts.push(`--tarpit-ms ${flags.tarpitMs}`);
        if (flags.stealthMode) cmdParts.push("--stealth");
        if (flags.disableBootEndpoint) cmdParts.push("--disable-boot");
        if (flags.disallowIframeBoot) cmdParts.push("--disallow-iframe-boot");
        if (flags.enforceScriptFetchDest) cmdParts.push("--enforce-script-dest");
        if (flags.maxRequestsPerSession !== undefined) cmdParts.push(`--max-requests-per-session ${flags.maxRequestsPerSession}`);
        if (flags.injectGuard === false) cmdParts.push("--no-inject");
        if (flags.exposeDebugHeaders === false) cmdParts.push("--no-debug-headers");
        plan.command = cmdParts.join(" ");
      }
    }

    const dryRun = forceDry || Boolean(flags.dryRun);
    if (flags.json) {
      console.log(JSON.stringify({ ok: true, dryRun, ...plan }, null, 2));
      if (dryRun) return;
    } else {
      console.log("[proxysnare natural language]");
      console.log(`  You asked: "${plan.input}"`);
      console.log(`  Goal:      ${plan.goal}`);
      console.log(`  Command:   ${plan.command}`);
      console.log("  Why:");
      for (const r of plan.reasons) console.log(`    - ${r}`);
      if (dryRun) {
        console.log('  Mode:      DRY-RUN (run with "node bin/proxysnare.js ask ..." to execute)');
        return;
      }
    }
    if (plan.intent === "demo") {
      await runDemo(plan.options.port, plan.options.mode, flags.host || "127.0.0.1", Boolean(flags.json));
      return;
    }
    const trialRateLimitOpt =
      flags.trialRateLimit ||
      flags.hardness !== undefined ||
      flags.maxTrialsPerWindow !== undefined ||
      flags.baseLockoutMs !== undefined ||
      flags.lockoutScheduleMs !== undefined ||
      flags.banStorePath !== undefined ||
      flags.ipHardThreshold !== undefined ||
      flags.subnetHardThreshold !== undefined ||
      flags.tarpitMs !== undefined
        ? {
            ...(flags.hardness !== undefined ? { hardness: flags.hardness } : {}),
            ...(flags.maxTrialsPerWindow !== undefined ? { maxTrialsPerWindow: flags.maxTrialsPerWindow } : {}),
            ...(flags.baseLockoutMs !== undefined ? { baseLockoutMs: flags.baseLockoutMs } : {}),
            ...(flags.lockoutScheduleMs !== undefined ? { lockoutScheduleMs: flags.lockoutScheduleMs } : {}),
            ...(flags.banStorePath !== undefined ? { banStorePath: flags.banStorePath } : {}),
            ...(flags.ipHardThreshold !== undefined ? { ipHardThreshold: flags.ipHardThreshold } : {}),
            ...(flags.subnetHardThreshold !== undefined ? { subnetHardThreshold: flags.subnetHardThreshold } : {}),
            ...(flags.tarpitMs !== undefined ? { tarpitMs: flags.tarpitMs } : {}),
          }
        : undefined;
    const shield = createProxySnareServer({
      ...plan.options,
      freshnessMs: flags.freshnessMs,
      threshold: flags.threshold,
      handshakePowBits: flags.handshakePowBits,
      secret: resolveSecret(flags.secret),
      injectGuard: flags.injectGuard,
      exposeDebugHeaders: flags.exposeDebugHeaders,
      stealthMode: flags.stealthMode,
      disableBootEndpoint: flags.disableBootEndpoint,
      disallowIframeBoot: flags.disallowIframeBoot,
      enforceScriptFetchDest: flags.enforceScriptFetchDest,
      maxRequestsPerSession: flags.maxRequestsPerSession,
      trialRateLimit: trialRateLimitOpt,
      onDetect: (ev) => {
        console.error(
          `[proxysnare] ${ev.blocked ? "BLOCKED" : "FLAGGED"} ${ev.method} ${ev.path} score=${ev.score}/${ev.threshold} reasons=${ev.reasons.map((r) => r.code).join(",")}`
        );
      },
    });
    const url = await shield.listen(plan.options.port, flags.host || "127.0.0.1");
    attachGracefulShutdown([() => shield.close()]);
    if (!flags.json) {
      console.log(`[proxysnare] Shield listening at ${url} -> ${plan.options.target} (mode=${shield.engine.mode})`);
    }
    return;
  }

  if (cmd === "demo") {
    const f = parseFlags(rest, { allowedFlags: DEMO_FLAGS });
    if (f.help) {
      printHelp();
      return;
    }
    await runDemo(f.port ?? 8088, f.mode || "strict", f.host || "127.0.0.1");
    return;
  }

  if (cmd === "protect") {
    const f = parseFlags(rest, { allowedFlags: PROTECT_FLAGS });
    if (f.help) {
      printHelp();
      return;
    }
    if (!f.target) {
      console.error("Missing --target <url> (example: node bin/proxysnare.js protect --target http://127.0.0.1:3000 --port 8080)");
      process.exit(1);
    }
    const trialRateLimitOpt =
      f.trialRateLimit ||
      f.hardness !== undefined ||
      f.maxTrialsPerWindow !== undefined ||
      f.baseLockoutMs !== undefined ||
      f.lockoutScheduleMs !== undefined ||
      f.banStorePath !== undefined ||
      f.ipHardThreshold !== undefined ||
      f.subnetHardThreshold !== undefined ||
      f.tarpitMs !== undefined
        ? {
            ...(f.hardness !== undefined ? { hardness: f.hardness } : {}),
            ...(f.maxTrialsPerWindow !== undefined ? { maxTrialsPerWindow: f.maxTrialsPerWindow } : {}),
            ...(f.baseLockoutMs !== undefined ? { baseLockoutMs: f.baseLockoutMs } : {}),
            ...(f.lockoutScheduleMs !== undefined ? { lockoutScheduleMs: f.lockoutScheduleMs } : {}),
            ...(f.banStorePath !== undefined ? { banStorePath: f.banStorePath } : {}),
            ...(f.ipHardThreshold !== undefined ? { ipHardThreshold: f.ipHardThreshold } : {}),
            ...(f.subnetHardThreshold !== undefined ? { subnetHardThreshold: f.subnetHardThreshold } : {}),
            ...(f.tarpitMs !== undefined ? { tarpitMs: f.tarpitMs } : {}),
          }
        : undefined;
    const shield = createProxySnareServer({
      target: f.target,
      mode: f.mode || "strict",
      protectedPaths: f.protectedPaths || ["/api"],
      freshnessMs: f.freshnessMs,
      threshold: f.threshold,
      handshakePowBits: f.handshakePowBits,
      trustProxy: f.trustProxy,
      secret: resolveSecret(f.secret),
      injectGuard: f.injectGuard,
      exposeDebugHeaders: f.exposeDebugHeaders,
      stealthMode: f.stealthMode,
      disableBootEndpoint: f.disableBootEndpoint,
      disallowIframeBoot: f.disallowIframeBoot,
      enforceScriptFetchDest: f.enforceScriptFetchDest,
      maxRequestsPerSession: f.maxRequestsPerSession,
      trialRateLimit: trialRateLimitOpt,
      onDetect: (ev) => {
        console.error(
          `[proxysnare] ${ev.blocked ? "BLOCKED" : "FLAGGED"} ${ev.method} ${ev.path} score=${ev.score}/${ev.threshold} reasons=${ev.reasons.map((r) => r.code).join(",")}`
        );
      },
    });
    const url = await shield.listen(f.port ?? 8080, f.host || "127.0.0.1");
    attachGracefulShutdown([() => shield.close()]);
    console.log(`[proxysnare] Shield active at ${url} -> ${f.target} (mode=${shield.engine.mode})`);
    return;
  }

  if (cmd === "bundle") {
    const f = parseFlags(rest, { allowedFlags: BUNDLE_FLAGS });
    if (f.help) {
      printHelp();
      return;
    }
    const art = buildGuardArtifact(f, { forSnippet: false });
    let outPath = null;
    if (f.out) {
      outPath = path.resolve(f.out);
      fs.mkdirSync(path.dirname(outPath), { recursive: true });
      fs.writeFileSync(outPath, art.script, "utf8");
    }
    if (f.json) {
      console.log(
        JSON.stringify(
          {
            ok: true,
            mode: art.mode,
            unified: art.unified,
            bytes: art.bytes,
            sri: art.sri,
            version: art.version,
            guardHash: art.guardHash,
            out: outPath,
          },
          null,
          2
        )
      );
      return;
    }
    if (f.sri === true) {
      console.log(art.sri);
      return;
    }
    if (outPath) {
      console.log(
        `[proxysnare] Wrote ${art.bytes} bytes to ${outPath} (mode=${art.mode}, unified=${art.unified}, sri=${art.sri})`
      );
      return;
    }
    process.stdout.write(art.script);
    return;
  }

  if (cmd === "snippet") {
    const f = parseFlags(rest, { allowedFlags: SNIPPET_FLAGS });
    if (f.help) {
      printHelp();
      return;
    }
    const art = buildGuardArtifact(f, { forSnippet: true });
    if (f.json) {
      console.log(
        JSON.stringify(
          {
            ok: true,
            mode: art.mode,
            unified: art.unified,
            snippet: art.snippet,
            sri: art.sri,
            version: art.version,
            guardHash: art.guardHash,
          },
          null,
          2
        )
      );
      return;
    }
    console.log(art.snippet);
    return;
  }

  console.error(`Unknown command: ${cmd}`);
  printHelp();
  process.exit(1);
}

main().catch((err) => {
  console.error(err.message || err);
  process.exit(1);
});
