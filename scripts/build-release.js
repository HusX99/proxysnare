#!/usr/bin/env node
"use strict";

/**
 * Zero-dependency release builder for ProxySnare.
 *
 * Generates into `dist/`:
 *   - `proxysnare-cli.cjs`          Single-file zero-dependency executable CLI (`chmod 0755`)
 *   - `proxysnare-guard.js`         Standalone browser guard (`strict` mode)
 *   - `proxysnare-unified-guard.js` Unified ProxySnare + VeilBreak browser guard (`strict` mode, < 315,000 bytes)
 *   - `SRI.txt`                     Subresource Integrity (`sha384-...`), cache version & runtime `guardHash`
 *   - `SHA256SUMS.txt`              SHA-256 checksums (`sha256sum -c` compatible)
 */

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const MAX_UNIFIED_GUARD_BYTES = 315_000;

const rootDir = path.resolve(__dirname, "..");
const distDir = process.env.PROXYSNARE_RELEASE_OUT_DIR
  ? path.resolve(process.env.PROXYSNARE_RELEASE_OUT_DIR)
  : path.join(rootDir, "dist");
const pkg = JSON.parse(fs.readFileSync(path.join(rootDir, "package.json"), "utf8"));

const {
  createProxySnareMiddleware,
  createUnifiedMiddleware,
  computeGuardIntegrity,
} = require(path.join(rootDir, "src", "index.js"));

function sha256FileHex(bufOrStr) {
  return crypto.createHash("sha256").update(bufOrStr).digest("hex");
}

function stripLeadingShebang(src) {
  return src.startsWith("#!") ? src.replace(/^#![^\r\n]*\r?\n/, "") : src;
}

function buildStandaloneCliBundle() {
  const srcFiles = [
    "src/presets.js",
    "src/rate-limit.js",
    "src/polymorphic.js",
    "src/detector.js",
    "src/browser-guard.js",
    "src/middleware.js",
    "src/unified.js",
    "src/nl.js",
    "src/index.js",
    "bin/proxysnare.js",
  ];

  const pkgSubset = {
    name: pkg.name,
    version: pkg.version,
    description: pkg.description,
    license: pkg.license,
    engines: pkg.engines,
  };

  const moduleEntries = [
    `  "package.json": function (module) {\n    module.exports = ${JSON.stringify(pkgSubset)};\n  }`,
  ];

  for (const rel of srcFiles) {
    const abs = path.join(rootDir, rel);
    const raw = fs.readFileSync(abs, "utf8");
    const body = stripLeadingShebang(raw);
    moduleEntries.push(
      `  ${JSON.stringify(rel)}: function (module, exports, require, __filename, __dirname) {\n${body}\n  }`
    );
  }

  return `#!/usr/bin/env node
"use strict";
// ProxySnare v${pkg.version} — Single-File Zero-Dependency CLI & Library Bundle
const __nativeRequire = require;
const __path = __nativeRequire("node:path");
const __moduleBuiltin = __nativeRequire("node:module");
const __bundleRoot = __dirname;
const __cache = Object.create(null);

const __modules = {
${moduleEntries.join(",\n")}
};

function __resolveVirtual(fromDir, spec) {
  const joined = __path.posix.normalize(__path.posix.join(fromDir, spec));
  const cands = [joined, joined + ".js", joined + "/index.js"];
  for (let i = 0; i < cands.length; i++) {
    const c = cands[i];
    if (Object.prototype.hasOwnProperty.call(__modules, c)) return c;
  }
  return null;
}

function __load(id) {
  if (Object.prototype.hasOwnProperty.call(__cache, id)) {
    return __cache[id].exports;
  }
  const factory = __modules[id];
  if (!factory) {
    throw new Error("Bundled module not found: " + id);
  }
  const mod = { id, exports: {} };
  __cache[id] = mod;
  const posixDir = __path.posix.dirname(id);
  const vFile = __path.resolve(__bundleRoot, id);
  const vDir = __path.dirname(vFile);
  const localRequire = (spec) => {
    if (typeof spec === "string") {
      if (spec.startsWith("node:") || (typeof __moduleBuiltin.isBuiltin === "function" && __moduleBuiltin.isBuiltin(spec))) {
        return __nativeRequire(spec);
      }
      if (spec.startsWith("./") || spec.startsWith("../")) {
        const hit = __resolveVirtual(posixDir, spec);
        if (hit !== null) return __load(hit);
      }
    }
    return __nativeRequire(spec);
  };
  localRequire.resolve = __nativeRequire.resolve;
  factory(mod, mod.exports, localRequire, vFile, vDir);
  return mod.exports;
}

if (require.main === module) {
  __load("bin/proxysnare.js");
} else {
  module.exports = __load("src/index.js");
}
`;
}

function main() {
  const args = process.argv.slice(2);
  const skipUnified = args.includes("--standalone-only") || process.env.PROXYSNARE_SKIP_UNIFIED === "1";
  const envSecret =
    typeof process.env.PROXYSNARE_SECRET === "string" && process.env.PROXYSNARE_SECRET.length > 0
      ? process.env.PROXYSNARE_SECRET
      : undefined;
  const ecdsaHandshakeAuth = Boolean(envSecret);

  fs.rmSync(distDir, { recursive: true, force: true });
  fs.mkdirSync(distDir, { recursive: true });

  // 1. Single-file zero-dependency executable CLI
  const cliSource = buildStandaloneCliBundle();
  new vm.Script(stripLeadingShebang(cliSource), { filename: "proxysnare-cli.cjs" });
  const cliPath = path.join(distDir, "proxysnare-cli.cjs");
  fs.writeFileSync(cliPath, cliSource, { encoding: "utf8", mode: 0o755 });
  fs.chmodSync(cliPath, 0o755);

  // 2. Standalone strict browser guard
  const psMw = createProxySnareMiddleware({
    mode: "strict",
    protectedPaths: ["/api"],
    ...(envSecret !== undefined ? { secret: envSecret } : {}),
    ecdsaHandshakeAuth,
  });
  const guardJs = psMw._staticGuardJs;
  new vm.Script(guardJs, { filename: "proxysnare-guard.js" });
  const guardMeta = computeGuardIntegrity(guardJs);
  const guardPath = path.join(distDir, "proxysnare-guard.js");
  fs.writeFileSync(guardPath, guardJs, "utf8");

  const sriLines = [
    `proxysnare-guard.js  sri=${guardMeta.sri}  version=${guardMeta.version}  guardHash=${guardMeta.guardHash}`,
  ];
  const artifacts = ["proxysnare-cli.cjs", "proxysnare-guard.js"];

  // 3. Unified ProxySnare + VeilBreak strict browser guard (< 315,000 UTF-8 bytes)
  if (!skipUnified) {
    const uniMw = createUnifiedMiddleware({
      mode: "strict",
      protectedPaths: ["/api"],
      ...(envSecret !== undefined ? { secret: envSecret } : {}),
      ecdsaHandshakeAuth,
    });
    const unifiedGuardJs = uniMw.proxysnare._staticGuardJs;
    const unifiedBytes = Buffer.byteLength(unifiedGuardJs, "utf8");
    if (unifiedBytes >= MAX_UNIFIED_GUARD_BYTES) {
      throw new Error(
        `Unified guard bundle exceeded ${MAX_UNIFIED_GUARD_BYTES} UTF-8 byte cap (got ${unifiedBytes} bytes)`
      );
    }
    new vm.Script(unifiedGuardJs, { filename: "proxysnare-unified-guard.js" });
    const uniMeta = computeGuardIntegrity(unifiedGuardJs);
    const uniPath = path.join(distDir, "proxysnare-unified-guard.js");
    fs.writeFileSync(uniPath, unifiedGuardJs, "utf8");
    sriLines.push(
      `proxysnare-unified-guard.js  sri=${uniMeta.sri}  version=${uniMeta.version}  guardHash=${uniMeta.guardHash}`
    );
    artifacts.push("proxysnare-unified-guard.js");
  }

  // 4. SRI.txt & SHA256SUMS.txt
  const sriPath = path.join(distDir, "SRI.txt");
  fs.writeFileSync(sriPath, `${sriLines.join("\n")}\n`, "utf8");
  artifacts.push("SRI.txt");

  const sumLines = artifacts.map((name) => {
    const buf = fs.readFileSync(path.join(distDir, name));
    return `${sha256FileHex(buf)}  ${name}`;
  });
  const sumsPath = path.join(distDir, "SHA256SUMS.txt");
  fs.writeFileSync(sumsPath, `${sumLines.join("\n")}\n`, "utf8");

  for (const name of [...artifacts, "SHA256SUMS.txt"]) {
    const fullPath = path.join(distDir, name);
    const sz = fs.statSync(fullPath).size;
    const disp = path.relative(rootDir, fullPath) || fullPath;
    console.log(`[build:release] ${disp} (${sz} bytes)`);
  }
}

main();
