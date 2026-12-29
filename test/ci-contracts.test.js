"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const ROOT = path.resolve(__dirname, "..");

function read(rel) {
  return fs.readFileSync(path.join(ROOT, rel), "utf8");
}

function listWorkflows() {
  const dir = path.join(ROOT, ".github", "workflows");
  return fs
    .readdirSync(dir)
    .filter((f) => f.endsWith(".yml") || f.endsWith(".yaml"))
    .sort()
    .map((f) => ({ name: f, text: read(path.join(".github", "workflows", f)) }));
}

function indentOf(line) {
  return line.length - line.trimStart().length;
}

function extractJob(yaml, jobId) {
  const lines = yaml.split(/\r?\n/);
  const header = `  ${jobId}:`;
  const start = lines.findIndex((l) => l === header);
  assert.ok(start !== -1, `Missing job '${jobId}'`);
  let end = lines.length;
  for (let i = start + 1; i < lines.length; i++) {
    const l = lines[i];
    if (/^  [A-Za-z0-9_-]+:/.test(l) || /^[A-Za-z0-9_-]+:/.test(l)) {
      end = i;
      break;
    }
  }
  const body = lines.slice(start + 1, end).join("\n");
  assert.ok(body.length > 50, `Job '${jobId}' body unexpectedly empty`);
  return body;
}

function extractOnHeader(yaml) {
  const m = yaml.match(/^on:\r?\n([\s\S]*?)(?=^[a-zA-Z0-9_-]+:)/m);
  assert.ok(m, "Workflow must contain top-level on: block");
  return m[1];
}

function extractStepsUsing(section, actionPrefix) {
  const lines = section.split(/\r?\n/);
  const steps = [];
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^(\s*)(?:-\s*)?uses:\s*['"]?([^\s'"#]+)['"]?/);
    if (!m || !m[2].startsWith(actionPrefix)) continue;
    const isListItem = /^\s*-\s+uses:/.test(lines[i]);
    const stepIndent = isListItem ? m[1].length : Math.max(0, m[1].length - 2);
    let end = lines.length;
    for (let j = i + 1; j < lines.length; j++) {
      const l = lines[j];
      const trimmed = l.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      if (indentOf(l) <= stepIndent) {
        end = j;
        break;
      }
    }
    steps.push(lines.slice(i, end).join("\n"));
  }
  return steps;
}

test("GitHub Actions workflows enforce SHA pinning, persist-credentials:false, permissions, concurrency, and safe expressions", () => {
  const workflows = listWorkflows();
  assert.ok(workflows.length >= 3, "Expected ci.yml, security.yml, release.yml");

  for (const { name, text } of workflows) {
    assert.match(text, /^permissions:\r?\n\s+contents:\s*read\b/m, `${name} must declare least-privilege top-level permissions`);
    assert.doesNotMatch(text, /\bwrite-all\b/, `${name} must never grant write-all permissions`);
    assert.match(text, /^concurrency:/m, `${name} must declare a concurrency block`);

    const lines = text.split(/\r?\n/);
    let inRunBlock = false;
    let runIndent = 0;

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();
      const ind = indentOf(line);

      if (inRunBlock) {
        if (trimmed && ind <= runIndent) {
          inRunBlock = false;
        } else {
          assert.doesNotMatch(
            line,
            /\$\{\{\s*(?:github\.event\.|github\.head_ref\b)/,
            `${name}:${i + 1} must not interpolate untrusted GitHub context directly inside run:`
          );
        }
      }

      if (!inRunBlock && /^\s*(?:-\s*)?run:\s*[|>][-+]?\s*(?:#.*)?$/.test(line)) {
        inRunBlock = true;
        runIndent = /^\s*-\s+run:/.test(line) ? ind + 2 : ind;
      } else if (!inRunBlock && /^\s*(?:-\s*)?run:\s*\S/.test(line)) {
        assert.doesNotMatch(
          line,
          /\$\{\{\s*(?:github\.event\.|github\.head_ref\b)/,
          `${name}:${i + 1} must not interpolate untrusted GitHub context directly inside run:`
        );
      }

      if (!inRunBlock) {
        const usesMatch = line.match(/^(\s*)(?:-\s*)?uses:\s*['"]?([^\s'"#]+)['"]?/);
        if (usesMatch) {
          const ref = usesMatch[2];
          assert.match(
            ref,
            /@[0-9a-f]{40}$/,
            `${name}:${i + 1} must pin action to a 40-char lowercase commit SHA: ${ref}`
          );
          if (ref.startsWith("actions/checkout@")) {
            const isListItem = /^\s*-\s+uses:/.test(line);
            const stepIndent = isListItem ? usesMatch[1].length : Math.max(0, usesMatch[1].length - 2);
            let found = false;
            for (let j = i + 1; j < lines.length; j++) {
              const nextTrim = lines[j].trim();
              if (!nextTrim || nextTrim.startsWith("#")) continue;
              if (indentOf(lines[j]) <= stepIndent) break;
              if (/^\s+persist-credentials:\s*false(?:\s*#.*)?$/.test(lines[j])) {
                found = true;
                break;
              }
            }
            assert.ok(found, `${name}:${i + 1} actions/checkout must set persist-credentials: false within its own step`);
          }
        }

        if (/^\s*if:/.test(line)) {
          let ifExpr = line;
          for (let j = i + 1; j < lines.length; j++) {
            const nextTrim = lines[j].trim();
            if (!nextTrim || nextTrim.startsWith("#")) continue;
            if (indentOf(lines[j]) <= ind) break;
            ifExpr += "\n" + lines[j];
          }
          assert.doesNotMatch(
            ifExpr,
            /\bsecrets\./,
            `${name}:${i + 1} must never reference secrets.* inside if:`
          );
        }
      }

      assert.doesNotMatch(
        line,
        /\b(?:python3(?:\b|$)|python\s+-|pip3?\s+install|actions\/setup-python|pytest\b|virtualenv\b)/i,
        `${name}:${i + 1} must not depend on Python tooling`
      );
    }
  }
});

test("ci.yml avoids tag trigger storms and isolates @types/node from node_shims TypeScript tests", () => {
  const ci = read(".github/workflows/ci.yml");
  assert.doesNotMatch(extractOnHeader(ci), /^\s*tags:/m, "ci.yml must not trigger on release tags");
  assert.match(ci, /node:\s*\["20",\s*"22"\]/);
  assert.match(ci, /windows-2025/);
  assert.match(ci, /macos-15/);
  assert.match(
    ci,
    /npm install --prefer-offline --no-save --no-package-lock --ignore-scripts typescript@5\.9\.3/
  );
  assert.match(ci, /CI_REQUIRE_TSC:\s*\$\{\{\s*matrix\.node == '22' && '1' \|\| ''\s*\}\}/);
  assert.match(ci, /TYPES_DIR="\$RUNNER_TEMP\/ts-types"/);
  assert.match(ci, /--typeRoots "\$TYPES_DIR\/node_modules\/@types" --types node \.ci_typecheck\.mts/);
  assert.doesNotMatch(
    ci,
    /node --test --test-name-pattern "61\\\.|67\\\."/,
    "ci.yml must run tests 61/67 in the single npm test pass rather than duplicating execution"
  );
});

test("ci.yml runs real headless Chromium smoke job in $RUNNER_TEMP/pw without npm tarball or dependency leaks", () => {
  const ci = read(".github/workflows/ci.yml");
  const job = extractJob(ci, "browser-smoke");
  assert.match(job, /^\s+runs-on:\s*ubuntu-latest\b/m);
  assert.match(job, /^\s+timeout-minutes:\s*\d+/m);

  const checkoutSteps = extractStepsUsing(job, "actions/checkout@");
  assert.equal(checkoutSteps.length, 1, "browser-smoke must checkout repo with SHA-pinned actions/checkout");
  assert.match(checkoutSteps[0], /persist-credentials:\s*false/);

  const nodeSteps = extractStepsUsing(job, "actions/setup-node@");
  assert.equal(nodeSteps.length, 1, "browser-smoke must setup Node via SHA-pinned actions/setup-node");

  const cacheSteps = extractStepsUsing(job, "actions/cache@");
  assert.equal(cacheSteps.length, 1, "browser-smoke must cache Playwright binaries via SHA-pinned actions/cache");

  assert.match(job, /^\s+id:\s*pw_cache\b/m, "browser-smoke actions/cache step must declare id: pw_cache");
  assert.match(job, /--prefix\s+"\$RUNNER_TEMP\/pw"/, "Playwright must install outside the repo in $RUNNER_TEMP/pw");
  assert.match(job, /--ignore-scripts/, "Playwright npm install must pass --ignore-scripts");
  assert.match(job, /playwright(?:-core)?@[0-9]+\.[0-9]+\.[0-9]+/, "Playwright version in CI must be pinned");
  assert.match(
    job,
    /if:\s*steps\.pw_cache\.outputs\.cache-hit\s*!=\s*'true'/,
    "browser-smoke must skip Chromium headless-shell download on cache hit"
  );
  assert.match(
    job,
    /playwright(?:-core)?"\s+install\s+--only-shell\s+chromium\b/,
    "browser-smoke must install Chromium headless shell only"
  );
  assert.match(
    job,
    /playwright(?:-core)?"\s+install-deps\s+chromium-headless-shell\b/,
    "browser-smoke must install headless-shell OS dependencies"
  );
  assert.doesNotMatch(
    job,
    /playwright(?:-core)?"\s+install\s+--with-deps\s+chromium\b/,
    "browser-smoke must not unconditionally download full Chromium"
  );
  assert.match(job, /NODE_PATH="\$RUNNER_TEMP\/pw\/node_modules"\s+node\s+test\/browser-smoke\.mjs/);
  assert.match(job, /git status --porcelain/);

  const smokePath = path.join(ROOT, "test", "browser-smoke.mjs");
  assert.ok(fs.existsSync(smokePath), "test/browser-smoke.mjs must exist");

  const pkg = JSON.parse(read("package.json"));
  assert.ok(
    !pkg.files.some((f) => {
      const norm = String(f).replace(/^\.\//, "").replace(/\/+$/, "");
      return norm === "test" || norm === "test/browser-smoke.mjs" || norm.startsWith("test/");
    }),
    "test/ and test/browser-smoke.mjs must remain excluded from npm tarball files allowlist"
  );
  for (const field of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "bundledDependencies", "bundleDependencies"]) {
    const val = pkg[field];
    assert.ok(
      val === undefined || val === false || (typeof val === "object" && val !== null && Object.keys(val).length === 0),
      `package.json must keep zero ${field}`
    );
  }
});

test("release.yml gates publish-oci on publish, orders dual-arch Trivy scans with shared cache, and attests before promotion", () => {
  const rel = read(".github/workflows/release.yml");
  const oci = extractJob(rel, "publish-oci");
  assert.match(oci, /^\s+needs:\s*\[publish\]/m, "publish-oci must depend strictly on publish");
  assert.match(oci, /Attest SLSA build provenance for staged OCI index digest BEFORE promoting tags/);
  assert.doesNotMatch(oci, /--skip-db-update|TRIVY_SKIP_DB_UPDATE|offline-scan/i);

  const trivySteps = extractStepsUsing(oci, "aquasecurity/trivy-action@");
  assert.equal(trivySteps.length, 2, "publish-oci must run exactly two Trivy image scans (amd64 + arm64)");
  assert.match(trivySteps[0], /image-ref:\s*"ghcr\.io\/husx99\/proxysnare@\$\{\{\s*steps\.digests\.outputs\.amd64\s*\}\}"/);
  assert.match(trivySteps[1], /image-ref:\s*"ghcr\.io\/husx99\/proxysnare@\$\{\{\s*steps\.digests\.outputs\.arm64\s*\}\}"/);
  for (const step of trivySteps) {
    assert.match(step, /exit-code:\s*"1"/);
    assert.match(step, /severity:\s*"CRITICAL"/);
    assert.match(step, /cache-dir:\s*"\$\{\{\s*runner\.temp\s*\}\}\/trivy-cache"/);
  }
  assert.doesNotMatch(trivySteps[0], /skip-setup-trivy:\s*"true"|cache:\s*"false"/);
  assert.match(trivySteps[1], /cache:\s*"false"/);
  assert.match(trivySteps[1], /skip-setup-trivy:\s*"true"/);
});

test("Redundant CircleCI, nFPM, and Nix flake files are absent and release.yml keeps lean signed release channels", () => {
  for (const removed of [".circleci/config.yml", "packaging/nfpm.yaml", "flake.nix", "SECURITY.md", "renovate.json", ".gitleaks.toml", "scripts"]) {
    assert.equal(fs.existsSync(path.join(ROOT, removed)), false, `${removed} must remain absent`);
  }
  assert.equal(fs.existsSync(path.join(ROOT, ".circleci")), false, ".circleci directory must remain absent");
  for (const kept of [".github/SECURITY.md", ".github/renovate.json", ".github/gitleaks.toml", "packaging/build-release.js"]) {
    assert.equal(fs.existsSync(path.join(ROOT, kept)), true, `${kept} must stay intact`);
  }

  const rel = read(".github/workflows/release.yml");
  assert.doesNotMatch(rel, /\bnfpm\b/i, "release.yml must omit nFPM");
  assert.doesNotMatch(rel, /\bverify-packages\b/, "release.yml must omit verify-packages");
  assert.doesNotMatch(rel, /\.(?:deb|rpm|apk)\b/, "release.yml must omit .deb/.rpm/.apk artifacts");

  const buildJob = extractJob(rel, "verify-and-build");
  assert.match(buildJob, /cyclonedx/, "verify-and-build must generate CycloneDX SBOM");
  assert.match(buildJob, /proxysnare-sbom\.cdx\.json/, "verify-and-build must verify and upload CycloneDX SBOM");
  assert.match(buildJob, /SHA256SUMS\.txt/, "verify-and-build must generate unified SHA256SUMS.txt");
  for (const lockstepFile of [
    "package.json",
    "Dockerfile",
    "packaging/Dockerfile.oci",
    "assets/badges/version.svg",
    "bin/proxysnare.js",
    "src/browser-guard.js",
    "CHANGELOG.md",
  ]) {
    assert.ok(buildJob.includes(lockstepFile), `release.yml verify-and-build must check version parity for ${lockstepFile}`);
  }

  const pubJob = extractJob(rel, "publish");
  assert.match(pubJob, /^\s+needs:\s*\[verify-and-build\]/m, "publish must depend only on verify-and-build");
  assert.match(pubJob, /cosign sign-blob/, "publish must sign SHA256SUMS.txt with keyless Cosign");
  assert.match(pubJob, /actions\/attest-build-provenance@/, "publish must attest SLSA build provenance");
  assert.match(pubJob, /proxysnare-sbom\.cdx\.json/, "publish must publish CycloneDX SBOM");

  extractJob(rel, "publish-oci");
  extractJob(rel, "sync-taps");
  extractJob(rel, "publish-aur");
  const npmJob = extractJob(rel, "publish-npm");
  assert.match(npmJob, /npm publish --provenance --access public/, "publish-npm must publish via OIDC provenance");

  const ci = read(".github/workflows/ci.yml");
  assert.doesNotMatch(ci, /packaging\/nfpm\.yaml|\bnfpm\b/i, "ci.yml must not reference packaging/nfpm.yaml");
});

test("Manifests, Dockerfiles, badge, runtime fallbacks, and CHANGELOG stay in 100% SemVer lockstep", () => {
  const pkg = JSON.parse(read("package.json"));
  const ver = pkg.version;
  assert.match(ver, /^[0-9]+\.[0-9]+\.[0-9]+$/, "package.json version must be strict MAJOR.MINOR.PATCH");

  assert.ok(read("Dockerfile").includes(`ARG VERSION=${ver}`), "Dockerfile VERSION drift");
  assert.ok(read("packaging/Dockerfile.oci").includes(`ARG VERSION=${ver}`), "packaging/Dockerfile.oci VERSION drift");
  assert.ok(read("assets/badges/version.svg").includes(ver), "assets/badges/version.svg version drift");
  assert.ok(read("bin/proxysnare.js").includes(`"${ver}"`), "bin/proxysnare.js fallback version drift");
  assert.ok(read("src/browser-guard.js").includes(`"${ver}"`), "src/browser-guard.js fallback version drift");
  assert.ok(read("CHANGELOG.md").includes(`## [${ver}] - `), "CHANGELOG.md missing version section");
  const escapedVer = ver.replace(/\./g, "\\.");
  const secVerRe = new RegExp(`\\(\`v${escapedVer}\`\\)`);
  assert.match(read(".github/SECURITY.md"), secVerRe, ".github/SECURITY.md version drift");
  assert.doesNotMatch(`(\`v${ver}0\`)`, secVerRe, ".github/SECURITY.md version matcher must reject prefix-only matches");
  const pkgDoc = read("docs/PACKAGING.md");
  const pkgVerMatches = [...pkgDoc.matchAll(/^VER="([0-9]+\.[0-9]+\.[0-9]+)"$/gm)];
  assert.ok(pkgVerMatches.length >= 2, "docs/PACKAGING.md must pin VER in download and attestation snippets");
  for (const m of pkgVerMatches) {
    assert.equal(m[1], ver, `docs/PACKAGING.md VER="${m[1]}" drifts from ${ver}`);
  }
  for (const m of pkgDoc.matchAll(/releases\/download\/v([0-9]+\.[0-9]+\.[0-9]+)\//g)) {
    assert.equal(m[1], ver, `docs/PACKAGING.md hardcoded release URL version ${m[1]} drifts from ${ver}`);
  }
  assert.ok(read("mcp/Cargo.toml").includes(`version = "${ver}"`), "mcp/Cargo.toml version drift");
  assert.ok(read("mcp/Cargo.lock").includes(`version = "${ver}"`), "mcp/Cargo.lock version drift");
  assert.ok(read("mcp/src/domain.rs").includes(`v${ver}`), "mcp/src/domain.rs version drift");
  assert.ok(read("packaging/homebrew/proxysnare.rb").includes(`version "${ver}"`), "packaging/homebrew/proxysnare.rb version drift");
  const scoopPkg = JSON.parse(read("packaging/scoop/proxysnare.json"));
  assert.equal(scoopPkg.version, ver, "packaging/scoop/proxysnare.json version drift");
  assert.ok(read("packaging/aur/PKGBUILD").includes(`pkgver=${ver}`), "packaging/aur/PKGBUILD version drift");
});

test("Agent Skills conform to agentskills.io, stay modular, match live CLI/MCP contracts, and README exposes one-command install", () => {
  const expectedSkills = ["proxysnare", "proxysnare-protect", "proxysnare-mcp-triage"];
  const skillsRoot = path.join(ROOT, "skills");
  const actualSkills = fs
    .readdirSync(skillsRoot, { withFileTypes: true })
    .filter((e) => e.isDirectory())
    .map((e) => e.name)
    .sort();
  assert.deepEqual(actualSkills, [...expectedSkills].sort(), "Modular skills directory set drift");

  const pkg = JSON.parse(read("package.json"));
  assert.ok(
    !pkg.files.some((f) => String(f).replace(/\/+$/, "") === "skills"),
    "skills/ must remain excluded from npm tarball files allowlist"
  );

  const helpOut = execFileSync(process.execPath, [path.join(ROOT, "bin", "proxysnare.js"), "--help"], { encoding: "utf8" });
  const subcommandFlags = new Map();
  const cmdSection = helpOut.split(/^Commands:\n/m)[1]?.split(/^Environment:\n/m)[0] || "";
  let currentSubs = [];
  for (const rawLine of cmdSection.split("\n")) {
    const startMatch = rawLine.match(/^\s+node bin\/proxysnare\.js\s+([a-z|]+)(.*)$/);
    if (startMatch) {
      currentSubs = startMatch[1].split("|");
      for (const s of currentSubs) {
        if (!subcommandFlags.has(s)) subcommandFlags.set(s, new Set());
      }
    }
    const lineFlags = rawLine.match(/--[a-z][a-z0-9-]*/g) || [];
    for (const s of currentSubs) {
      for (const fl of lineFlags) subcommandFlags.get(s).add(fl);
    }
  }
  const combinedDts = `${read("src/middleware.d.ts")}\n${read("src/detector.d.ts")}\n${read("src/unified.d.ts")}`;
  const validMiddlewareKeys = new Set(
    [...combinedDts.matchAll(/^\s{2}(?:readonly\s+)?([A-Za-z][A-Za-z0-9]*)\??:/gm)].map((m) => m[1])
  );
  const forbiddenMiddlewareKeys = new Set(["paths", "debugHeaders", "stealth"]);
  const assertCleanFencedCodeBlocks = (relPath, md) => {
    let fenceChar = null;
    let fenceLen = 0;
    const lines = md.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (!fenceChar) {
        const open = line.match(/^\s*(`{3,}|~{3,})(.*)$/);
        if (!open) continue;
        const ch = open[1][0];
        const info = open[2];
        if (ch === "`" && info.includes("`")) continue;
        const lang = info.trim().split(/\s+/)[0] || "";
        assert.match(lang, /^[a-z0-9][a-z0-9_+-]*$/i, `${relPath}:${i + 1} opening fenced code block must declare a valid language`);
        fenceChar = ch;
        fenceLen = open[1].length;
      } else {
        const close = line.match(/^\s*(`{3,}|~{3,})\s*$/);
        if (close && close[1][0] === fenceChar && close[1].length >= fenceLen) {
          fenceChar = null;
          fenceLen = 0;
        }
      }
    }
    assert.equal(fenceChar, null, `${relPath} has an unclosed fenced code block`);
  };

  for (const name of expectedSkills) {
    const skillDir = path.join(skillsRoot, name);
    const md = read(`skills/${name}/SKILL.md`).replace(/\r\n/g, "\n");
    const fm = md.match(/^---\n([\s\S]*?)\n---\n/);
    assert.ok(fm, `skills/${name}/SKILL.md must have YAML frontmatter`);
    const header = fm[1];
    assert.match(header, new RegExp(`^name:\\s*${name}$`, "m"));
    assert.match(header, /^license:\s*Apache-2\.0$/m);
    const descMatch = header.match(/^description:\s*>-?\n((?:  .+\n?)+)/m);
    assert.ok(descMatch, `skills/${name}/SKILL.md must declare a non-empty description`);
    const descText = descMatch[1].replace(/^  /gm, "").trim();
    assert.ok(descText.length >= 40 && descText.length <= 1024, `${name} description length ${descText.length} out of bounds`);
    const compatMatch = header.match(/^compatibility:\s*(.+)$/m);
    const compatText = compatMatch ? compatMatch[1].trim() : "";
    assert.ok(compatText.length > 0 && compatText.length <= 500, `${name} compatibility must be 1..500 chars`);
    assert.ok(md.split("\n").length <= 140, `skills/${name}/SKILL.md must stay modular and concise`);

    const lic = read(`skills/${name}/LICENSE`);
    assert.ok(lic.includes("Apache License") && lic.includes("Version 2.0"), `skills/${name}/LICENSE must be Apache-2.0`);

    const refDir = path.join(skillDir, "references");
    const refFiles = fs.existsSync(refDir)
      ? fs.readdirSync(refDir).filter((f) => f.endsWith(".md")).map((f) => `skills/${name}/references/${f}`)
      : [];
    for (const relPath of [`skills/${name}/SKILL.md`, ...refFiles]) {
      const content = read(relPath).replace(/\r\n/g, "\n");
      assertCleanFencedCodeBlocks(relPath, content);
      const bashBlocks = [...content.matchAll(/```bash\n([\s\S]*?)```/g)].map((m) => m[1]);
      for (const block of bashBlocks) {
        const joined = block.replace(/\\\n/g, " ");
        for (const rawLine of joined.split("\n")) {
          const line = rawLine.trim();
          if (!line || line.startsWith("#")) continue;
          assert.doesNotMatch(line, /(?:^|\s)--(?:secret|token|key)(?=$|\s|=)/, `${relPath} must never pass secrets via CLI argv flags`);
          assert.doesNotMatch(line, /\bALLOW_PLAYWRIGHT\b/, `${relPath} must never enable ALLOW_PLAYWRIGHT in commands`);
          if (/\bproxysnare\b/.test(line)) {
            const tokens = line.match(/"[^"]*"|'[^']*'|\S+/g) || [];
            const psIdx = tokens.indexOf("proxysnare");
            const sub = psIdx >= 0 ? tokens[psIdx + 1] : null;
            for (const flag of new Set(line.match(/--[a-z][a-z0-9-]*/g) || [])) {
              if (flag === "--help") continue;
              const allowed = sub && !sub.startsWith("-") ? subcommandFlags.get(sub) : null;
              assert.ok(allowed, `${relPath}: unknown proxysnare subcommand '${sub}' in '${line}'`);
              assert.ok(allowed.has(flag), `${relPath}: flag '${flag}' invalid for 'proxysnare ${sub}'`);
            }
          }
        }
      }
      for (const jsMatch of content.matchAll(/```(?:javascript|js)\n([\s\S]*?)```/g)) {
        const jsBlock = jsMatch[1];
        for (const call of jsBlock.matchAll(/create(?:ProxySnare|Unified)Middleware\s*\(\s*\{([\s\S]*?)\}\s*\)/g)) {
          for (const keyMatch of call[1].matchAll(/^\s*([A-Za-z][A-Za-z0-9]*)\s*:/gm)) {
            const key = keyMatch[1];
            assert.ok(!forbiddenMiddlewareKeys.has(key), `${relPath}: invalid ignored middleware option '${key}'`);
            assert.ok(validMiddlewareKeys.has(key), `${relPath}: middleware option '${key}' not found in TypeScript definitions`);
          }
        }
      }
      const canonSkillDir = fs.realpathSync(skillDir);
      for (const m of content.matchAll(/\]\(([^)\s]+)\)/g)) {
        const target = m[1].split("#")[0];
        if (!target || /^(?:https?:|mailto:)/i.test(target)) continue;
        assert.ok(!target.split("/").includes(".."), `${relPath} must stay self-contained without parent '..' segments`);
        const resolved = path.resolve(path.dirname(path.join(ROOT, relPath)), target);
        assert.ok(fs.existsSync(resolved), `${relPath} broken link '${target}'`);
        assert.ok(fs.realpathSync(resolved).startsWith(canonSkillDir + path.sep), `${relPath} escaping link '${target}'`);
      }
    }
  }

  const mcpToolsSrc = read("mcp/src/tools.rs");
  const mcpToolNames = [...new Set([...mcpToolsSrc.matchAll(/name:\s*"(proxysnare_[a-z_]+)"/g)].map((m) => m[1]))];
  assert.ok(mcpToolNames.length >= 5, "Expected >= 5 MCP tools in mcp/src/tools.rs");
  const mcpSkill = read("skills/proxysnare-mcp-triage/SKILL.md");
  for (const toolName of mcpToolNames) {
    assert.ok(mcpSkill.includes(`\`${toolName}\``), `skills/proxysnare-mcp-triage/SKILL.md missing live MCP tool \`${toolName}\``);
  }

  const readme = read("README.md");
  assert.match(readme, /^## AI Agent Skill$/m);
  assert.match(readme, /npx skills add (?:"HusX99\/proxysnare"|HusX99\/proxysnare)(?:\s|$)/);
  for (const name of expectedSkills) {
    assert.ok(readme.includes(`\`${name}\``), `README.md AI Agent Skill section must list modular skill '${name}'`);
  }
  const docFiles = fs.readdirSync(path.join(ROOT, "docs")).filter((f) => f.endsWith(".md")).map((f) => path.join("docs", f));
  for (const relPath of ["README.md", ...docFiles]) {
    assertCleanFencedCodeBlocks(relPath, read(relPath));
  }
  assert.ok(readme.includes("https://skills.sh/husx99/proxysnare/proxysnare"));
  assert.ok(readme.includes("(skills/proxysnare/SKILL.md)"));
});

test("npm tarball excludes assets/, README uses raw GitHub asset URLs, and workflow allowlists reject assets/", () => {
  const pkg = JSON.parse(read("package.json"));
  assert.ok(
    !pkg.files.some((f) => {
      const norm = String(f).replace(/^\.\//, "").replace(/\/+$/, "");
      return norm === "assets" || norm.startsWith("assets/");
    }),
    "assets/ must be excluded from package.json files allowlist"
  );

  for (const wf of [".github/workflows/ci.yml", ".github/workflows/security.yml", ".github/workflows/release.yml"]) {
    const content = read(wf);
    assert.doesNotMatch(
      content,
      /startsWith\(["']assets\/["']\)/,
      `${wf} npm tarball allowlist must strictly exclude assets/`
    );
    assert.match(
      content,
      /p\.startsWith\("src\/"\)\s*\|\|\s*p\.startsWith\("bin\/"\)\s*\|\|\s*p\.startsWith\("docs\/"\)/,
      `${wf} npm tarball allowlist must strictly enumerate src/, bin/, docs/ only`
    );
  }

  const readme = read("README.md");
  assert.doesNotMatch(
    readme,
    /\b(?:src|srcset)=["'](?:\.\/)?assets\//,
    "README.md must not use relative assets/ image URLs after removing assets/ from npm tarball"
  );
  assert.doesNotMatch(readme, /!\[[^\]]*\]\((?:\.\/)?assets\//, "README.md must not use relative Markdown assets/ links");
  assert.doesNotMatch(readme, /```mermaid/i, "README.md must use standalone light/dark SVGs instead of raw Mermaid blocks");
  assert.doesNotMatch(readme, /img\.shields\.io/i, "README.md must not rely on external img.shields.io badges");
  assert.ok(
    readme.includes("https://github.com/HusX99/proxysnare/actions/workflows/ci.yml/badge.svg?branch=main"),
    "README.md must use native GitHub Actions CI badge"
  );
  for (const asset of [
    "proxysnare-hero-dark.svg",
    "proxysnare-hero-light.svg",
    "proxysnare-flow-dark.svg",
    "proxysnare-flow-light.svg",
    "proxysnare-arch-dark.svg",
    "proxysnare-arch-light.svg",
    "badges/version.svg",
    "badges/deps.svg",
    "badges/license.svg",
  ]) {
    assert.ok(
      fs.existsSync(path.join(ROOT, "assets", asset)),
      `Missing repository asset assets/${asset}`
    );
    assert.ok(
      readme.includes(`https://raw.githubusercontent.com/HusX99/proxysnare/main/assets/${asset}`),
      `README.md must reference absolute raw GitHub URL for ${asset}`
    );
  }
  const externalSvgRefRe = /(?:https?:\/\/|\b(?:(?:xlink:)?href|src)\s*=\s*["']\s*\/\/|\burl\(\s*["']?\s*\/\/)/i;
  assert.equal(externalSvgRefRe.test('<image href="//example.com/diagram.svg"/>'), true, "must reject scheme-relative href");
  assert.equal(externalSvgRefRe.test('<rect style="fill:url(//example.com/grad)"/>'), true, "must reject scheme-relative CSS url()");
  assert.equal(externalSvgRefRe.test('<rect filter="url(#psa-light-shadow)"/><use href="#local-id"/>'), false, "must allow local fragment references");
  for (const diag of [
    "proxysnare-flow-dark.svg",
    "proxysnare-flow-light.svg",
    "proxysnare-arch-dark.svg",
    "proxysnare-arch-light.svg",
  ]) {
    const svg = read(`assets/${diag}`);
    const cleaned = svg.replace(/\bxmlns="http:\/\/www\.w3\.org\/2000\/svg"/, "");
    assert.match(svg, /role="img"/, `${diag} must set role="img"`);
    assert.match(svg, /<title>[^<]+<\/title>/, `${diag} must declare <title>`);
    assert.match(svg, /aria-label="[^"]+"/, `${diag} must declare aria-label`);
    assert.match(svg, /prefers-reduced-motion:\s*reduce/, `${diag} must include reduced-motion fallback`);
    assert.doesNotMatch(svg, /<script|<foreignObject|@import/i, `${diag} must not contain scripts, foreignObject, or @import`);
    assert.doesNotMatch(cleaned, externalSvgRefRe, `${diag} must not reference external or scheme-relative URLs`);
  }
});

test("security.yml enforces Trivy HIGH,CRITICAL SARIF gate (ignore-unfixed) and zero-dependency assertion instead of temp-lockfile npm audit", () => {
  const sec = read(".github/workflows/security.yml");

  const trivyJob = extractJob(sec, "trivy-fs");
  const trivySteps = extractStepsUsing(trivyJob, "aquasecurity/trivy-action@");
  assert.equal(trivySteps.length, 1, "trivy-fs must run a single-pass Trivy scan");
  assert.match(trivySteps[0], /format:\s*"sarif"/);
  assert.match(trivySteps[0], /ignore-unfixed:\s*true/);
  assert.match(trivySteps[0], /exit-code:\s*"0"/);
  assert.match(trivyJob, /HIGH,CRITICAL/, "trivy-fs must gate on both HIGH and CRITICAL severities");
  assert.match(trivyJob, /HIGH\|CRITICAL/, "SARIF message regex must detect both HIGH and CRITICAL severities");
  assert.match(trivyJob, /tags\.includes\("HIGH"\)/, "SARIF tag check must fail on HIGH findings");
  assert.match(trivyJob, /tags\.includes\("CRITICAL"\)/, "SARIF tag check must fail on CRITICAL findings");
  assert.match(trivyJob, /res\?\.level[\s\S]*===\s*"error"/, "SARIF gate must fall back to SARIF level === 'error'");

  const gitleaksJob = extractJob(sec, "gitleaks");
  assert.doesNotMatch(gitleaksJob, /\/tmp\/gitleaks\b/, "gitleaks must not use fixed /tmp/gitleaks directory");
  assert.match(
    gitleaksJob,
    /(?:\$RUNNER_TEMP\/gitleaks|mktemp -d)/,
    "gitleaks must use $RUNNER_TEMP/gitleaks or mktemp -d"
  );
  const glCalls = [...gitleaksJob.matchAll(/"\$GL"\s+(?:dir|git)\b[^\n]*/g)].map((m) => m[0]);
  assert.equal(glCalls.length, 4, "security.yml gitleaks must run 1 dir + 3 git branches");
  for (const call of glCalls) {
    assert.ok(call.includes("--config .github/gitleaks.toml"), `gitleaks command missing --config .github/gitleaks.toml: ${call}`);
  }

  const scJob = extractJob(sec, "node-supply-chain");
  assert.doesNotMatch(scJob, /\bnpm audit\b/, "0-dependency package should not run redundant temp-lockfile npm audit");
  assert.doesNotMatch(scJob, /--package-lock-only/, "security.yml must not generate a throwaway package-lock.json");
  for (const field of ["dependencies", "optionalDependencies", "peerDependencies", "bundledDependencies", "bundleDependencies"]) {
    assert.ok(scJob.includes(`"${field}"`), `node-supply-chain must assert zero ${field} in package.json`);
  }
});

test("ci.yml wires built-in Node coverage gate and ESM consumer smoke check covering every package.json subpath export", () => {
  const pkg = JSON.parse(read("package.json"));
  const testScript = String(pkg.scripts?.test || "");
  const covScript = String(pkg.scripts?.coverage || "");
  assert.match(covScript, /--experimental-test-coverage/);
  assert.match(covScript, /--test-coverage-include=/);
  const floorMatch = covScript.match(/--test-coverage-lines=(\d+)/);
  assert.ok(floorMatch, "package.json coverage script must enforce --test-coverage-lines=<floor>");
  const floor = Number(floorMatch[1]);
  assert.ok(floor >= 80 && floor <= 95, `coverage floor ${floor} should be realistic (80..95)`);

  // Every test/*.test.js file on disk must be wired into both npm test and npm run coverage
  const diskTestFiles = fs
    .readdirSync(path.join(ROOT, "test"))
    .filter((f) => f.endsWith(".test.js"))
    .sort()
    .map((f) => `test/${f}`);
  assert.ok(diskTestFiles.length >= 10, "Expected modular test/*.test.js files");
  for (const tf of diskTestFiles) {
    assert.ok(testScript.split(/\s+/).includes(tf), `package.json scripts.test missing ${tf}`);
    assert.ok(covScript.split(/\s+/).includes(tf), `package.json scripts.coverage missing ${tf}`);
  }

  const ci = read(".github/workflows/ci.yml");
  const testJob = extractJob(ci, "test");
  assert.match(testJob, /\bnpm run coverage\b/, "ci.yml Node 22 test job must run npm run coverage");
  assert.match(testJob, /node --input-type=module\b/, "ci.yml must run a runtime ESM consumer smoke check");

  const jsExports = Object.keys(pkg.exports || {}).filter((k) => k !== "./package.json");
  assert.ok(jsExports.length >= 9, "Expected root + 8 subpath JS exports in package.json");
  for (const sub of jsExports) {
    const specifier = sub === "." ? "proxysnare" : `proxysnare/${sub.slice(2)}`;
    assert.ok(
      testJob.includes(`from "${specifier}"`),
      `ci.yml ESM smoke check must import "${specifier}"`
    );
  }

  const rustJob = extractJob(ci, "rust-mcp");
  assert.match(rustJob, /cargo clippy --manifest-path mcp\/Cargo\.toml --locked --all-targets -- -D warnings/);
  assert.match(rustJob, /node mcp\/tests\/js-parity\.mjs/);

  const sec = read(".github/workflows/security.yml");
  const rustSupply = extractJob(sec, "rust-supply-chain");
  assert.match(rustSupply, /EmbarkStudios\/cargo-deny-action@/);
  assert.match(rustSupply, /manifest-path:\s*mcp\/Cargo\.toml/);
  assert.match(rustSupply, /arguments:\s*--locked --config mcp\/deny\.toml/);
  assert.match(rustSupply, /command-arguments:\s*advisories bans licenses sources/);

  assert.ok(
    !pkg.files.some((f) => String(f).replace(/\/+$/, "") === "mcp"),
    "mcp/ must remain excluded from npm tarball files allowlist"
  );
});
