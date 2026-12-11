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

test("CircleCI config preserves 5-distro verification, SHA-256 nFPM verification, and signed-by .asc APT keyring", () => {
  const cci = read(".circleci/config.yml");
  for (const image of ["cimg/node:22.14", "debian:13-slim", "ubuntu:24.04", "fedora:42", "rockylinux:9", "alpine:3.21"]) {
    assert.ok(cci.includes(image), `CircleCI must include ${image}`);
  }
  assert.match(cci, /signed-by=\/etc\/apt\/keyrings\/nodesource\.asc/);
  assert.doesNotMatch(cci, /\bgnupg\b/, "Ubuntu 24.04 APT reads .asc keyrings natively via gpgv without installing gnupg");
  assert.doesNotMatch(cci, /trusted=yes|apt-key|--allow-unauthenticated/i);
  assert.match(cci, /sha256sum -c -/);
  assert.doesNotMatch(cci, /\b(?:python3(?:\b|$)|pip3?\s+install|pytest\b)\b/i);
});

test("Manifests, Dockerfiles, badge, runtime fallbacks, and CHANGELOG stay in 100% SemVer lockstep", () => {
  const pkg = JSON.parse(read("package.json"));
  const ver = pkg.version;
  assert.match(ver, /^[0-9]+\.[0-9]+\.[0-9]+$/, "package.json version must be strict MAJOR.MINOR.PATCH");

  assert.match(read("packaging/nfpm.yaml"), new RegExp(`^version:\\s*"?${ver.replace(/\./g, "\\.")}"?$`, "m"));
  assert.ok(read("Dockerfile").includes(`ARG VERSION=${ver}`), "Dockerfile VERSION drift");
  assert.ok(read("packaging/Dockerfile.oci").includes(`ARG VERSION=${ver}`), "packaging/Dockerfile.oci VERSION drift");
  assert.ok(read("assets/badges/version.svg").includes(ver), "assets/badges/version.svg version drift");
  assert.ok(read("bin/proxysnare.js").includes(`"${ver}"`), "bin/proxysnare.js fallback version drift");
  assert.ok(read("src/browser-guard.js").includes(`"${ver}"`), "src/browser-guard.js fallback version drift");
  assert.ok(read("CHANGELOG.md").includes(`## [${ver}] - `), "CHANGELOG.md missing version section");
});

test("Agent Skill conforms to agentskills.io, matches live CLI flags, and README exposes one-command install", () => {
  const md = read("skills/proxysnare/SKILL.md").replace(/\r\n/g, "\n");
  const fm = md.match(/^---\n([\s\S]*?)\n---\n/);
  assert.ok(fm, "skills/proxysnare/SKILL.md must have YAML frontmatter");
  const header = fm[1];
  assert.match(header, /^name:\s*proxysnare$/m);
  assert.match(header, /^license:\s*Apache-2\.0$/m);
  const descMatch = header.match(/^description:\s*>-?\n((?:  .+\n?)+)/m);
  assert.ok(descMatch, "SKILL.md must declare a non-empty description");
  const descText = descMatch[1].replace(/^  /gm, "").trim();
  assert.ok(descText.length >= 40 && descText.length <= 1024, `description length ${descText.length} out of bounds`);
  const compatMatch = header.match(/^compatibility:\s*(.+)$/m);
  const compatText = compatMatch ? compatMatch[1].trim() : "";
  assert.ok(compatText.length > 0 && compatText.length <= 500, "compatibility must be 1..500 chars");
  assert.ok(md.split("\n").length <= 220, "SKILL.md must stay concise");

  const lic = read("skills/proxysnare/LICENSE");
  assert.ok(lic.includes("Apache License") && lic.includes("Version 2.0"));

  const pkg = JSON.parse(read("package.json"));
  assert.ok(
    !pkg.files.some((f) => String(f).replace(/\/+$/, "") === "skills"),
    "skills/ must remain excluded from npm tarball files allowlist"
  );

  const helpOut = execFileSync(process.execPath, [path.join(ROOT, "bin", "proxysnare.js"), "--help"], { encoding: "utf8" });
  const validFlags = new Set(helpOut.match(/--[a-z][a-z0-9-]*/g) || []);
  const bashCmds = [...md.matchAll(/```bash\n([\s\S]*?)```/g)]
    .map((m) => m[1])
    .join("\n")
    .split("\n")
    .filter((l) => !l.trim().startsWith("#"))
    .join("\n");
  assert.doesNotMatch(bashCmds, /(?:^|\s)--(?:secret|token|key)(?=$|\s|=)/, "SKILL.md must never pass secrets via CLI argv flags");
  assert.doesNotMatch(bashCmds, /\bALLOW_PLAYWRIGHT\b/, "SKILL.md must never enable ALLOW_PLAYWRIGHT in commands");
  for (const flag of new Set(bashCmds.match(/--[a-z][a-z0-9-]*/g) || [])) {
    if (flag === "--help") continue;
    assert.ok(validFlags.has(flag), `SKILL.md flag '${flag}' missing from live proxysnare --help`);
  }

  const readme = read("README.md");
  assert.match(readme, /^## AI Agent Skill$/m);
  assert.ok(readme.includes("npx skills add HusX99/proxysnare"));
  assert.ok(readme.includes("https://skills.sh/husx99/proxysnare/proxysnare"));
  assert.ok(readme.includes("(skills/proxysnare/SKILL.md)"));
});
