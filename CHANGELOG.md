# Changelog

All notable changes to **ProxySnare** are documented in this file.
This project adheres to strict `MAJOR.MINOR.PATCH` Semantic Versioning and is licensed under the **Apache License 2.0**.

## [2.5.2] - 2026-12-28

### Changed
- **CI Pipeline Speed Optimization:** Added fast non-LTO CI release profile (`CARGO_INCREMENTAL=0`, `CARGO_PROFILE_RELEASE_LTO=off`, `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16`) for `rust-mcp` CI checks and explicit `timeout-minutes` across CI/Security workflows.
- **Repository Root Cleanup:** Consolidated GitHub/tooling metadata (`SECURITY.md`, `renovate.json`, `.gitleaks.toml`) into `.github/`, moved `scripts/build-release.js` into `packaging/build-release.js`, removed unused badge assets (`assets/badges/{defense,protocol}.svg`), synced `packaging/{homebrew,scoop,aur}` templates, and pruned obsolete `.dockerignore` entries.
- **Modular Agent Skills & Metadata Alignment:** Shipped 3 self-contained `agentskills.io` skills (`proxysnare`, `proxysnare-protect`, `proxysnare-mcp-triage`), aligned `package.json` description/keywords with general intercepting-proxy and replay defense, and updated sibling links to `HusX99/VibeSlayer`.

## [2.5.1] - 2026-12-27

### Fixed
- **Reliable README Badges (`README.md`, `test/ci-contracts.test.js`):** Replaced external `img.shields.io` README badges (which intermittently failed with GitHub `camo` `504 Gateway Timeout`) with self-hosted `assets/badges/{version,deps,license}.svg` raw URLs and GitHub's native Actions CI workflow badge, backed by contract assertions in `test/ci-contracts.test.js`.
- **Plain-English README, Live `reverse-engineer-anything` Benchmarks & Docs Accuracy (`README.md`, `SECURITY.md`, `docs/*.md`, `package.json`):** Rewrote `README.md` with quickstart-first onboarding, a real-world wax-seal analogy, and verified live `reverse-engineer-anything` (REA) capture and replay benchmarks (`0` secrets leaked under `strict`), corrected hardness thresholds, `X-PS-Canary` header naming, CDN `sriOnPublicCache` behavior, and multi-worker `options.store` atomic + recovery contracts in `docs/architecture-and-threat-model.md`, documented all 6 CLI subcommands (`bundle`, `snippet`) in `docs/getting-started-beginners.md`, anchored the Cosign SemVer tag regex and fixed PowerShell syntax highlighting in `docs/PACKAGING.md`, and added root `SECURITY.md`.

## [2.5.0] - 2026-12-22

### Added
- **Read-Only Rust MCP Server (`mcp/` -> `proxysnare-mcp`):** Added an Apache-2.0, `#![forbid(unsafe_code)]`, 100% read-only Model Context Protocol stdio server supporting `MCP 2025-11-25` stateful sessions plus `2026-07-28` `server/discover` and stateless `_meta` parity with 5 workspace-jailed tools (`proxysnare_audit_workspace`, `proxysnare_inspect_bans`, `proxysnare_plan_deploy`, `proxysnare_triage_telemetry`, `proxysnare_triage_request`), live JS parity verification (`mcp/tests/js-parity.mjs`), end-to-end Rust integration tests (`mcp/tests/mcp_e2e.rs`), and `--allow-ban-file <ABS_PATH>` opt-in pinning for off-workspace ban ledgers.
- **MCP CI, Security & Release Automation:** Added Rust MCP fmt/clippy/test/JS-parity checks in `.github/workflows/ci.yml`, `cargo-deny` audit in `.github/workflows/security.yml`, and cross-platform `proxysnare-mcp` release binaries in `.github/workflows/release.yml`, while keeping the Node.js npm package 100% zero-dependency and tarball-clean (excluding `mcp/` and `skills/`).
- **Docs & Agent Skill Sync:** Documented `proxysnare-mcp` setup, JSON IDE config, and build prerequisites in `README.md`, `docs/PACKAGING.md`, and `skills/proxysnare/SKILL.md`.

## [2.4.0] - 2026-12-21

### Added
- **2-Tier Corroborated Blind Telemetry Judge (`src/polymorphic.js`, `src/polymorphic.d.ts`):** Separated deterministic Tier-1 attack proofs (immediate `hard: true, tier: 1` rejection) from noisy Tier-2 environmental heuristics (`tier: 2`, frozen `advisories: readonly string[]`) with zero per-call allocation on the clean Tier-0 hot path:
  - Isolated weight-1 environmental hiccups (mild coherent burst overrun, mild Worker-vs-Main IPC drift, mild Worker gap spike, transient `0x0` background/prerender viewport, genuine WebGL unavailability with `>= 2` non-GL witnesses, or isolated mild high-end GPU timing spikes with proven zero CPU contention) return `{ ok: true, tier: 2, reason: "OK_ADVISORY", advisories }` on non-`fortress` profiles instead of false-positive `403` denials.
  - Any `2+` independent Tier-2 heuristics in the same request, or weight-2 standalone soft signals (`WITNESS_INSUFFICIENT` with `anyWitnessRan`, `webglUnavailable` with `< 2` non-GL witnesses, soft kinematics), immediately corroborate into a soft denial (`ok: false, hard: false, tier: 2`).
  - No Tier-2 finding can ever mask a Tier-1 proof evaluated later, and `fortress` mode enforces zero tolerance (every Tier-2 signal returns Tier-1 `hard: true`).
- **Bounded Sliding Tier-2 Advisory Budget (`src/rate-limit.js`, `src/rate-limit.d.ts`):** Added `recordAdvisory({ ip, userAgent, reason, now })`, `maxAdvisoriesPerUa` (default `2`; `0` on `fortress`), `maxAdvisoriesPerIp` (default `6`, tightened to `2` after prior IP lockout or active Tier-1 hard strike; `0` on `fortress`), `advisoryWindowMs` (sliding 15-minute window clamped to `[1000, windowMs]`), `uaAdvisories` / `ipAdvisories` on `check()`, and `totalAdvisories` on `stats()`. Advisory counts decay strictly by time (never reset by `recordSuccess`), trigger dynamic PoW step-up (`uaAdvisories > 0 || ipAdvisories >= 2`), reject clients with active strikes or prior lockouts, escalate budget exhaustion directly to soft strikes/lockout, and stay strictly in-memory (zero disk persistence overhead) with tier-preserving eviction in `pruneMap` so advisory churn never evicts multi-day `tier > 0` repeat-offender records.

### Security
- **Cross-Platform Spoofing & Bypass Hardening (`src/polymorphic.js`, `src/rate-limit.js`):**
  - Added iOS and Android coherence checks to `OS_PLATFORM_LIE` and `GPU_OS_LIE` (inspecting both main-thread `m.gl[2]` and Worker-sealed `w.wr`), disabled mobile bridge exemptions on `fortress`, required 7-element `m.if` on `fortress`, and rejected zero-PoW (`difficulty === 0`) ticket rebinding in `consumeScript`.
  - Hardened WebGL GPU coherence (`WEBGL_SW_CPU_CONTENTION` checked before `WEBGL_GPU_TIMING_LIE`, missing/starved `wp`/`wl` failing closed, stripped main-thread renderer failing `WEBGL_WORKER_RENDERER_MISMATCH`, and `webglUnavailable` requiring explicit 7-element `m.gl` with `null` shader pixels).
  - Hardened timing & geometry bounds (symmetric `Math.max(wt, mt)` burst checks, positive `m.dt` required for `clocksAgree`, unconditional negative dimension & desktop `sw === 0 || sh === 0` rejection, asymmetric `ow === 0 !== oh === 0` rejection, and scoped Firefox RFP check).
  - Hardened `createTrialRateLimiter` against `NaN`/`Infinity`/negative timestamps (fail-closed without mutating active bans), blank-string/boolean/object `posInt` coercion, null option objects, control-character/CRLF log injection in telemetry reasons, and `null`/non-number `anyWitnessRan` coercion.

## [2.3.4] - 2026-12-20

### Fixed
- **Linux Wayland & Prerender/Background-Tab Viewport Zero-FP (`src/polymorphic.js`):** Guarded `impossibleInner` (`iw > ow * 4 + 64`) on positive outer window dimensions so Chromium Ozone/Wayland and unfocused desktop tabs reporting `outerWidth/outerHeight === 0` with valid positive `innerWidth/innerHeight` no longer false-positive as `VIEWPORT_GEOMETRY_ANOMALY`, and downgraded transient `0x0` background/prerendered inner viewports to a deferred soft strike on non-`fortress` profiles while keeping negative dimensions, impossible positive-outer zoom ratios, `VIEWPORT_HEADLESS_ZERO_CHROME`, and `fortress` zero-inner checks hard-blocked.

## [2.3.3] - 2026-12-20

### Fixed
- **Zero-FP `DEBUGGER_WORKER_DRIFT` Calibration & Soft-Strike Retry (`src/polymorphic.js`, `src/rate-limit.js`):** Tuned desktop `strict` and `hardened` `maxWorkerDriftMs` from `320ms` / `220ms` to `500ms` (aligned with `maxWorkerGapMs` while preserving tight `<= 250ms` inner WebGL `maxTimingSkewMs` and `140ms` `fortress` bounds), downgraded a single mild Worker-vs-Main IPC/scheduling hiccup (`<= 2x` limit within `maxAuditBurstMs`, with main-thread `Date.now()` agreeing with `performance.now()`) to a deferred soft strike, and raised `hardened.uaLockoutThreshold` from `1` to `2` so a single soft strike allows one silent retry instead of an instant 15-minute UA lockout while every hard attack (`hard: true`, weight `2`, `ipHardThreshold: 1`) still bans immediately on the first hit.

## [2.3.2] - 2026-12-20

### Changed
- **Lean CI & Distribution Pipeline:** Removed redundant `.circleci/config.yml`, `packaging/nfpm.yaml`, `flake.nix`, and the `.deb`/`.rpm`/`.apk` `verify-packages` release matrix while keeping full GitHub Actions CI (Linux Node 20/22 with coverage + ESM + strict TypeScript, Windows 2025, macOS 15, real Chromium smoke), signed GitHub Releases (`proxysnare-cli.cjs`, browser guards, `SRI.txt`, npm tarball, CycloneDX SBOM, `SHA256SUMS.txt`, keyless Cosign, and SLSA provenance), multi-arch GHCR OCI (`linux/amd64`, `linux/arm64` with dual-arch Trivy + SLSA), npm OIDC Trusted Publishing (`--provenance`), and automated Homebrew, Scoop, and Arch AUR syncs.
- **Lockstep Release Verification & Docs:** Expanded `.github/workflows/release.yml` version parity checks to cover `package.json`, `Dockerfile`, `packaging/Dockerfile.oci`, `assets/badges/version.svg`, `bin/proxysnare.js`, `src/browser-guard.js`, and `CHANGELOG.md`, updated `docs/PACKAGING.md` and `README.md` for the lean distribution channels, and updated `test/ci-contracts.test.js`.

## [2.3.1] - 2026-12-20

### Fixed
- **Repeat-Offender Rate-Limit Hardening (`src/rate-limit.js`):** Backported `uaTier` PoW retention (`effLevel = Math.max(uaStrikes, uaTier, ipTier)` preventing PoW downgrade on soft UA strikes), UA strike/trial reset on IP-ban escalation, and immediate repeat-UA lockout escalation (`|| nextUaTier > 0`), with focused regression tests in `test/rate-limit.test.js`.
- **Deterministic Concurrency Tests:** Replaced flaky `25ms` fixed `setTimeout` waits in concurrent store/fetch tests with promise-based waiters.

### Added
- **Real Headless Browser CI Smoke Test (`test/browser-smoke.mjs`):** Added a dedicated Chromium smoke job in `.github/workflows/ci.yml` verifying `/__proxysnare/guard.js` loads with `sha384` SRI and zero unexpected JS/CSP errors and blocks automated Playwright (`403` on `/__proxysnare/boot`, `/__proxysnare/handshake`, and `/api/transfer`).
- **Node ESM Runtime & Scoped Coverage Gates:** Added runtime `node --input-type=module` verification across root and all 8 subpath exports plus scoped `src/**/*.js` built-in coverage enforcement (`npm run coverage`, `>= 88%` lines).

### Changed
- **65% Smaller npm Tarball:** Excluded `assets/` from `package.json` `"files"` (switching `README.md` hero/architecture URLs to absolute GitHub raw links) and tightened tarball allowlists across CI, Security, and Release workflows.
- **Parallel Modular Test Suite:** Split the 33.3k-line `test/proxysnare.test.js` monolith into `test/helpers.js` + 11 domain-focused parallel test files (`~3.4–3.8x` faster `npm test` and `npm run coverage`).
- **Hardened Supply-Chain CI (`.github/workflows/security.yml`):** Upgraded single-pass Trivy SARIF gating to `HIGH,CRITICAL` (with `level === "error"` fallback), replaced temp-lockfile `npm audit` with strict zero-dependency assertions (`bundledDependencies`/`bundleDependencies` included), and isolated Gitleaks extraction inside `$RUNNER_TEMP`.

## [2.3.0] - 2026-12-13

### Added
- Exported `SEARCH_INDEX_CRAWLER_RE` (`src/polymorphic.js`, `src/index.js`, and TypeScript declarations) so operators can serve scriptless public SEO/Open Graph metadata to major search indexers (`Googlebot`, `bingbot`, `DuckDuckBot`, etc.) while keeping AI crawlers (`isAiCrawlerRequest`) strictly blocked.

### Fixed
- Balanced blind-telemetry availability and anti-bot enforcement in `evaluateBlindTelemetry` and `HARDNESS_PROFILES`:
  - **WebGL unavailability fallback:** When a real browser's WebGL context is genuinely unavailable (`gl === null` from GPU restarts, tab context caps, or WebGL disabled), non-`fortress` profiles now allow passage when at least two independent non-WebGL hardware witnesses (`Canvas2D`, `OfflineAudio`, `DOMRect`) plus SVG Bezier, Worker, ShadowRoot, and anti-automation checks succeed, and soft-fail otherwise. Software renderers (`SwiftShader`/`llvmpipe`), shader pixel mismatches, and GPU timing tampering remain hard-blocked.
  - **Multi-monitor, page-zoom & fractional-DPI geometry:** Narrowed `VIEWPORT_GEOMETRY_ANOMALY` to physically impossible viewport bounds (non-positive dimensions, `inner > 4x outer + 64` beyond browser minimum zoom, or `outer > 3x screen`) so multi-monitor, zoomed-out desktop (e.g. 80%/50%), and 125%/150% Wayland/Windows desktops no longer false-ban, while keeping `VIEWPORT_HEADLESS_ZERO_CHROME` hard-blocked.
  - **Windows ANGLE shader-compile headroom:** Tuned `strict` and `hardened` `maxWorkerGapMs` (`600ms` / `550ms`) and `maxAuditBurstMs` (`1400ms` / `1100ms`) while preserving tight `maxWorkerDriftMs` (`320ms` / `220ms`), and downgraded mild clean-drift CPU spikes (`<= 2x` limit, drift `<= 120ms`) to soft strikes.
  - **Privacy-farbled hardware witnesses:** Accepted mild `+/-1..4` LSB privacy farbling around the exact per-challenge RGB (`alpha = 255`) for `Canvas2D`/`WebGL` so 125%-DPI Windows and privacy-hardened browsers avoid `WITNESS_INSUFFICIENT`, while keeping poisoned (`> 10`) and stubbed witnesses hard-blocked.
  - **iOS Safari compatibility:** Extended mobile in-app-browser telemetry tolerance to plain iOS Safari (`tamp`-only console-probe quirks, network-realm hook noise, and `viewport-fit=cover` exact-dimension `position:fixed` DOMRect shifts with `dm[2] <= 0.01`), while keeping debugger hits (`cp[0]`), worker CDP probes, WebDriver, core SubtleCrypto/WASM realm hooks, DOMRect dimension poisoning, and non-iOS checks strictly hard-blocked.
- Added comprehensive blind-telemetry availability and security regression tests in `test/proxysnare.test.js`.

## [2.2.8] - 2026-12-11

### Added
- Added standards-compliant `agentskills.io` AI Agent Skill (`skills/proxysnare/SKILL.md`, Apache-2.0 `skills/proxysnare/LICENSE`), concise one-command install section in `README.md` (`npx skills add HusX99/proxysnare` + `skills.sh` registry link), and automated skill & live CLI flag parity contract tests.

## [2.2.7] - 2026-12-11

### Changed
- Eliminated duplicate TypeScript test execution in Linux Node 22 CI by caching `~/.npm`, installing `typescript@5.9.3` alone before the single `CI_REQUIRE_TSC=1 npm test` pass, and isolating `@types/node@22.20.8` under `$RUNNER_TEMP/ts-types` via `--typeRoots` for `.ci_typecheck.mts`.
- Upgraded all GitHub Actions workflows to Node 24 native pinned releases with explicit `persist-credentials: false` across every checkout, shared the Trivy DB cache (`skip-setup-trivy` + `cache: "false"` on the second OCI arch scan), switched CircleCI Ubuntu 24.04 NodeSource verification to native `.asc` APT keyrings without `gnupg`, and trimmed redundant apt/dnf metadata overhead.
- Added automated CI/CD, TypeScript isolation, and SemVer lockstep contract regression tests (`test/ci-contracts.test.js`).

## [2.2.6] - 2026-12-10

### Changed
- Eliminated CI/CD duplication between GitHub Actions and CircleCI: GitHub Actions owns the cross-platform Node 20/22 Linux, Windows, and macOS test matrix with `concurrency` guards and pinned `typescript@5.9.3` / `@types/node@22.20.8`, while CircleCI owns native Linux packaging (`.deb`/`.rpm`/`.apk`) and the 5-distro verification matrix without redundant tag runs.
- Parallelized release container smoke tests (`verify-packages` matrix), upgraded OIDC npm publishing to Node 24 without floating global `npm@latest`, gated `publish-oci` on `publish`, added prerelease guards and `linux/arm64` Trivy scans, pinned 100% of GitHub Actions to commit SHAs, switched `security.yml` to a single-pass Trivy FS SARIF CRITICAL gate (`vuln,secret,misconfig`) and full-history Gitleaks fallback, and pinned the official Arch AUR Ed25519 host key.

## [2.2.5] - 2026-12-10

### Changed
- Updated the repository hero emblem (`assets/proxysnare-hero-{light,dark}.svg`) with the simplified ProxySnare detection mark tuned for both light and dark backgrounds.

## [2.2.4] - 2026-12-10

### Changed
- Removed decorative ordinal numbers from architecture diagrams (`assets/proxysnare-arch-{light,dark}.svg`).
- Cleaned up `.gitignore` to retain only project build and runtime ignore patterns.

## [2.2.3] - 2026-12-10

### Changed
- Updated packaging and AUR release workflow maintainer metadata to `HusX <95679389+HusX99@users.noreply.github.com>`.

## [2.2.2] - 2026-12-10

### Security
- Hardened blind server-side telemetry validation, path/X-Forwarded-For/HTML parsing, and multi-trial rate-limiter bounds.
- Added deterministic invariant and fuzz tests (`test/fuzz-invariants.test.js`).

### Fixed
- Preserved explicit zero PoW difficulty for already-verified polymorphic sessions.

### Changed
- Switched repository, manifests, and packaging metadata to **Apache License 2.0**.
- Simplified `README.md` and technical documentation across `docs/`.

## [2.2.1] - 2026-12-09

### Fixed
- Resolved sibling `veilbreak` checkout on tag builds via the latest strict `vX.Y.Z` release tag (`git ls-remote --sort=v:refname`) instead of assuming identical cross-repo tag names across independently versioned repositories.
- Made `test/proxysnare.test.js` deterministic on macOS 15 arm64 by isolating top-level `Promise.resolve().then(...)` VM microtask simulations through a clean `MessageChannel` turn (preventing `node:internal/process/task_queues` frames from leaking onto simulated browser stacks) and switching XHR upload/extension timeout tests to `manualClock: true`.

## [2.2.0] - 2026-12-09

### Added
- Parameterized **Hardness Profiles** (`relaxed`, `standard`, `strict`, `hardened`, `fortress`) with CLI flags (`--hardness`, `--ban-file`, `--ban-schedule`, `--ip-hard-threshold`, `--subnet-threshold`, `--tarpit-ms`) and environment overrides (`parseHardnessOverridesFromEnv`).
- Persistent disk-backed IP and `/24` (IPv4) / `/48` (IPv6) subnet ban ledger (`0600` atomic writes) with repeat-offender tier escalation and anti-hammering ban extension (`proxysnare/rate-limit`).
- **Blind Server-Side Telemetry Judge** (`evaluateBlindTelemetry`), polymorphic single-use ticket store (`createPolymorphicTicketStore`), opaque encrypted telemetry envelopes, SVG Bezier witness verification, and capability cookie helpers (`proxysnare/polymorphic`).
- Social media in-app browser (iOS `WKWebView` / Android WebView) compatibility, atomic single-use script ticket rebind, and social preview crawler classification.

### Security
- Fixed IPv6 `/48` subnet canonicalization (RFC 5952) and excluded private/link-local IPv4 ranges (`10/8`, `127/8`, `169.254/16`, `172.16/12`, `192.168/16`, `0/8`) from subnet quarantine.
- Added stamped-boot recovery (`X-PS-Next-Boot`, DOM fallback, and pre-handshake abort restoration) when `disableBootEndpoint` is enabled.
- Hardened durable external-store session retirement on `maxRequestsPerSession`, PoW difficulty validation, constant-time hex comparison, trusted-proxy `X-Forwarded-Proto` scoping, `enforceScriptFetchDest` gating + `no-store` caching, and `disallowIframeBoot` enforcement on wildcard reverse proxies.

### Fixed
- Preserved original HTTP status and recovery headers (`Retry-After`, `X-PS-Rehandshake`, `X-PS-Redirect-Get`) in `silentReject` mode.
- Excluded `monitor` mode from quarantine blocking on `/boot` and inline HTML boot stamping.
- Honored explicit `blockSoftwareWebgl: false` overrides in unified mode and aligned CLI `--dry-run` previews with all new flags.

## [2.1.0] - 2026-12-08

### Added
- Unified ProxySnare + VeilBreak single-bundle shield, `PS_ECDH_V2` with ECDSA authentication, stealth mode, Fetch-Metadata enforcement, and cross-distro packaging.
