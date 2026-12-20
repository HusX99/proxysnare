#!/usr/bin/env node
/**
 * Real headless Chromium smoke test for ProxySnare (`/__proxysnare/guard.js`).
 *
 * Boots `node bin/proxysnare.js demo --mode strict` on an ephemeral 127.0.0.1
 * port, launches real headless Chromium via Playwright (resolved from NODE_PATH
 * without adding any package.json dependency), and verifies:
 *   1. Stock headless Chromium loads `/__proxysnare/guard.js` with HTTP 200 and
 *      sha384 SRI, executes cleanly with zero JS/CSP errors, is denied at
 *      `/__proxysnare/boot` (403) before reaching `/api/transfer`, and fails on
 *      direct unsigned `POST /api/transfer` (403 REPEATER_OR_PROXY_BLOCKED).
 *   2. Spoofed desktop Chrome UA + Sec-CH-UA + Accept-Language executes the
 *      full client-side `PS_ECDH_V2` WebCrypto keygen, PoW solver, runtime
 *      `guardHash`, and CDP probe with zero JS/CSP errors, is denied at
 *      `/__proxysnare/handshake` (403) with `cdpActive: true` before reaching
 *      `/api/transfer`, and fails on direct unsigned `POST /api/transfer`.
 */

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, "..", "bin", "proxysnare.js");
const HARD_TIMEOUT_MS = 60_000;
const CSP_RE = /content security policy|\bcsp\b|refused to (?:load|execute|connect|eval|apply)|subresource integrity/i;
const EXPECTED_403_CONSOLE_RE = /^Failed to load resource:.*status of 403\b/i;

let activeDemo = null;
const hardTimer = setTimeout(() => {
  console.error(`[browser-smoke] FAIL: hard process timeout (${HARD_TIMEOUT_MS}ms) exceeded`);
  try {
    activeDemo?.child?.kill("SIGKILL");
  } catch {}
  process.exit(1);
}, HARD_TIMEOUT_MS);
hardTimer.unref();

function loadPlaywright() {
  const req = createRequire(import.meta.url);
  for (const id of ["playwright-core", "playwright"]) {
    try {
      const mod = req(id);
      if (mod && mod.chromium) return mod;
    } catch (err) {
      if (err && err.code !== "MODULE_NOT_FOUND") throw err;
    }
  }
  throw new Error(
    "Playwright is not available. Install playwright or playwright-core in an isolated temp directory and run with NODE_PATH=<dir>/node_modules."
  );
}

function pathnameOf(url) {
  try {
    return new URL(url).pathname;
  } catch {
    return "";
  }
}

function parseJsonSafe(raw) {
  if (typeof raw !== "string" || !raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

function isExpectedDefensePageError(err, expectedMessage) {
  return Boolean(err && err.name === "Error" && err.message === expectedMessage);
}

function formatPageError(err) {
  return err instanceof Error ? `${err.name}: ${err.message}` : String(err);
}

async function startDemoServer() {
  const child = spawn(
    process.execPath,
    [CLI_PATH, "demo", "--port", "0", "--host", "127.0.0.1", "--mode", "strict"],
    { stdio: ["ignore", "pipe", "pipe"] }
  );

  const stdoutChunks = [];
  const stderrLines = [];
  const stderrWaiters = new Set();
  let stderrBuf = "";

  const notifyWaiters = () => {
    for (const waiter of stderrWaiters) waiter();
  };

  child.stderr.on("data", (chunk) => {
    stderrBuf += chunk.toString("utf8");
    const parts = stderrBuf.split(/\r?\n/);
    stderrBuf = parts.pop() || "";
    let added = false;
    for (const line of parts) {
      if (line.trim()) {
        stderrLines.push(line.trim());
        added = true;
      }
    }
    if (added) notifyWaiters();
  });

  const url = await new Promise((resolve, reject) => {
    let settled = false;
    const finish = (fn, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn(val);
    };

    const timer = setTimeout(() => {
      finish(
        reject,
        new Error(
          `Timed out waiting for proxysnare demo startup.\nstdout: ${stdoutChunks.join("")}\nstderr: ${stderrLines.join("\n")}`
        )
      );
    }, 15_000);
    timer.unref();

    child.stdout.on("data", (chunk) => {
      if (settled) return;
      stdoutChunks.push(chunk.toString("utf8"));
      const match = stdoutChunks.join("").match(/Demo active at (http:\/\/127\.0\.0\.1:\d+)/);
      if (match) finish(resolve, match[1]);
    });

    child.once("error", (err) => finish(reject, err));
    child.once("exit", (code, signal) => {
      finish(
        reject,
        new Error(
          `proxysnare demo exited early (code=${code}, signal=${signal}).\nstdout: ${stdoutChunks.join("")}\nstderr: ${stderrLines.join("\n")}`
        )
      );
    });
  });

  const waitForStderr = (predicate, fromIndex = 0, timeoutMs = 2_000) => {
    const existing = stderrLines.slice(fromIndex).find(predicate);
    if (existing) return Promise.resolve(existing);
    return new Promise((resolve) => {
      let done = false;
      const cleanup = () => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        stderrWaiters.delete(check);
      };
      const check = () => {
        const hit = stderrLines.slice(fromIndex).find(predicate);
        if (hit) {
          cleanup();
          resolve(hit);
        }
      };
      const timer = setTimeout(() => {
        cleanup();
        resolve(null);
      }, timeoutMs);
      timer.unref();
      stderrWaiters.add(check);
    });
  };

  const stop = async () => {
    if (child.exitCode !== null || child.signalCode !== null) return;
    await new Promise((resolve) => {
      const killTimer = setTimeout(() => {
        try {
          child.kill("SIGKILL");
        } catch {}
      }, 3_000);
      killTimer.unref();
      child.once("exit", () => {
        clearTimeout(killTimer);
        resolve();
      });
      try {
        child.kill("SIGTERM");
      } catch {
        clearTimeout(killTimer);
        resolve();
      }
    });
  };

  return { url, child, stderrLines, waitForStderr, stop };
}

async function runScenario(
  browser,
  demo,
  { label, contextOptions = {}, expectInlineBoot, expectedDefensePath, expectedDefenseError }
) {
  const context = await browser.newContext(contextOptions);
  try {
    const page = await context.newPage();
    const unexpectedPageErrors = [];
    const expectedDefenseRejections = [];
    const unexpectedConsoleErrors = [];
    const cspMessages = [];
    const apiResponses = [];

    page.on("pageerror", (err) => {
      if (isExpectedDefensePageError(err, expectedDefenseError)) {
        expectedDefenseRejections.push(formatPageError(err));
      } else {
        unexpectedPageErrors.push(formatPageError(err));
      }
    });

    page.on("console", (msg) => {
      const text = msg.text();
      if (CSP_RE.test(text)) cspMessages.push(`[${msg.type()}] ${text}`);
      if (msg.type() === "error" && !EXPECTED_403_CONSOLE_RE.test(text)) {
        unexpectedConsoleErrors.push(text);
      }
    });

    page.on("response", (res) => {
      if (pathnameOf(res.url()) === "/api/transfer") {
        apiResponses.push({ status: res.status(), method: res.request().method() });
      }
    });

    // Attach guard.js waitForResponse BEFORE page.goto to avoid any race.
    const guardResPromise = page.waitForResponse(
      (res) => pathnameOf(res.url()) === "/__proxysnare/guard.js",
      { timeout: 15_000 }
    );
    const [guardRes, docRes] = await Promise.all([
      guardResPromise,
      page.goto(demo.url, { waitUntil: "domcontentloaded", timeout: 20_000 }),
    ]);
    await page.waitForLoadState("load", { timeout: 15_000 });

    assert.ok(docRes, `[${label}] Missing document response`);
    assert.equal(docRes.status(), 200, `[${label}] Demo page must return HTTP 200`);
    assert.equal(guardRes.status(), 200, `[${label}] /__proxysnare/guard.js must load with HTTP 200`);
    const guardCt = guardRes.headers()["content-type"] || "";
    const guardLen = Number(guardRes.headers()["content-length"] || "0");
    assert.match(guardCt, /javascript/i, `[${label}] guard.js must have JavaScript Content-Type (got ${guardCt})`);
    assert.ok(guardLen > 1024, `[${label}] Unexpectedly small guard.js Content-Length (${guardLen})`);

    const guardScriptInfo = await page.evaluate(() => {
      const el = document.querySelector('script[src*="/__proxysnare/guard.js"]');
      return {
        present: Boolean(el),
        integrity: el ? el.getAttribute("integrity") || "" : "",
        bootAttr: el ? el.getAttribute("data-ps-boot") || "" : "",
      };
    });
    assert.equal(guardScriptInfo.present, true, `[${label}] Protected page must include injected guard.js <script>`);
    assert.match(guardScriptInfo.integrity, /^sha384-/, `[${label}] Guard script must carry sha384 SRI attribute`);
    if (expectInlineBoot) {
      assert.ok(guardScriptInfo.bootAttr.length > 20, `[${label}] Expected inline data-ps-boot challenge`);
    } else {
      assert.equal(guardScriptInfo.bootAttr, "", `[${label}] Stock headless navigation must not receive inline data-ps-boot`);
    }

    // Zero JS, CSP, SRI, or defense errors during guard.js bootstrap.
    assert.deepEqual(unexpectedPageErrors, [], `[${label}] Unexpected pageerror(s) during guard load`);
    assert.deepEqual(expectedDefenseRejections, [], `[${label}] Unexpected early defense rejection during guard load`);
    assert.deepEqual(unexpectedConsoleErrors, [], `[${label}] Unexpected console error(s) during guard load`);
    assert.deepEqual(cspMessages, [], `[${label}] CSP/SRI violation(s) during guard load`);

    // Attach defense response & pageerror listeners BEFORE clicking #send-btn.
    const defenseResPromise = page.waitForResponse(
      (res) => pathnameOf(res.url()) === expectedDefensePath,
      { timeout: 15_000 }
    );
    const defenseErrPromise = page.waitForEvent("pageerror", {
      predicate: (err) => isExpectedDefensePageError(err, expectedDefenseError),
      timeout: 15_000,
    });

    const [defenseRes, defenseErr] = await Promise.all([
      defenseResPromise,
      defenseErrPromise,
      page.click("#send-btn"),
    ]);

    assert.equal(
      defenseRes.status(),
      403,
      `[${label}] Expected ${expectedDefensePath} to reject headless Chromium with 403 (got ${defenseRes.status()})`
    );
    assert.equal(
      defenseErr.message,
      expectedDefenseError,
      `[${label}] Expected fail-closed rejection ${expectedDefenseError}`
    );
    assert.equal(
      expectedDefenseRejections.length,
      1,
      `[${label}] Expected exactly one defense rejection (${expectedDefenseError}), got ${JSON.stringify(expectedDefenseRejections)}`
    );

    let hsSummary = "";
    if (expectedDefensePath === "/__proxysnare/handshake") {
      const hsPayload = parseJsonSafe(defenseRes.request().postData());
      assert.ok(hsPayload && typeof hsPayload === "object", `[${label}] Expected JSON POST body on /__proxysnare/handshake`);
      assert.equal(hsPayload.protocol, "PS_ECDH_V2", `[${label}] Expected PS_ECDH_V2 handshake protocol`);
      assert.ok(
        typeof hsPayload.clientPubB64 === "string" && hsPayload.clientPubB64.length >= 60,
        `[${label}] Expected ephemeral P-256 clientPubB64`
      );
      assert.ok(
        typeof hsPayload.bootToken === "string" && hsPayload.bootToken.length > 20,
        `[${label}] Expected signed bootToken in handshake`
      );
      assert.ok(
        typeof hsPayload.powNonce === "string" && hsPayload.powNonce.length > 0,
        `[${label}] Expected solved PoW nonce in handshake`
      );
      assert.match(
        String(hsPayload.guardHash || ""),
        /^[0-9a-f]{64}$/,
        `[${label}] Expected 64-hex runtime guardHash in handshake`
      );
      assert.equal(hsPayload.cdpActive, true, `[${label}] Expected guard.js to detect active Playwright CDP`);
      hsSummary = ` protocol=${hsPayload.protocol} cdpActive=${hsPayload.cdpActive}`;
    }

    // Fail-closed: guard.js must abort fetch('/api/transfer') before hitting the protected route.
    assert.deepEqual(apiResponses, [], `[${label}] Guard must fail closed without sending /api/transfer after 403 defense rejection`);
    const outText = await page.locator("#out").textContent();
    assert.equal(outText, "Ready.", `[${label}] Demo UI must remain unfulfilled when guard fails closed`);

    // Zero real JS (SyntaxError/ReferenceError/TypeError) or CSP errors throughout execution.
    assert.deepEqual(unexpectedPageErrors, [], `[${label}] Unexpected pageerror(s) during guard execution`);
    assert.deepEqual(unexpectedConsoleErrors, [], `[${label}] Unexpected console error(s) during guard execution`);
    assert.deepEqual(cspMessages, [], `[${label}] CSP/SRI violation(s) during guard execution`);

    // Verify server-side API protection directly against unsigned POST /api/transfer (Repeater/bypass attempt).
    const stderrBefore = demo.stderrLines.length;
    const directRes = await context.request.post(`${demo.url}/api/transfer`, {
      data: { amount: 42, currency: "USD" },
    });
    assert.equal(
      directRes.status(),
      403,
      `[${label}] Direct unsigned POST /api/transfer must be blocked with 403 (got ${directRes.status()})`
    );
    assert.equal(directRes.headers()["x-ps-denied"], "1", `[${label}] Blocked API response must include X-PS-Denied: 1`);
    const directBody = await directRes.json();
    assert.equal(directBody?.ok, false, `[${label}] Blocked API response must report ok:false`);
    assert.equal(directBody?.error, "REPEATER_OR_PROXY_BLOCKED", `[${label}] Unexpected block error code`);
    assert.ok(
      Number(directBody?.score) >= Number(directBody?.threshold || 4),
      `[${label}] Block score must meet strict threshold (got ${directBody?.score}/${directBody?.threshold})`
    );
    assert.ok(Array.isArray(directBody?.reasons) && directBody.reasons.length > 0, `[${label}] Expected non-empty block reasons`);

    const blockedLog = await demo.waitForStderr(
      (line) => line.includes("BLOCKED") && line.includes("/api/transfer"),
      stderrBefore,
      2_000
    );
    assert.ok(
      blockedLog,
      `[${label}] Server must log BLOCKED POST /api/transfer (saw: ${JSON.stringify(demo.stderrLines.slice(stderrBefore))})`
    );

    console.log(
      `[proxysnare:browser-smoke] PASS (${label}): guard.js=200(${guardLen}B) ${expectedDefensePath}=403(${expectedDefenseError}${hsSummary}) direct_api=403(score=${directBody.score}/${directBody.threshold}) unexpectedErrors=0`
    );
  } finally {
    await context.close();
  }
}

async function main() {
  const { chromium } = loadPlaywright();
  let browser = null;
  try {
    activeDemo = await startDemoServer();
    const launchOpts = { headless: true };
    if (process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH) {
      launchOpts.executablePath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
    }
    browser = await chromium.launch(launchOpts);
    const chromeMajor = (browser.version().match(/^(\d+)/) || [, "136"])[1];

    await runScenario(browser, activeDemo, {
      label: "stock-headless",
      expectInlineBoot: false,
      expectedDefensePath: "/__proxysnare/boot",
      expectedDefenseError: "PROXYSNARE_BOOT_FAILED_403",
    });

    await runScenario(browser, activeDemo, {
      label: "spoofed-desktop-ua-and-ch",
      contextOptions: {
        locale: "en-US",
        userAgent: `Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${chromeMajor}.0.0.0 Safari/537.36`,
        extraHTTPHeaders: {
          "sec-ch-ua": `"Chromium";v="${chromeMajor}", "Google Chrome";v="${chromeMajor}", "Not-A.Brand";v="99"`,
          "accept-language": "en-US,en;q=0.9",
        },
      },
      expectInlineBoot: true,
      expectedDefensePath: "/__proxysnare/handshake",
      expectedDefenseError: "PROXYSNARE_HANDSHAKE_FAILED_403",
    });
  } finally {
    if (browser) await browser.close().catch(() => {});
    if (activeDemo) await activeDemo.stop().catch(() => {});
    clearTimeout(hardTimer);
  }
}

main().catch((err) => {
  console.error("[proxysnare:browser-smoke] FAIL:", err && err.stack ? err.stack : err);
  process.exit(1);
});
