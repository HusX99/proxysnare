"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const rawVm = require("node:vm");
const { MessageChannel } = require("node:worker_threads");

const { computeGuardIntegrity, solvePowChallenge } = require("../src/index.js");

// Runs a VM microtask from a fresh libuv MessageChannel turn so C++ drains V8 microtasks
// directly without Node's JS processTicksAndRejections frame leaking onto the V8 stack.
function runCleanVmMicrotask(ctx, code, optsOrFilename) {
  return new Promise((resolve, reject) => {
    const mc = new MessageChannel();
    mc.port1.onmessage = () => {
      mc.port1.close();
      mc.port2.close();
      try {
        const opts = typeof optsOrFilename === "string" ? { filename: optsOrFilename } : optsOrFilename;
        Promise.resolve(rawVm.runInContext(code, ctx, opts)).then(resolve, reject);
      } catch (e) {
        reject(e);
      }
    };
    mc.port2.postMessage(0);
  });
}

// Route top-level `Promise.resolve().then(...)` VM microtask simulations through a fresh
// MessageChannel turn so Node's JS task_queues/timers frames never pollute simulated browser stacks.
const vm = new Proxy(rawVm, {
  get(target, prop, receiver) {
    if (prop === "runInContext") {
      return function runInContextClean(code, ctx, opts) {
        if (typeof code === "string" && /^\s*Promise\.resolve\(\)\.then\s*\(/.test(code)) {
          return runCleanVmMicrotask(ctx, code, opts);
        }
        return target.runInContext(code, ctx, opts);
      };
    }
    return Reflect.get(target, prop, receiver);
  },
});

const CHROME_UA =
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";

function makeBrowserHeaders(overrides = {}) {
  return {
    "user-agent": CHROME_UA,
    "sec-fetch-site": "same-origin",
    "sec-fetch-mode": "cors",
    "sec-fetch-dest": "empty",
    "sec-ch-ua-platform": '"Linux"',
    "accept-language": "en-US,en;q=0.9",
    connection: "keep-alive",
    ...overrides,
  };
}

/**
 * Performs a full genuine browser PS_ECDH_V2 handshake using Node's WebCrypto (subtle)
 * matching browser-guard.js byte-for-byte — including runtime guardHash AND pinned
 * ECDSA P-256 serverSigB64 verification!
 */
async function performBrowserEcdhHandshake(baseUrl, extraHeaders = {}, { browserProof = null, guardHashOverride = null } = {}) {
  const subtle = crypto.webcrypto.subtle;
  const guardResp = await fetch(`${baseUrl}/__proxysnare/guard.js`, {
    method: "GET",
    headers: makeBrowserHeaders({ "sec-fetch-dest": "script", "sec-fetch-mode": "no-cors", ...extraHeaders }),
  });
  assert.equal(guardResp.status, 200, `guard.js failed: ${guardResp.status}`);
  const guardSrc = await guardResp.text();
  const { guardHash } = computeGuardIntegrity(guardSrc);
  const pubMatch = /const SERVER_ECDSA_PUB = "([^"]*)";/.exec(guardSrc);
  const pinnedPubB64 = pubMatch ? pubMatch[1] : "";

  const bootResp = await fetch(`${baseUrl}/__proxysnare/boot`, {
    method: "GET",
    headers: makeBrowserHeaders(extraHeaders),
  });
  assert.equal(bootResp.status, 200, `boot failed: ${bootResp.status}`);
  const boot = await bootResp.json();
  assert.ok(boot.bootToken && boot.challenge);
  const powNonce = solvePowChallenge("PS_POW_V2", boot.challenge, boot.difficulty || 0);

  const kp = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  const clientPubRaw = Buffer.from(await subtle.exportKey("raw", kp.publicKey));
  const clientPubB64 = clientPubRaw.toString("base64");

  const hsPayload = {
    protocol: "PS_ECDH_V2",
    clientPubB64,
    bootToken: boot.bootToken,
    powNonce,
    guardHash: guardHashOverride !== null ? guardHashOverride : guardHash,
    cdpActive: false,
    t: Date.now(),
  };
  if (browserProof !== null) {
    hsPayload.browserProof = typeof browserProof === "function" ? browserProof(boot.challenge) : browserProof;
  }
  const bpDigest = hsPayload.browserProof && typeof hsPayload.browserProof.d === "string" ? hsPayload.browserProof.d : "";
  const hsBind = crypto
    .createHash("sha256")
    .update(`${hsPayload.guardHash}|${hsPayload.cdpActive ? "1" : "0"}|${bpDigest}`, "utf8")
    .digest("hex");

  const hsResp = await fetch(`${baseUrl}/__proxysnare/handshake`, {
    method: "POST",
    headers: makeBrowserHeaders({ "Content-Type": "application/json", ...extraHeaders }),
    body: JSON.stringify(hsPayload),
  });
  assert.equal(hsResp.status, 200, `handshake failed: ${hsResp.status}`);
  const hs = await hsResp.json();
  assert.equal(hs.protocol, "PS_ECDH_V2");
  assert.equal(hs.sessionKeyHex, undefined, "MUST NEVER expose plaintext sessionKeyHex over HTTP!");
  assert.ok(hs.serverPubB64 && hs.saltB64 && hs.sessionId && hs.canary);

  if (pinnedPubB64) {
    assert.ok(hs.serverSigB64, "server MUST return ECDSA P-256 serverSigB64");
    const verifyKey = await subtle.importKey(
      "raw",
      Buffer.from(pinnedPubB64, "base64"),
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    );
    const transcript = Buffer.from(
      `PS_HS_AUTH_V1|${hs.sessionId}|${clientPubB64}|${hs.serverPubB64}|${hs.saltB64}|${boot.bootToken}|${hs.serverNowMs}|${hs.canary}|${hsBind}`,
      "utf8"
    );
    const okSig = await subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      verifyKey,
      Buffer.from(hs.serverSigB64, "base64"),
      transcript
    );
    assert.equal(okSig, true, "WebCrypto ECDSA P-256 handshake signature MUST verify against pinned SERVER_ECDSA_PUB!");
  }

  const serverPubKey = await subtle.importKey(
    "raw",
    Buffer.from(hs.serverPubB64, "base64"),
    { name: "ECDH", namedCurve: "P-256" },
    false,
    []
  );
  const sharedBits = await subtle.deriveBits({ name: "ECDH", public: serverPubKey }, kp.privateKey, 256);
  const hkdfKey = await subtle.importKey("raw", sharedBits, "HKDF", false, ["deriveKey"]);
  const info = Buffer.from(`PS_ECDH_V2|${hs.sessionId}|${clientPubB64}|${hs.serverPubB64}|${hsBind}`, "utf8");
  const hmacKey = await subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: Buffer.from(hs.saltB64, "base64"), info },
    hkdfKey,
    { name: "HMAC", hash: "SHA-256", length: 256 },
    true,
    ["sign"]
  );
  const derivedHex = Buffer.from(await subtle.exportKey("raw", hmacKey)).toString("hex");
  return { hs, boot, powNonce, clientPubB64, guardHash, pinnedPubB64, sessionKeyHex: derivedHex };
}

module.exports = {
  runCleanVmMicrotask,
  vm,
  CHROME_UA,
  makeBrowserHeaders,
  performBrowserEcdhHandshake,
};
