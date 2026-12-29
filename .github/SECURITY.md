# Security Policy

[Back to README](../README.md)

## Supported versions

Security fixes are released on the latest `2.x` version (`v2.5.2`) under Apache License 2.0.

## Scope and known boundaries

- **In scope:** Bypasses in `PS_ECDH_V2` / `PS_HS_AUTH_V1` handshake signing, `PS2` per-request HMAC/nonce/sequence/canary validation, HTTP smuggling/path-normalization bypasses, multi-worker store replay races, trial rate-limiter/ban persistence vulnerabilities, and MCP workspace-jail (`mcp/`) escapes.
- **Out of scope (client-side & flood limits):** ProxySnare is not a flood rate limiter for unique fresh requests, and no HTTP/JS shield stops an attacker who controls the client OS and root CA to rewrite both the HTML page (stripping SRI) and `guard.js` simultaneously, or drives a real browser with genuine human input. Always enforce server-side authentication, authorization, business rules, and API rate limiting. See [Architecture & Threat Model](../docs/architecture-and-threat-model.md#7-honest-boundaries-and-deployment-notes).

## Verifying official releases

Every release publishes `SHA256SUMS.txt`, a keyless Cosign signature (`SHA256SUMS.txt.sigstore.json`), a CycloneDX SBOM, and GitHub SLSA provenance attestations. See [Packaging & Distribution](../docs/PACKAGING.md#verifying-releases).

## Reporting a vulnerability

Report suspected vulnerabilities privately via [GitHub Security Advisories](https://github.com/HusX99/proxysnare/security/advisories/new) with reproduction steps and the affected version. Reports are acknowledged within 72 hours.
