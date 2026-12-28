# ProxySnare MCP Triage vs Live Runtime Failure Reference

## Offline MCP Triage Scope (`proxysnare-mcp`)

- **`proxysnare_triage_request` (strictly stateless Signal 1–3)**: Inspects request method, path normalization, strict CORS preflight exemptions, smuggling/proxy-leak headers, Fetch Metadata (`Sec-Fetch-*`), `X-PS-*` header syntax, and `X-PS-Ctx` provenance. It rejects unknown fields (`#[serde(deny_unknown_fields)]`) and does **not** verify session keys, body HMACs, nonce reuse, canary rotation, or freshness windows.
- **`proxysnare_triage_telemetry`**: Evaluates blind polymorphic telemetry payloads offline against hardness profiles.
- **`proxysnare_inspect_bans`**: Inspects `0600` ban files (defaulting to masked IPs unless `include_raw_ips: true`) to spot reverse-proxy self-bans caused by missing or incomplete `--trust-proxy` CIDRs.

## Live Runtime `PS2|` Failure Causes (Verify in ProxySnare Runtime Logs)

- **Body HMAC mismatch on valid browsers**: Direct Express middleware was mounted *after* `express.json()` without passing `verify: ps.captureRawBody`. Mount ProxySnare before body parsers or wire `captureRawBody`.
- **Stale timestamp / proxy hold failure**: `strict` enforces an `8s` freshness window (`5s` in `paranoid`, `15s` in `balanced`) with up to `3s` future skew (`maxFutureSkewMs`). Requests held in Burp/Caido Intercept or delayed past `freshnessMs` fail cleanly; widen `--freshness-ms` or use `balanced` for high-latency mobile links.
- **Canary mismatch or nonce replay**: Either a Repeater replay reused a prior `PS2|` header, or a multi-worker deployment lacks sticky sessions / a shared Redis `store`.
- **`403` before key issue (handshake deny)**: Active CDP/DevTools (`blockCdpActive` in `strict`/`paranoid`) or failed unified VeilBreak `VB_HS_V3/V4` proof blocked the boot handshake before issuing an ECDH session key.

## Verification Checklist

Run `proxysnare_audit_workspace` before shipping config changes and confirm clean suite behavior with `npm test` from a source checkout.
