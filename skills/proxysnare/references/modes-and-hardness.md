# ProxySnare Modes, Freshness Windows & Hardness Reference

## Security Mode Presets

| Mode | Block Threshold | Freshness Window | Handshake PoW | DevTools / Active CDP | Best For |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `monitor` / `observe` | Logs only (score `>= 6` logged) | `15s` | `0` bits | Allowed | Safe staging and telemetry rollout |
| `balanced` | `score >= 6` | `15s` | `10` bits | Allowed | Public mobile, Brave/Safari, and social in-app webview apps |
| `strict` *(default)* | `score >= 4` | `8s` | `12` bits | Blocked (`bindIp`, `blockConsoleEval`, `blockCdpActive`) | Protected APIs, auth, and anti-Repeater endpoints |
| `paranoid` | `score >= 4` | `5s` | `14` bits | Blocked + `requireUserGestureOnMutate` & `requireSignedContext` | Highest-value checkout / transfer writes |

## Hardness Presets (`--hardness`)

| Preset | Lockout Schedule | `/24` & `/48` Subnet Ban | Polymorphic GPU Timing | Best For |
| :--- | :--- | :--- | :--- | :--- |
| `relaxed` | `30s -> 2m -> 10m` | Off | Off | Staging, internal apps, corporate VDI |
| `standard` | `2m -> 15m -> 1h -> 6h` | Off | Off | General SaaS |
| `strict` | `10m -> 1h -> 6h -> 24h` | At `4` IPs | `<= 150ms` | Authenticated portals |
| `hardened` | `15m -> 2h -> 24h -> 7d` | At `3` IPs | `<= 135ms` | Public production (set `requireHumanKinematics: false` for silent boot) |
| `fortress` | `1h -> 24h -> 7d -> 30d` | At `2` IPs + tarpit | `<= 95ms` | Active scraping siege |

## Honest Security Boundary

ProxySnare requires HTTPS in production (WebCrypto) and protects browser `fetch()` and async XHR routes. Keep webhooks, SSE streams, and non-browser API clients outside `--paths`. It stops request replay, edits, and proxy holds, not high-volume unique-request floods — always pair with server-side auth and HTTP `429` API rate limiting.
