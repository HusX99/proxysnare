# Packaging & Distribution Guide

[Back to README](../README.md) | [Beginner's Guide](./getting-started-beginners.md) | [Architecture & Threat Model](./architecture-and-threat-model.md)

ProxySnare ships as a zero-dependency Node.js 20+ CLI, SDK, standalone browser guard (`proxysnare-guard.js`), and unified ProxySnare + VeilBreak guard (`proxysnare-unified-guard.js`, under 315 KB).

All release artifacts are published on [GitHub Releases](https://github.com/HusX99/proxysnare/releases) with `SHA256SUMS.txt`, keyless Cosign signatures (`SHA256SUMS.txt.sigstore.json`), SLSA build provenance attestations, a CycloneDX SBOM (`proxysnare-sbom.cdx.json`), and browser Subresource Integrity hashes (`SRI.txt`).

## Installing ProxySnare

### npm / npx (OIDC Provenance)

Published via GitHub Actions OIDC Trusted Publishing (`npm publish --provenance`) with a strict package file allowlist:

```bash
# Global CLI install
npm install -g proxysnare

# Run directly without installing globally
npx proxysnare --help

# Add to a Node.js project as middleware / SDK
npm install proxysnare
```

### Multi-Arch OCI Container (GHCR)

Published for `linux/amd64` and `linux/arm64` on `ghcr.io/husx99/proxysnare` (`node:22-alpine`, non-root `node` user). Both architectures are scanned with Trivy and attested with SLSA build provenance before tag promotion:

```bash
docker pull "ghcr.io/husx99/proxysnare:latest"
docker run --rm "ghcr.io/husx99/proxysnare:latest" --help
```

Container asset layout:

| Path | Mode | Contents |
| :--- | :-: | :--- |
| `/usr/local/bin/proxysnare` | `0755` | Standalone zero-dependency CLI (`proxysnare-cli.cjs`) |
| `/usr/share/proxysnare/proxysnare-guard.js` | `0644` | Standalone strict-mode browser guard |
| `/usr/share/proxysnare/proxysnare-unified-guard.js` | `0644` | Combined ProxySnare + VeilBreak guard (< 315 KB) |
| `/usr/share/proxysnare/SRI.txt` | `0644` | SHA-384 Subresource Integrity hashes and `guardHash` |
| `/usr/share/doc/proxysnare/LICENSE` | `0644` | Apache License 2.0 |

### GitHub Releases (Standalone CLI, Guard Bundles & npm Tarball)

Every release publishes `proxysnare-cli.cjs`, `proxysnare-guard.js`, `proxysnare-unified-guard.js`, `SRI.txt`, `proxysnare-<version>.tgz`, `proxysnare-sbom.cdx.json`, `SHA256SUMS.txt`, and `SHA256SUMS.txt.sigstore.json`:

```bash
VER="2.5.1"
BASE="https://github.com/HusX99/proxysnare/releases/download/v${VER}"
curl -fsSLO "${BASE}/proxysnare-cli.cjs"
curl -fsSLO "${BASE}/SHA256SUMS.txt"
sha256sum --ignore-missing -c SHA256SUMS.txt
chmod +x proxysnare-cli.cjs
./proxysnare-cli.cjs --help
```

### Homebrew (macOS & Linux)

Formula template: `packaging/homebrew/proxysnare.rb` (auto-synced to `HusX99/homebrew-tap` on release):

```bash
brew tap HusX99/tap
brew install HusX99/tap/proxysnare
```

### Scoop (Windows)

Manifest template: `packaging/scoop/proxysnare.json` (auto-synced to `HusX99/scoop-bucket` on release):

```powershell
scoop bucket add husx99 "https://github.com/HusX99/scoop-bucket"
scoop install "husx99/proxysnare"
```

### Arch Linux (AUR)

Recipe template: `packaging/aur/PKGBUILD` (auto-synced to `proxysnare-bin` on release):

```bash
yay -S proxysnare-bin
```

## Verifying Releases

Check downloaded files against `SHA256SUMS.txt` before installing:

```bash
# Linux
sha256sum --ignore-missing -c SHA256SUMS.txt

# macOS
shasum -a 256 --ignore-missing -c SHA256SUMS.txt
```

Verify the keyless Cosign signature on `SHA256SUMS.txt`:

```bash
cosign verify-blob \
  --bundle SHA256SUMS.txt.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/HusX99/proxysnare/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$' \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  SHA256SUMS.txt
```

> [!NOTE]
> Always trigger manual `workflow_dispatch` releases from the release tag (`refs/tags/vX.Y.Z`) so the OIDC signer identity matches `@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$`; for a historical release dispatched from `main`, replace that suffix with `@refs/heads/main$`.

Verify SLSA build provenance for GitHub Release files or the GHCR OCI image:

```bash
VER="2.5.1"
gh attestation verify proxysnare-cli.cjs --repo HusX99/proxysnare
gh attestation verify "oci://ghcr.io/husx99/proxysnare:v${VER}" --repo HusX99/proxysnare
```

When serving guard scripts from a CDN or reverse proxy, match the `<script>` `integrity` attribute against `SRI.txt`. The release CycloneDX SBOM is published alongside each tag as `proxysnare-sbom.cdx.json`.

## Maintainer Local Build

- Check out the sibling `veilbreak` repo at `../veilbreak` so `proxysnare-unified-guard.js` builds cleanly (or pass `--standalone-only` when building without VeilBreak).
- Build standalone bundles and verify checksums:

  ```bash
  npm run build:release
  (cd dist && sha256sum -c SHA256SUMS.txt)
  ```

- Verify the npm tarball allowlist stays clean (`packaging/`, `dist/`, and `mcp/` must not appear):

  ```bash
  npm pack --dry-run
  ```

## Rust MCP Server (`proxysnare-mcp`)

The optional read-only Rust stdio MCP server lives in `mcp/` (excluded from the zero-dependency npm tarball and package-manager releases). Build and verify it from a git checkout with Rust 1.88+:

```bash
cargo build --locked --release --manifest-path mcp/Cargo.toml
cargo test --locked --manifest-path mcp/Cargo.toml
node mcp/tests/js-parity.mjs
```

Register `proxysnare-mcp` in any MCP-compatible IDE or agent (scoped to `--root` / `PS_MCP_ROOT`; add `--allow-ban-file <path>` to opt in to inspecting a ban file outside the workspace):

```json
{
  "mcpServers": {
    "proxysnare": {
      "command": "/path/to/proxysnare/mcp/target/release/proxysnare-mcp",
      "args": ["--root", "/absolute/path/to/project"]
    }
  }
}
```

Exposed read-only tools: `proxysnare_audit_workspace`, `proxysnare_inspect_bans`, `proxysnare_plan_deploy`, `proxysnare_triage_telemetry`, and `proxysnare_triage_request`.
