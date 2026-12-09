# Packaging & Distribution Guide

ProxySnare is distributed as a zero-dependency Node.js 20+ CLI, SDK, standalone browser guard (`proxysnare-guard.js`), unified ProxySnare + VeilBreak browser guard (`proxysnare-unified-guard.js`, kept under 315,000 UTF-8 bytes), and native Linux packages (`.deb`, `.rpm`, `.apk`).

All release files are published on [GitHub Releases](https://github.com/HusX99/proxysnare/releases) with unified SHA-256 verification (`SHA256SUMS.txt`) and browser Subresource Integrity hashes (`SRI.txt`).

---

## 1. Installing ProxySnare

### Debian 13 (Trixie) & Ubuntu 24.04 (Noble) — `.deb`

- **Debian 13** ships Node.js 20 in `main` and resolves the `nodejs (>= 20)` dependency automatically:
  ```bash
  curl -fsSLO https://github.com/HusX99/proxysnare/releases/download/v2.2.1/proxysnare_2.2.1-1_all.deb
  sudo apt-get update
  sudo apt-get install -y ./proxysnare_2.2.1-1_all.deb
  proxysnare --help
  ```
- **Ubuntu 24.04** ships Node.js 18 in default APT repositories, so add NodeSource Node 22 first before installing the `.deb`:
  ```bash
  sudo apt-get update && sudo apt-get install -y ca-certificates curl gnupg
  sudo install -d -m 0755 /etc/apt/keyrings
  curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key \
    | sudo gpg --dearmor -o /etc/apt/keyrings/nodesource.gpg
  echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_22.x nodistro main" \
    | sudo tee /etc/apt/sources.list.d/nodesource.list >/dev/null
  sudo apt-get update
  sudo apt-get install -y ./proxysnare_2.2.1-1_all.deb
  ```

### Fedora 42 & Rocky Linux 9 / RHEL 9 — `.rpm`

- **Fedora 42** (ships Node.js 22 by default):
  ```bash
  curl -fsSLO https://github.com/HusX99/proxysnare/releases/download/v2.2.1/proxysnare-2.2.1-1.noarch.rpm
  sudo dnf install -y ./proxysnare-2.2.1-1.noarch.rpm
  proxysnare --help
  ```
- **Rocky Linux 9 / AlmaLinux 9 / RHEL 9** (enable the `nodejs:22` AppStream module first):
  ```bash
  sudo dnf module enable -y nodejs:22
  sudo dnf install -y ./proxysnare-2.2.1-1.noarch.rpm
  proxysnare --help
  ```

### Alpine Linux 3.21 — `.apk`

```bash
curl -fsSLO https://github.com/HusX99/proxysnare/releases/download/v2.2.1/proxysnare_2.2.1-r1_noarch.apk
sudo apk add --allow-untrusted ./proxysnare_2.2.1-r1_noarch.apk
proxysnare --help
```

### Arch Linux (AUR)

A ready-to-publish AUR `-bin` recipe lives in `packaging/aur/PKGBUILD` (excluded from the npm tarball). Build locally with `makepkg -si` after pinning `sha256sums` from `SHA256SUMS.txt`, or install via an AUR helper once published (`yay -S proxysnare-bin`).

### Nix / NixOS (Linux & macOS)

Install or run directly from the root `flake.nix` (pins `nodejs_22` automatically):

```bash
nix profile install github:HusX99/proxysnare
# Or run without installing:
nix run github:HusX99/proxysnare -- explain "protect http://localhost:3000 strict" --json
```

### Homebrew (macOS & Linux)

A ready-to-sync formula lives in `packaging/homebrew/proxysnare.rb` for the `HusX99/homebrew-tap` repository:

```bash
brew tap HusX99/tap
brew install proxysnare
```

### Scoop (Windows)

A ready-to-sync Scoop manifest lives in `packaging/scoop/proxysnare.json` for `HusX99/scoop-bucket` (creates a native `proxysnare.cmd` shim invoking `proxysnare-cli.cjs` via Node.js >= 20):

```powershell
scoop bucket add husx99 https://github.com/HusX99/scoop-bucket
scoop install husx99/proxysnare
```

### npm / npx & Standalone Single-File CLI

```bash
# Install from npm or a release tarball
npm install -g proxysnare
# Or run directly from the standalone zero-dependency bundle:
curl -fsSLO https://github.com/HusX99/proxysnare/releases/latest/download/proxysnare-cli.cjs
chmod +x proxysnare-cli.cjs
./proxysnare-cli.cjs --help
```

---

## 2. Installed Linux Package Layout

All `.deb`, `.rpm`, and `.apk` packages are architecture-independent (`arch: all` / `noarch`) and install:

| Path | Mode | Contents |
| :--- | :---: | :--- |
| `/usr/bin/proxysnare` | `0755` | Standalone zero-dependency `proxysnare-cli.cjs` (`#!/usr/bin/env node`) |
| `/usr/share/proxysnare/proxysnare-guard.js` | `0644` | Standalone strict-mode browser guard bundle |
| `/usr/share/proxysnare/proxysnare-unified-guard.js` | `0644` | Unified ProxySnare + VeilBreak strict-mode guard (< 315,000 B) |
| `/usr/share/proxysnare/SRI.txt` | `0644` | `sha384` Subresource Integrity hashes, cache versions, and `guardHash` |
| `/usr/share/doc/proxysnare/LICENSE` | `0644` | MIT License |
| `/usr/share/doc/proxysnare/README.md` | `0644` | Project documentation |

---

## 3. Verifying Release Artifacts

Verify downloads against the release `SHA256SUMS.txt` before installing:

```bash
# Linux
sha256sum --ignore-missing -c SHA256SUMS.txt

# macOS
shasum -a 256 --ignore-missing -c SHA256SUMS.txt
```

Verify browser script SRI hashes against `SRI.txt` when serving static guard files from a CDN or reverse proxy.

---

## 4. Maintainer Release & Registry Guide

### Building Native Linux Packages Locally with nFPM (`v2.49.0`)

1. Ensure the sibling `veilbreak` repository is checked out at `../veilbreak` so `proxysnare-unified-guard.js` builds cleanly.
2. Build release bundles and packages (ensure `version` in `packaging/nfpm.yaml` matches `package.json`):
   ```bash
   npm run build:release
   nfpm package -f packaging/nfpm.yaml -p deb -t dist/
   nfpm package -f packaging/nfpm.yaml -p rpm -t dist/
   nfpm package -f packaging/nfpm.yaml -p apk -t dist/
   ```
3. Verify the npm tarball allowlist remains clean (`packaging/` and `flake.nix` MUST NOT appear in `npm pack --dry-run`):
   ```bash
   npm pack --dry-run
   ```

### Publishing to External Registries

- **APT & RPM Repositories (Cloudsmith / openSUSE OBS / GitHub Pages `reprepro`):** Upload the CI-built `proxysnare_<ver>-1_all.deb` and `proxysnare-<ver>-1.noarch.rpm` assets to Cloudsmith (`cloudsmith push deb` / `cloudsmith push rpm`), openSUSE Build Service, or a signed `reprepro` + `createrepo_c` GitHub Pages APT/RPM repository.
- **Arch AUR (`proxysnare-bin`):** Copy `packaging/aur/PKGBUILD` to the AUR git repo, update `pkgver` and `sha256sums` from `SHA256SUMS.txt`, run `makepkg --printsrcinfo > .SRCINFO`, verify with `namcap`, and push.
- **Homebrew Tap (`HusX99/homebrew-tap`):** Sync `packaging/homebrew/proxysnare.rb` to `Formula/proxysnare.rb`, update `url` and `sha256` from `SHA256SUMS.txt`, and run `brew audit --strict proxysnare`.
- **Scoop Bucket (`HusX99/scoop-bucket`) & WinGet:** Sync `packaging/scoop/proxysnare.json` (auto-updatable via `checkver` + `SHA256SUMS.txt`); for WinGet, submit a portable/Node-wrapper manifest referencing the versioned GitHub Release URL and SHA-256.
- **npm Trusted Publishing (OIDC Provenance):** Configure npm Trusted Publishing for `HusX99/proxysnare` `.github/workflows/release.yml` and publish with `npm publish --provenance --access public`.
- **GHCR OCI Container / Artifact Publishing:** Optionally wrap `/usr/bin/proxysnare` in a minimal `node:22-alpine` OCI image published to `ghcr.io/husx99/proxysnare` with SBOM and Cosign attestation.
