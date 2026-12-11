# Packaging & Distribution Guide

[Back to README](../README.md) | [Beginner's Guide](./getting-started-beginners.md) | [Architecture & Threat Model](./architecture-and-threat-model.md)

ProxySnare ships as a zero-dependency Node.js 20+ CLI, SDK, standalone browser guard (`proxysnare-guard.js`), unified ProxySnare + VeilBreak guard (`proxysnare-unified-guard.js`, under 315 KB), and native Linux packages (`.deb`, `.rpm`, `.apk`).

All release files are published on [GitHub Releases](https://github.com/HusX99/proxysnare/releases) with `SHA256SUMS.txt` and browser Subresource Integrity hashes (`SRI.txt`).

## 1. Installing ProxySnare

### Debian 13 (Trixie) & Ubuntu 24.04 (Noble) (`.deb`)

- **Debian 13** includes Node.js 20+ in `main`:
  ```bash
  curl -fsSLO https://github.com/HusX99/proxysnare/releases/download/v2.2.7/proxysnare_2.2.7-1_all.deb
  sudo apt-get update
  sudo apt-get install -y ./proxysnare_2.2.7-1_all.deb
  proxysnare --help
  ```
- **Ubuntu 24.04** ships Node.js 18 by default, so add NodeSource Node 22 first:
  ```bash
  sudo apt-get update && sudo apt-get install -y ca-certificates curl gnupg
  sudo install -d -m 0755 /etc/apt/keyrings
  curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key \
    | sudo gpg --dearmor -o /etc/apt/keyrings/nodesource.gpg
  echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_22.x nodistro main" \
    | sudo tee /etc/apt/sources.list.d/nodesource.list >/dev/null
  sudo apt-get update
  sudo apt-get install -y ./proxysnare_2.2.7-1_all.deb
  ```

### Fedora 42 & Rocky Linux 9 / RHEL 9 (`.rpm`)

- **Fedora 42** (Node.js 22 included):
  ```bash
  curl -fsSLO https://github.com/HusX99/proxysnare/releases/download/v2.2.7/proxysnare-2.2.7-1.noarch.rpm
  sudo dnf install -y ./proxysnare-2.2.7-1.noarch.rpm
  proxysnare --help
  ```
- **Rocky Linux 9 / AlmaLinux 9 / RHEL 9** (enable `nodejs:22` first):
  ```bash
  sudo dnf module enable -y nodejs:22
  sudo dnf install -y ./proxysnare-2.2.7-1.noarch.rpm
  proxysnare --help
  ```

### Alpine Linux 3.21 (`.apk`)

```bash
curl -fsSLO https://github.com/HusX99/proxysnare/releases/download/v2.2.7/proxysnare_2.2.7-r1_noarch.apk
sudo apk add --allow-untrusted ./proxysnare_2.2.7-r1_noarch.apk
proxysnare --help
```

### Arch Linux (AUR)

An AUR recipe lives in `packaging/aur/PKGBUILD` (build locally with `makepkg -si` after pinning `sha256sums` from `SHA256SUMS.txt`, or install `proxysnare-bin` via an AUR helper once published).

### Nix / NixOS (Linux & macOS)

```bash
nix profile install github:HusX99/proxysnare
# Or run without installing:
nix run github:HusX99/proxysnare -- explain "protect http://localhost:3000 strict" --json
```

### Homebrew (macOS & Linux)

Formula template: `packaging/homebrew/proxysnare.rb` (for `HusX99/homebrew-tap`):

```bash
brew tap HusX99/tap
brew install HusX99/tap/proxysnare
```

### Scoop (Windows)

Manifest template: `packaging/scoop/proxysnare.json` (for `HusX99/scoop-bucket`):

```powershell
scoop bucket add husx99 https://github.com/HusX99/scoop-bucket
scoop install husx99/proxysnare
```

### npm / Standalone CLI

```bash
npm install -g proxysnare

# Or download the standalone single-file bundle:
curl -fsSLO https://github.com/HusX99/proxysnare/releases/latest/download/proxysnare-cli.cjs
chmod +x proxysnare-cli.cjs
./proxysnare-cli.cjs --help
```

## 2. Installed Linux package layout

All `.deb`, `.rpm`, and `.apk` packages are architecture-independent (`all` / `noarch`):

| Path | Mode | Contents |
| :--- | :-: | :--- |
| `/usr/bin/proxysnare` | `0755` | Standalone zero-dependency CLI (`proxysnare-cli.cjs`) |
| `/usr/share/proxysnare/proxysnare-guard.js` | `0644` | Standalone strict-mode browser guard |
| `/usr/share/proxysnare/proxysnare-unified-guard.js` | `0644` | Combined ProxySnare + VeilBreak guard (< 315 KB) |
| `/usr/share/proxysnare/SRI.txt` | `0644` | SHA-384 Subresource Integrity hashes and `guardHash` |
| `/usr/share/doc/proxysnare/LICENSE` | `0644` | Apache License 2.0 |
| `/usr/share/doc/proxysnare/README.md` | `0644` | Project documentation |

## 3. Verifying downloads

Check downloaded files against `SHA256SUMS.txt` before installing:

```bash
# Linux
sha256sum --ignore-missing -c SHA256SUMS.txt

# macOS
shasum -a 256 --ignore-missing -c SHA256SUMS.txt
```

When serving guard scripts from a CDN or reverse proxy, match the `integrity` attribute against `SRI.txt`.

## 4. Maintainer local build (`nFPM v2.49.0`)

1. Check out the sibling `veilbreak` repo at `../veilbreak` so `proxysnare-unified-guard.js` builds cleanly.
2. Build bundles and Linux packages (keep `version` in `packaging/nfpm.yaml` synced with `package.json`):
   ```bash
   npm run build:release
   nfpm package -f packaging/nfpm.yaml -p deb -t dist/
   nfpm package -f packaging/nfpm.yaml -p rpm -t dist/
   nfpm package -f packaging/nfpm.yaml -p apk -t dist/
   ```
3. Verify the npm tarball allowlist stays clean (`packaging/` and `flake.nix` must not appear):
   ```bash
   npm pack --dry-run
   ```
