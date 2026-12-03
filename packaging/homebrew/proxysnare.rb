# Homebrew formula template for HusX99/homebrew-tap (macOS + Linux)
# Sync to: https://github.com/HusX99/homebrew-tap/blob/main/Formula/proxysnare.rb
# Deterministic asset checksums match https://github.com/HusX99/proxysnare/releases/download/v2.1.0/SHA256SUMS.txt
class Proxysnare < Formula
  desc "Zero-dependency HTTP Repeater, Intercepting Proxy, DevTools & Firecrawl defense"
  homepage "https://github.com/HusX99/proxysnare"
  url "https://github.com/HusX99/proxysnare/releases/download/v2.1.0/proxysnare-cli.cjs"
  version "2.1.0"
  sha256 "ea0e6d0bd94d0a5c2eed3f89f3e47e5ea3dea7c95b30c5fe0c01c4e9e62ce5e2"
  license "MIT"

  depends_on "node"

  resource "guard" do
    url "https://github.com/HusX99/proxysnare/releases/download/v2.1.0/proxysnare-guard.js"
    sha256 "e34898ae34037cc6641b05ac1979c03cb73cb5872f3a452370f93f400b6d9cda"
  end

  resource "unified_guard" do
    url "https://github.com/HusX99/proxysnare/releases/download/v2.1.0/proxysnare-unified-guard.js"
    sha256 "df230bba941b7f9f962aa101d30c9864498e7fe0a62c669692be26e43b6bd67d"
  end

  resource "sri" do
    url "https://github.com/HusX99/proxysnare/releases/download/v2.1.0/SRI.txt"
    sha256 "1ae43a36d369a40125f0ea69d7cf5098e80d088febd93f944291d6df735af168"
  end

  def install
    libexec.install "proxysnare-cli.cjs"
    chmod 0755, libexec/"proxysnare-cli.cjs"

    (bin/"proxysnare").write <<~SH
      #!/bin/sh
      exec "#{Formula["node"].opt_bin}/node" "#{libexec}/proxysnare-cli.cjs" "$@"
    SH
    chmod 0755, bin/"proxysnare"

    resource("guard").stage { pkgshare.install "proxysnare-guard.js" }
    resource("unified_guard").stage { pkgshare.install "proxysnare-unified-guard.js" }
    resource("sri").stage { pkgshare.install "SRI.txt" }
  end

  test do
    assert_match "ProxySnare v#{version}", shell_output("#{bin}/proxysnare --help")
    out = shell_output("#{bin}/proxysnare explain 'protect http://localhost:3000 strict' --json")
    assert_match '"ok": true', out
    assert_match '"mode": "strict"', out
    assert_predicate pkgshare/"proxysnare-guard.js", :exist?
    assert_predicate pkgshare/"proxysnare-unified-guard.js", :exist?
    assert_predicate pkgshare/"SRI.txt", :exist?
  end
end
