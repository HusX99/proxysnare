# Homebrew formula template for HusX99/homebrew-tap (macOS + Linux)
# Sync to: https://github.com/HusX99/homebrew-tap/blob/main/Formula/proxysnare.rb
# Deterministic asset checksums match https://github.com/HusX99/proxysnare/releases/download/v2.5.2/SHA256SUMS.txt
class Proxysnare < Formula
  desc "Drop-in API shield for Node.js that stops intercepting proxies, replay tools, and AI agents from pausing, editing, or replaying requests."
  homepage "https://github.com/HusX99/proxysnare"
  url "https://github.com/HusX99/proxysnare/releases/download/v2.5.2/proxysnare-cli.cjs"
  version "2.5.2"
  sha256 "REPLACE_WITH_SHA256_FROM_RELEASE_SHA256SUMS"
  license "Apache-2.0"

  depends_on "node"

  resource "guard" do
    url "https://github.com/HusX99/proxysnare/releases/download/v2.5.2/proxysnare-guard.js"
    sha256 "REPLACE_WITH_SHA256_FROM_RELEASE_SHA256SUMS"
  end

  resource "unified_guard" do
    url "https://github.com/HusX99/proxysnare/releases/download/v2.5.2/proxysnare-unified-guard.js"
    sha256 "REPLACE_WITH_SHA256_FROM_RELEASE_SHA256SUMS"
  end

  resource "sri" do
    url "https://github.com/HusX99/proxysnare/releases/download/v2.5.2/SRI.txt"
    sha256 "REPLACE_WITH_SHA256_FROM_RELEASE_SHA256SUMS"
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
