# Homebrew formula template for HusX99/homebrew-tap (macOS + Linux)
# Sync to: https://github.com/HusX99/homebrew-tap/blob/main/Formula/proxysnare.rb
# Deterministic asset checksums match https://github.com/HusX99/proxysnare/releases/download/v2.2.1/SHA256SUMS.txt
class Proxysnare < Formula
  desc "Zero-dependency HTTP Repeater, Intercepting Proxy, DevTools & Firecrawl defense"
  homepage "https://github.com/HusX99/proxysnare"
  url "https://github.com/HusX99/proxysnare/releases/download/v2.2.1/proxysnare-cli.cjs"
  version "2.2.1"
  sha256 "dfe265a66e1265f73a047aa7d11e4f299dd1e82e3a0e7ae05af2936a5b1c438a"
  license "Apache-2.0"

  depends_on "node"

  resource "guard" do
    url "https://github.com/HusX99/proxysnare/releases/download/v2.2.1/proxysnare-guard.js"
    sha256 "acb27ff651eddab384c9ad97e27851221c793fe4ff5da4d9e1226284155217dd"
  end

  resource "unified_guard" do
    url "https://github.com/HusX99/proxysnare/releases/download/v2.2.1/proxysnare-unified-guard.js"
    sha256 "22d5c152ac138177298159abd4aef8aa2fae878efe2254dc1692b16f06429ad6"
  end

  resource "sri" do
    url "https://github.com/HusX99/proxysnare/releases/download/v2.2.1/SRI.txt"
    sha256 "6bc8decb79195f67615cb092ad59dabbe6597144fa6f01631ab1367a19b6abfa"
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
