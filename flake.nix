{
  description = "ProxySnare — Zero-dependency HTTP Repeater, Intercepting Proxy, DevTools & Firecrawl defense (PS_ECDH_V2)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in
    {
      packages = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          pkgJson = builtins.fromJSON (builtins.readFile ./package.json);
          proxysnare = pkgs.stdenvNoCC.mkDerivation {
            pname = "proxysnare";
            version = pkgJson.version;
            src = self;

            nativeBuildInputs = [
              pkgs.nodejs_22
              pkgs.makeWrapper
            ];

            dontConfigure = true;

            buildPhase = ''
              runHook preBuild
              node scripts/build-release.js --standalone-only
              runHook postBuild
            '';

            installPhase = ''
              runHook preInstall
              mkdir -p "$out/bin" "$out/libexec/proxysnare" "$out/share/proxysnare" "$out/share/doc/proxysnare"
              install -m 0755 dist/proxysnare-cli.cjs "$out/libexec/proxysnare/proxysnare-cli.cjs"
              install -m 0644 dist/proxysnare-guard.js "$out/share/proxysnare/proxysnare-guard.js"
              install -m 0644 dist/SRI.txt "$out/share/proxysnare/SRI.txt"
              install -m 0644 LICENSE "$out/share/doc/proxysnare/LICENSE"
              install -m 0644 README.md "$out/share/doc/proxysnare/README.md"
              makeWrapper "${pkgs.nodejs_22}/bin/node" "$out/bin/proxysnare" \
                --add-flags "$out/libexec/proxysnare/proxysnare-cli.cjs"
              runHook postInstall
            '';

            doInstallCheck = true;
            installCheckPhase = ''
              runHook preInstallCheck
              "$out/bin/proxysnare" --help >/dev/null
              "$out/bin/proxysnare" explain "protect http://localhost:3000 strict" --json >/dev/null
              runHook postInstallCheck
            '';

            meta = with pkgs.lib; {
              description = pkgJson.description;
              homepage = "https://github.com/HusX99/proxysnare";
              license = licenses.asl20;
              platforms = platforms.all;
              mainProgram = "proxysnare";
            };
          };
        in
        {
          inherit proxysnare;
          default = proxysnare;
        });

      apps = forAllSystems (system: {
        default = {
          type = "app";
          program = "${self.packages.${system}.default}/bin/proxysnare";
        };
      });

      devShells = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.mkShell {
            packages = [ pkgs.nodejs_22 ];
          };
        });
    };
}
