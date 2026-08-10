{
  description = "Flockroot SHRINCS aggregate proof prototype";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    flock-secp = {
      url = "path:/home/user/flock-secp";
      flake = false;
    };
  };

  outputs = { self, nixpkgs, flake-utils, flock-secp }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
        combinedSrc = pkgs.runCommand "flockroot-source" {} ''
          mkdir -p $out/shrincs-bip
          cp -r ${self} $out/shrincs-bip/flock
          cp -rL ${flock-secp.outPath} $out/flock-secp
          chmod -R u+w $out
        '';
      in {
        packages.default = pkgs.rustPlatform.buildRustPackage {
          pname = "flockroot-shrincs";
          version = "0.1.0";
          src = combinedSrc;
          sourceRoot = "flockroot-source/shrincs-bip/flock";
          cargoLock = {
            lockFile = ./Cargo.lock;
          };
          nativeBuildInputs = [ pkgs.pkg-config ];
          env.RUSTFLAGS = "-C target-cpu=native -C force-frame-pointers=yes";
          doCheck = true;
          postInstall = ''
            mkdir -p $out/lib $out/include
            staticlib=$(find target -path '*/release/libflockroot_shrincs.a' -print -quit)
            test -n "$staticlib"
            cp "$staticlib" $out/lib/
            cp include/flockroot.h $out/include/
          '';
        };

        devShells.default = pkgs.mkShell {
          packages = with pkgs; [
            cargo
            rustc
            rustfmt
            clippy
            pkg-config
            python3
            jq
          ];
        };
      });
}
