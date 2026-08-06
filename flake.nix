{
  description = "Flockroot SHRINCS aggregate proof prototype";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
      in {
        packages.default = pkgs.rustPlatform.buildRustPackage {
          pname = "flockroot-shrincs";
          version = "0.1.0";
          src = self;
          cargoLock = {
            lockFile = ./Cargo.lock;
            outputHashes = {
              "flock-core-0.1.0" = "sha256-FdGZub9jhAS5ynakLCpFuao+BnRjBiVFnzdxyIioa/M=";
              "flock-prover-0.1.0" = "sha256-FdGZub9jhAS5ynakLCpFuao+BnRjBiVFnzdxyIioa/M=";
            };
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
