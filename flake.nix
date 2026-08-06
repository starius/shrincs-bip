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
          doCheck = true;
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
