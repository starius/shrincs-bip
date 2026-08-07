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
              "binius-circuits-0.1.0" = "sha256-PayQzMsvEbg95IX5nIdzQn318vIFGa81JadQjYzPSB8=";
              "binius-compute-0.1.0" = "sha256-PayQzMsvEbg95IX5nIdzQn318vIFGa81JadQjYzPSB8=";
              "binius-core-0.1.0" = "sha256-PayQzMsvEbg95IX5nIdzQn318vIFGa81JadQjYzPSB8=";
              "binius-examples-0.1.0" = "sha256-PayQzMsvEbg95IX5nIdzQn318vIFGa81JadQjYzPSB8=";
              "binius-field-0.1.0" = "sha256-PayQzMsvEbg95IX5nIdzQn318vIFGa81JadQjYzPSB8=";
              "binius-frontend-0.1.0" = "sha256-PayQzMsvEbg95IX5nIdzQn318vIFGa81JadQjYzPSB8=";
              "binius-hash-0.1.0" = "sha256-PayQzMsvEbg95IX5nIdzQn318vIFGa81JadQjYzPSB8=";
              "binius-iop-0.1.0" = "sha256-PayQzMsvEbg95IX5nIdzQn318vIFGa81JadQjYzPSB8=";
              "binius-iop-prover-0.1.0" = "sha256-PayQzMsvEbg95IX5nIdzQn318vIFGa81JadQjYzPSB8=";
              "binius-ip-0.1.0" = "sha256-PayQzMsvEbg95IX5nIdzQn318vIFGa81JadQjYzPSB8=";
              "binius-ip-prover-0.1.0" = "sha256-PayQzMsvEbg95IX5nIdzQn318vIFGa81JadQjYzPSB8=";
              "binius-math-0.1.0" = "sha256-PayQzMsvEbg95IX5nIdzQn318vIFGa81JadQjYzPSB8=";
              "binius-prover-0.1.0" = "sha256-PayQzMsvEbg95IX5nIdzQn318vIFGa81JadQjYzPSB8=";
              "binius-spartan-frontend-0.1.0" = "sha256-PayQzMsvEbg95IX5nIdzQn318vIFGa81JadQjYzPSB8=";
              "binius-spartan-prover-0.1.0" = "sha256-PayQzMsvEbg95IX5nIdzQn318vIFGa81JadQjYzPSB8=";
              "binius-spartan-verifier-0.1.0" = "sha256-PayQzMsvEbg95IX5nIdzQn318vIFGa81JadQjYzPSB8=";
              "binius-transcript-0.1.0" = "sha256-PayQzMsvEbg95IX5nIdzQn318vIFGa81JadQjYzPSB8=";
              "binius-utils-0.1.0" = "sha256-PayQzMsvEbg95IX5nIdzQn318vIFGa81JadQjYzPSB8=";
              "binius-verifier-0.1.0" = "sha256-PayQzMsvEbg95IX5nIdzQn318vIFGa81JadQjYzPSB8=";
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
