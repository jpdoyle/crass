{
  description = "crass: the Cryptographically Reasonable pASSword manager";

  inputs = {
    nixpkgs.url      = github:nixos/nixpkgs/nixos-25.11;
    flake-utils.url  = github:numtide/flake-utils;
  };

  outputs = { self, nixpkgs, flake-utils, ... }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs {
          inherit system;
        };

        # Same crates.io-download fix as scromble uses (see scromble's
        # flake): nixpkgs's importCargoLock 403s for non-cargo user agents.
        importCargoLock = pkgs.callPackage ./nix/import-cargo-lock.nix { };
      in
      rec {
        devShells.default = pkgs.mkShell {
          buildInputs = with pkgs; [ cargo rustc rustfmt clippy ];

          RUST_BACKTRACE="full";
        };

        packages.default = (pkgs.rustPlatform.buildRustPackage.override {
          inherit importCargoLock;
        }) rec {
          name = "crass-${version}";
          version = if (self ? rev) then self.rev else "dirty";
          src = self;
          cargoLock = {
            # Pass the lock contents directly: this sandbox garbage-collects
            # unrooted eval-time path copies (a bare `lockFile` would copy
            # Cargo.lock to the store as a rootless path) within seconds.
            lockFileContents = builtins.readFile ./Cargo.lock;
          };
          meta = {
            description = "The Cryptographically Reasonable pASSword manager";
            license = pkgs.lib.licenses.agpl3Plus;
            mainProgram = "crass";
          };
        };
      }
    );
}
