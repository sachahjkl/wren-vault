{
  description = "wren-vault: the Vault helper of the Wren browser, a client for Bitwarden accounts behind a pipe protocol (GPL-3.0-only)";

  inputs = {
    nixpkgs.url = "https://flakehub.com/f/NixOS/nixpkgs/0.1";
    rust-overlay = {
      url = "https://flakehub.com/f/oxalica/rust-overlay/0.1";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    git-hooks = {
      url = "https://flakehub.com/f/cachix/git-hooks.nix/0.1";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = {
    nixpkgs,
    rust-overlay,
    git-hooks,
    ...
  }: let
    system = "x86_64-linux";
    pkgs = import nixpkgs {
      inherit system;
      overlays = [rust-overlay.overlays.default];
    };

    # The Rust of Wren's flake: one toolchain for the browser and its helper.
    rust = pkgs.rust-bin.stable."1.99.1";
    linuxCC = import ./nix/linux.nix {inherit pkgs;};
    rustPlatform = pkgs.makeRustPlatform {
      cargo = rust.minimal;
      rustc = rust.minimal;
    };

    # The SDK is a Git dependency at one revision (Cargo.toml): Nix fetches it with the hashes of Cargo.lock.
    wren-vault = rustPlatform.buildRustPackage {
      pname = "wren-vault";
      version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).package.version;
      src = ./.;
      cargoLock = {
        lockFile = ./Cargo.lock;
        allowBuiltinFetchGit = true;
      };
      # the Secret Service store of the tokens links libdbus (found with pkg-config)
      nativeBuildInputs = [pkgs.pkg-config];
      buildInputs = [pkgs.dbus pkgs.sqlite];
      # The SDK permits the tests' local HTTP servers only with debug assertions.
      checkType = "debug";
      # The SDK initializes its certificate verifier even for local tests.
      preCheck = ''
        export SSL_CERT_FILE="${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
      '';
      meta = {
        description = "The Vault helper of the Wren browser";
        license = pkgs.lib.licenses.gpl3Only;
        mainProgram = "wren-vault";
      };
    };

    preCommit = git-hooks.lib.${system}.run {
      src = ./.;
      package = pkgs.prek;
      hooks = {
        alejandra.enable = true;
        deadnix.enable = true;
        statix.enable = true;
        rustfmt = {
          enable = true;
          packageOverrides = {
            cargo = rust.default;
            rustfmt = rust.default;
          };
        };
        taplo.enable = true;
      };
    };
  in {
    packages.${system} = {
      inherit wren-vault;
      default = wren-vault;
    };

    # (the package's build runs `cargo test`: the codec, the matching, the state file, the mock-server logins)
    checks.${system} = {
      linux-cc = linuxCC;
      inherit wren-vault;
      pre-commit = preCommit;
    };

    formatter.${system} = pkgs.alejandra;

    devShells.${system} = {
      default = pkgs.mkShell {
        packages = [rust.default pkgs.pkg-config pkgs.dbus] ++ preCommit.enabledPackages;
        inherit (preCommit) shellHook;
      };
      distribution = pkgs.mkShell {
        packages = [rust.minimal pkgs.pkg-config-unwrapped pkgs.binutils-unwrapped];
        CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER = "${linuxCC}/bin/vault-cc";
        CC_x86_64_unknown_linux_gnu = "${linuxCC}/bin/vault-cc";
        PKG_CONFIG_SYSROOT_DIR_x86_64_unknown_linux_gnu = "${linuxCC.sysroot}";
        PKG_CONFIG_LIBDIR_x86_64_unknown_linux_gnu = "${linuxCC.sysroot}/usr/lib/x86_64-linux-gnu/pkgconfig";
        VAULT_SYSROOT = "${linuxCC.sysroot}";
      };
    };
  };
}
