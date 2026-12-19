{pkgs}: let
  deb = path: sha256:
    pkgs.fetchurl {
      url = "https://archive.debian.org/debian/${path}";
      inherit sha256;
    };
  packages = [
    (deb "pool/main/g/glibc/libc6_2.28-10+deb10u1_amd64.deb" "0ee0f0bfcd7b59ffda1dbc76ef58fa79512913204f2a336206467bfbf45bc69f")
    (deb "pool/main/g/glibc/libc6-dev_2.28-10+deb10u1_amd64.deb" "76b8413920d91a9a4289f99839933d0d30095e0ec12b05bb4f1a7f27e5ef4a55")
    (deb "pool/main/l/linux/linux-libc-dev_4.19.249-2_amd64.deb" "c512f30f5abe413464b79ed23b54958df8cc104446c3ae93d83d28e23728a571")
    (deb "pool/main/g/gcc-8/libgcc1_8.3.0-6_amd64.deb" "b1bb7611f3372732889d502cb1d09fe572b5fbb5288a4a8b1ed0363fecc3555a")
    (deb "pool/main/g/gcc-8/libgcc-8-dev_8.3.0-6_amd64.deb" "a52d5216858c7185bc245e52ad95a6ad515d087bc25e8556df06c5626b41a837")
    (deb "pool/main/d/dbus/libdbus-1-dev_1.12.20-0+deb10u1_amd64.deb" "90c7f87ac245377d2fc30186199aa70fba49aa57677c1304f312c714d9422ecf")
    (deb "pool/main/d/dbus/libdbus-1-3_1.12.20-0+deb10u1_amd64.deb" "e394bd35626e3ccf437e1e7776e6573636e6413b0ebe2483bd54ac243eed1007")
    (deb "pool/main/s/systemd/libsystemd0_241-7~deb10u8_amd64.deb" "fadce8dbc36955ac93ece6ab2516f927c85480df9419a578c95c388834b4980e")
    (deb "pool/main/libg/libgcrypt20/libgcrypt20_1.8.4-5+deb10u1_amd64.deb" "b29220a4042423b5466869c27bc4b10115e2e3a4c43eda80569b7a98ab35af93")
    (deb "pool/main/libg/libgpg-error/libgpg-error0_1.35-1_amd64.deb" "996b67baf6b5c6fda0db2df27cce15701b122403d0a7f30e9a1f50d07205450a")
    (deb "pool/main/l/lz4/liblz4-1_1.8.3-1+deb10u1_amd64.deb" "557d5f046945714745b02465cb6e718b0dc3ce11298f9722694a10d1498d083d")
    (deb "pool/main/x/xz-utils/liblzma5_5.2.4-1+deb10u1_amd64.deb" "c054750abd5b2c5b2b023329d04e4a8b432df11cd4a64bf842478a4b60a8e140")
  ];
  sysroot =
    pkgs.runCommand "vault-debian-10-amd64" {
      nativeBuildInputs = [pkgs.binutils-unwrapped pkgs.xz];
      dontFixup = true;
    } ''
      set -o pipefail
      mkdir -p "$out"
      for package in ${pkgs.lib.escapeShellArgs packages}; do
        ar p "$package" data.tar.xz | tar -xJ -C "$out" --no-same-owner
      done
      while IFS= read -r -d "" link; do
        target=$(readlink "$link")
        ln -sfnr "$out$target" "$link"
      done < <(find "$out" -type l -lname '/*' -print0)
      for link in "$out"/usr/lib/gcc/*/*/libgcc_s.so.1 "$out"/lib64/ld-linux-x86-64.so.2; do
        resolved=$(realpath -e "$link")
        case "$resolved" in
          "$out"/*) ;;
          *) echo "Target library resolves outside the sysroot: $link" >&2; exit 1 ;;
        esac
      done
    '';
in
  pkgs.runCommand "vault-linux-cc" {
    nativeBuildInputs = [pkgs.makeBinaryWrapper];
    passthru = {inherit sysroot;};
  } ''
    makeBinaryWrapper ${pkgs.clang.cc}/bin/clang "$out/bin/vault-cc" \
      --add-flags "--target=x86_64-linux-gnu --sysroot=${sysroot} --gcc-toolchain=${sysroot}/usr" \
      --add-flags "--start-no-unused-arguments --ld-path=${pkgs.binutils-unwrapped}/bin/ld -Wl,--dynamic-linker,/lib64/ld-linux-x86-64.so.2 -Wl,-rpath-link,${sysroot}/lib/x86_64-linux-gnu:${sysroot}/usr/lib/x86_64-linux-gnu --end-no-unused-arguments"
  ''
