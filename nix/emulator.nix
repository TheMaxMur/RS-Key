# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

{
  pkgs,
  toolchain,
  nixpkgs,
  ccidOverlay,
  revision ? null,
  firmware,
}:
let
  inherit (pkgs) lib;
  darwin = pkgs.stdenv.hostPlatform.isDarwin;
  host = pkgs.stdenv.hostPlatform.rust.rustcTarget;
  emu = builtins.fromTOML (builtins.readFile ../tools/emu/Cargo.toml);
  # A flake snapshot carries no Git tags. Only the empty Unreleased section
  # immediately followed by a numbered release supplies a package version.
  sections = lib.splitString "\n## [" (builtins.readFile ../CHANGELOG.md);
  released =
    if
      revision != null
      && builtins.length sections >= 3
      && lib.trim (builtins.elemAt sections 1) == "Unreleased]"
    then
      builtins.match "([0-9]+[.][0-9]+[.][0-9]+)] - .*" (
        builtins.head (lib.splitString "\n" (builtins.elemAt sections 2))
      )
    else
      null;
  version = if released == null then "0.0.0-dev" else builtins.head released;
  picoem = pkgs.fetchgit {
    url = emu.dependencies.rp2350-emu.git;
    inherit (emu.dependencies.rp2350-emu) rev;
    hash = "sha256-ojQ/14xwsbsilqvXkmgksRRTzpsRrWSrSKEAtOhPMa4=";
  };
  vendor = pkgs.rustPlatform.importCargoLock {
    lockFile = ../tools/emu/Cargo.lock;
    outputHashes = {
      "embassy-futures-0.1.2" = firmware.embassyHash;
      "rp2350-emu-0.2.6" = picoem.outputHash;
    };
  };
  mkDevice =
    features:
    pkgs.stdenv.mkDerivation {
      pname = "cfbk-emu";
      inherit version;
      CFBK_RELEASE_VERSION = version;
      src = lib.fileset.toSource {
        root = ../.;
        fileset = lib.fileset.unions [
          ../Cargo.toml
          ../Cargo.lock
          ../crates
          ../tools/emu
          ../third_party
          ../firmware
          ../scripts/build
          ../.cargo
          ../cfbk-wipe
          ../LICENSE
        ];
      };
      sourceRoot = "source/tools/emu";
      cargoDeps = vendor;
      nativeBuildInputs = [
        pkgs.rustPlatform.cargoSetupHook
        toolchain
        pkgs.pkg-config
        pkgs.removeReferencesTo
      ]
      ++ lib.optional (!darwin) pkgs.patchelf;
      CFBK_SOURCE_REVISION = if revision == null then "unknown" else revision;
      CFBK_EMU_ELF = "${elf}/firmware.elf";
      CFBK_EMU_DISPLAY_ELF = "${testFirmware firmware.packages.firmware-display}/firmware-display.elf";
      CFBK_EMU_ROM = "${picoem}/roms/rp2350/bootrom-combined.bin";
      buildInputs = lib.optionals (!darwin) [
        pkgs.udev
        pkgs.pcsclite
      ];
      # Panic locations must not pull the compiler and its manuals into the image.
      postFixup = lib.optionalString (!darwin) ''
        patchelf --set-rpath "${
          lib.makeLibraryPath [
            pkgs.pcsclite
            pkgs.libxkbcommon
            pkgs.wayland
            pkgs.libGL
            pkgs.libx11
            pkgs.libxcursor
            pkgs.libxi
            pkgs.libxrandr
            pkgs.stdenv.cc.cc.lib
            pkgs.stdenv.cc.libc
          ]
        }" "$out/bin/cfbk-emu"
        remove-references-to -t ${toolchain} "$out/bin/cfbk-emu"
      '';
      RUSTFLAGS = lib.optionalString darwin "--remap-path-prefix=${toolchain}=/rust";
      disallowedReferences = [ toolchain ];
      buildPhase = ''
        cargo build --frozen --release \
          --target ${host} ${
            lib.optionalString (
              features != [ ]
            ) "--features ${lib.escapeShellArg (lib.concatStringsSep "," features)}"
          }
      '';
      installPhase = ''
        install -Dm755 target/${host}/release/cfbk-emu $out/bin/cfbk-emu
        cd ${picoem}/roms/rp2350
        echo "$(cat bootrom-combined.bin.sha256)  bootrom-combined.bin" | sha256sum -c
        install -Dm644 bootrom-combined.bin "$out/share/bootrom.bin"
        install -Dm644 LICENSE.TXT "$out/share/licenses/bootrom.txt"
        cp ${picoem}/{LICENSE-*,NOTICE} "$out/share/licenses/"
      '';
    };
  device = mkDevice [ ];
  guest = import ./compat-guest.nix {
    inherit
      pkgs
      nixpkgs
      ccidOverlay
      ;
  };
  # Changing the USB fixtures should leave the firmware build intact.
  testFirmware =
    drv:
    drv.overrideAttrs {
      src = lib.fileset.toSource {
        root = ../.;
        fileset = lib.fileset.unions [
          ../.cargo
          ../Cargo.toml
          ../Cargo.lock
          ../crates
          ../firmware
          ../scripts/build
          ../cfbk-wipe
          ../scripts/build.sh
          ../third_party
        ];
      };
    };
  elf = testFirmware firmware.packages.firmware;
  fw = builtins.fromTOML (builtins.readFile ../firmware/Cargo.toml);
  supported = builtins.attrNames (builtins.intersectAttrs fw.features emu.features);
  build =
    {
      backend,
      board,
      features,
    }:
    assert lib.all (f: lib.elem f supported) features;
    if backend == "native" then
      mkDevice features
    else
      testFirmware (
        firmware.lib.mkFirmware (
          {
            name = "test-firmware";
            features = lib.concatStringsSep "," (features ++ lib.optional (board != "default") "display");
          }
          // lib.optionalAttrs (board != "default") (firmware.lib.displayBoard (lib.hasSuffix "-v2" board))
        )
      );
  arch = pkgs.stdenv.hostPlatform.qemuArch;
  source = builtins.unsafeDiscardStringContext (
    builtins.hashString "sha256" (toString device.drvPath + toString elf.drvPath)
  );
  resources = pkgs.writeText "cfb-key-test-vm.json" (
    builtins.toJSON {
      inherit arch guest;
      image = "${elf}/firmware.elf";
      displayImage = "${testFirmware firmware.packages.firmware-display}/firmware-display.elf";
      rom = "${device}/share/bootrom.bin";
      nc = "${pkgs.netcat}/bin/nc";
      qemu = "${pkgs.qemu_kvm}/bin/qemu-system-${arch}";
    }
  );
  launcher = {
    inherit version;
    meta.mainProgram = "cfbk-emu";
  };
  emulator = pkgs.runCommand "cfbk-emu" launcher (
    ''
      mkdir -p "$out/bin"
      ln -s ${device}/bin/cfbk-emu "$out/bin/cfbk-emu"
    ''
    + (
      if darwin then
        ''
          app="$out/Applications/cfb-Key Emulator.app/Contents"
          mkdir -p "$app/MacOS"
          ln -s "${device}/bin/cfbk-emu" "$app/MacOS/cfbk-emu"
          cat > "$app/Info.plist" <<'EOF'
          <?xml version="1.0" encoding="UTF-8"?>
          <plist version="1.0"><dict>
            <key>CFBundleExecutable</key><string>cfbk-emu</string>
            <key>CFBundleName</key><string>cfb-Key Emulator</string>
            <key>CFBundleIdentifier</key><string>org.cfb-key.emulator</string>
            <key>CFBundleShortVersionString</key><string>${version}</string>
            <key>CFBundlePackageType</key><string>APPL</string>
            <key>NSHighResolutionCapable</key><true/>
          </dict></plist>
          EOF
        ''
      else
        ''
          mkdir -p "$out/share/applications"
          install -Dm644 ${../tools/emu/packaging/cfbk-emu.svg} "$out/share/icons/hicolor/scalable/apps/cfbk-emu.svg"
          install -Dm644 ${../tools/emu/packaging/cfbk-emu.bash} "$out/share/bash-completion/completions/cfbk-emu"
          substitute ${../tools/emu/packaging/cfbk-emu.desktop} "$out/share/applications/cfbk-emu.desktop" \
            --replace-fail 'Exec=cfbk-emu' 'Exec=${device}/bin/cfbk-emu'
        ''
    )
  );

in
{
  inherit
    device
    emulator
    resources
    guest
    build
    source
    ;
  imageElf = elf;
}
