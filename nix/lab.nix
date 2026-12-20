# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

{
  pkgs,
  toolchain,
  nixpkgs,
  ccidOverlay,
  sdl2,
  revision ? null,
  sourceRoot,
  firmware,
}:
let
  inherit (pkgs) lib;
  darwin = pkgs.stdenv.hostPlatform.isDarwin;
  version = "3.0.0-rc.2";
  host = pkgs.stdenv.hostPlatform.rust.rustcTarget;
  emu = builtins.fromTOML (builtins.readFile ../tools/emu/Cargo.toml);
  picoem = pkgs.fetchgit {
    url = emu.dependencies.rp2350-emu.git;
    inherit (emu.dependencies.rp2350-emu) rev;
    hash = "sha256-b1MLsdzS0CsbFt1IKJvA7k0QewKu6s61+p0YYzspWlY=";
  };
  # The display backend only captures frames. Lab never opens a desktop or audio device.
  headlessSDL = if darwin then sdl2 else sdl2.override {
    openglSupport = false;
    alsaSupport = false;
    x11Support = false;
    waylandSupport = false;
    dbusSupport = false;
    udevSupport = false;
    libdecorSupport = false;
    pipewireSupport = false;
    pulseaudioSupport = false;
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
      pname = "rs-key-lab-device";
      version = emu.package.version;
      src = lib.fileset.toSource {
        root = ../.;
        fileset = lib.fileset.unions [
          ../Cargo.toml
          ../Cargo.lock
          ../crates
          ../tools/emu
          ../third_party
          ../firmware/src/main.rs
        ];
      };
      sourceRoot = "source/tools/emu";
      cargoDeps = vendor;
      nativeBuildInputs = [
        pkgs.rustPlatform.cargoSetupHook
        toolchain
        pkgs.pkg-config
        pkgs.removeReferencesTo
      ] ++ lib.optional (!darwin) pkgs.patchelf;
      buildInputs = [ headlessSDL ] ++ lib.optionals (!darwin) [
        pkgs.udev
        pkgs.pcsclite
      ];
      # Panic locations must not pull the compiler and its manuals into the image.
      postFixup = lib.optionalString (!darwin) ''
        patchelf --set-rpath "${
          lib.makeLibraryPath [
            headlessSDL
            pkgs.stdenv.cc.cc.lib
            pkgs.stdenv.cc.libc
          ]
        }" "$out/bin/rsk-emu"
        remove-references-to -t ${toolchain} "$out/bin/rsk-emu"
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
        install -Dm755 target/${host}/release/rsk-emu $out/bin/rsk-emu
        cd ${picoem}/roms/rp2350
        echo "$(cat bootrom-combined.bin.sha256)  bootrom-combined.bin" | sha256sum -c
        install -Dm644 bootrom-combined.bin "$out/share/bootrom.bin"
        install -Dm644 LICENSE.TXT "$out/share/licenses/bootrom.txt"
        cp ${picoem}/{LICENSE-*,NOTICE} "$out/share/licenses/"
      '';
    };
  device = mkDevice [ ];
  guest = import ./lab-guest.nix {
    inherit
      pkgs
      nixpkgs
      ccidOverlay
      ;
  };
  # A change in the consumer's tests must not rebuild Lab's firmware.
  labFirmware =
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
          ../rsk-wipe
          ../scripts/build.sh
          ../third_party
        ];
      };
    };
  elf = labFirmware firmware.packages.firmware;
  fw = builtins.fromTOML (builtins.readFile ../firmware/Cargo.toml);
  fido = builtins.fromTOML (builtins.readFile ../crates/rsk-fido/Cargo.toml);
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
      labFirmware (
        firmware.lib.mkFirmware (
          {
            name = "lab-firmware";
            features = lib.concatStringsSep "," (features ++ lib.optional (board != "default") "display");
          }
          // lib.optionalAttrs (board != "default") (firmware.lib.displayBoard (lib.hasSuffix "-v2" board))
        )
      );
  arch = pkgs.stdenv.hostPlatform.qemuArch;
  source = builtins.unsafeDiscardStringContext (
    builtins.hashString "sha256" (toString device.drvPath + toString elf.drvPath)
  );
  makeResources = local: pkgs.writeText "rs-key-lab.json" (
    builtins.toJSON ({
      inherit arch;
      host_only = local || darwin;
      manifest = {
        inherit arch version;
        api = 1;
        emulator = emu.package.version;
        firmware = elf.version;
        picoem = emu.dependencies.rp2350-emu.rev;
        qemu = if darwin || local then null else pkgs.qemu_kvm.version;
      };
      inherit supported;
      graph = lib.genAttrs supported (name: fw.features.${name} ++ (fido.features.${name} or [ ]));
      inherit source revision;
      emu = "${device}/bin/rsk-emu";
      image = "${elf}/firmware.elf";
      displayImage = "${labFirmware firmware.packages.firmware-display}/firmware-display.elf";
      rom = "${device}/share/bootrom.bin";
    } // (if darwin then {
      pcsclite = "/System/Library/Frameworks/PCSC.framework/PCSC";
    } else if local then {
      pcsclite = "${lib.getLib pkgs.pcsclite}/lib/libpcsclite.so.1";
    } else {
      inherit guest;
      pcsclite = "${lib.getLib pkgs.pcsclite}/lib/libpcsclite.so.1";
      nc = "${pkgs.netcat}/bin/nc";
      qemu = "${pkgs.qemu_kvm}/bin/qemu-system-${arch}";
    }))
  );
  resources = makeResources false;
  hostResources = makeResources true;
  hostPython = pkgs.python3.withPackages (ps: [ ps.fido2 ]);
  hostLauncher = pkgs.writeShellScriptBin "rs-key-lab" ''
    export RSK_LAB_FONT=${../third_party/ibm-plex/font_data.rs}
    export RSK_LAB_RESOURCES=${hostResources}
    exec ${hostPython}/bin/python -B ${runtime}/lab.py "$@"
  '';
  emulatorCommand = ui: pkgs.writeShellScriptBin "rsk-emu" ''
    export RSK_LAB_FONT=${../third_party/ibm-plex/font_data.rs}
    export RSK_LAB_RESOURCES=${hostResources}
    exec ${if ui then pkgs.python3.withPackages (ps: [ ps.fido2 ps.tkinter ]) else hostPython}/bin/python -B ${emulatorRuntime}/emulator.py "$@"
  '';
  emulator = ui:
    let cli = emulatorCommand ui;
    in if !ui then cli else pkgs.runCommand "rsk-emu" { meta.mainProgram = "rsk-emu"; } (
      ''
        mkdir -p "$out/bin"
        ln -s ${cli}/bin/rsk-emu "$out/bin/rsk-emu"
      '' + (if darwin then ''
        app="$out/Applications/RS-Key Emulator.app/Contents"
        mkdir -p "$app/MacOS"
        cat > "$app/MacOS/rsk-emu" <<'EOF'
        #!${pkgs.runtimeShell}
        exec ${cli}/bin/rsk-emu gui
        EOF
        chmod +x "$app/MacOS/rsk-emu"
        cat > "$app/Info.plist" <<'EOF'
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
          <key>CFBundleExecutable</key><string>rsk-emu</string>
          <key>CFBundleName</key><string>RS-Key Emulator</string>
          <key>CFBundleIdentifier</key><string>org.rs-key.emulator</string>
          <key>CFBundlePackageType</key><string>APPL</string>
          <key>NSHighResolutionCapable</key><true/>
        </dict></plist>
        EOF
      '' else ''
        mkdir -p "$out/share/applications"
        cat > "$out/share/applications/rsk-emu.desktop" <<'EOF'
        [Desktop Entry]
        Type=Application
        Name=RS-Key Emulator
        Exec=${cli}/bin/rsk-emu gui
        Categories=Development;
        Terminal=false
        EOF
      '')
    );
  emulatorRuntime = lib.fileset.toSource {
    root = ../tools/lab;
    fileset = lib.fileset.unions (
      map (name: ../tools/lab + "/${name}") (
        lib.filter (lib.hasSuffix ".py") (lib.splitString "\n" (builtins.readFile ../tools/lab/emulator.files))
      )
    );
  };
  runtime = import ./lab-runtime.nix { inherit lib; };
  launcher = pkgs.writeShellScriptBin "rs-key-lab" ''
    export RSK_LAB_FONT=${../third_party/ibm-plex/font_data.rs}
    export RSK_LAB_RESOURCES=${resources}
    exec ${pkgs.python3}/bin/python -B ${runtime}/lab.py "$@"
  '';
in
{
  inherit
    device
    emulator
    hostLauncher
    resources
    guest
    launcher
    build
    source
    ;
  builder = import ./lab-builder.nix {
    inherit
      pkgs
      version
      launcher
      sourceRoot
      ;
  };
  imageElf = elf;
  image = import ./lab-image.nix { inherit pkgs launcher version; };
}
