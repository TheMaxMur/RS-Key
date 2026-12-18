# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

{
  pkgs,
  toolchain,
  nixpkgs,
  ccidOverlay,
  sdl2,
  firmware,
}:
let
  inherit (pkgs) lib;
  version = "2.1.0";
  host = pkgs.stdenv.hostPlatform.rust.rustcTarget;
  emu = builtins.fromTOML (builtins.readFile ../tools/emu/Cargo.toml);
  picoem = pkgs.fetchgit {
    url = emu.dependencies.rp2350-emu.git;
    inherit (emu.dependencies.rp2350-emu) rev;
    hash = "sha256-obIF9JrWv3ggOzO7qqqI/mmrZUuA+RLVZF0CpyvFGWM=";
  };
  # The display backend only captures frames. Lab never opens a desktop or audio device.
  headlessSDL = sdl2.override {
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
  device = pkgs.stdenv.mkDerivation {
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
    # Keep the pinned source intact and add one bus method in the Lab build.
    cargoDeps = pkgs.runCommand "cargo-vendor-dir" { } ''
      mkdir "$out"
      cp -r ${vendor}/.cargo "$out/"
      for dep in ${vendor}/*; do
        case "$dep" in
          */rp2350-emu-*)
            cp -RL "$dep" "$out/"
            bus="$out/$(basename "$dep")/src/bus/mod.rs"
            chmod u+w "$bus"
            cat ${./lab-timers.rs} >> "$bus"
            ;;
          *) ln -s "$dep" "$out/" ;;
        esac
      done
      test -n "$bus"
    '';
    nativeBuildInputs = [
      pkgs.rustPlatform.cargoSetupHook
      toolchain
      pkgs.pkg-config
      pkgs.patchelf
      pkgs.removeReferencesTo
    ];
    buildInputs = [
      headlessSDL
      pkgs.udev
      pkgs.pcsclite
    ];
    # Panic locations must not pull the compiler and its manuals into the image.
    postFixup = ''
      patchelf --set-rpath "${
        lib.makeLibraryPath [
          headlessSDL
          pkgs.stdenv.cc.cc.lib
          pkgs.stdenv.cc.libc
        ]
      }" "$out/bin/rsk-emu"
      remove-references-to -t ${toolchain} "$out/bin/rsk-emu"
    '';
    disallowedReferences = [ toolchain ];
    buildPhase = ''
      cargo rustc --frozen --release \
        --target ${host} --features rsk-fido/advertise-pqc,rsk-fido/composite-pqc -- --cfg lab_wall_clock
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
  classic = device.overrideAttrs {
    pname = "rs-key-lab-classic";
    buildPhase = "cargo rustc --frozen --release --target ${host} -- --cfg lab_wall_clock";
  };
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
  elf = firmware.lib.mkFirmware {
    name = "lab-firmware";
    cargoFlags = [
      "--features"
      "no-touch,advertise-pqc,composite-pqc"
    ];
  };
  manual = firmware.lib.mkFirmware {
    name = "lab-manual";
    features = "advertise-pqc,composite-pqc";
  };
  arch = pkgs.stdenv.hostPlatform.qemuArch;
  resources = pkgs.writeText "rs-key-lab.json" (
    builtins.toJSON {
      inherit guest arch;
      manifest = {
        inherit arch version;
        api = 1;
        emulator = emu.package.version;
        firmware = elf.version;
        picoem = emu.dependencies.rp2350-emu.rev;
        qemu = pkgs.qemu_kvm.version;
      };
      touchImage = "${labFirmware manual}/lab-manual.elf";
      emu = "${device}/bin/rsk-emu";
      image = "${labFirmware elf}/lab-firmware.elf";
      classicEmu = "${classic}/bin/rsk-emu";
      classicImage = "${labFirmware firmware.packages.firmware-no-touch}/firmware-no-touch.elf";
      displayImage = "${labFirmware firmware.packages.firmware-display}/firmware-display.elf";
      rom = "${device}/share/bootrom.bin";
      pcsclite = "${lib.getLib pkgs.pcsclite}/lib/libpcsclite.so.1";
      nc = "${pkgs.netcat}/bin/nc";
      qemu = "${pkgs.qemu_kvm}/bin/qemu-system-${arch}";
    }
  );
  runtime = import ./lab-runtime.nix { inherit lib; };
  launcher = pkgs.writeShellScriptBin "rs-key-lab" ''
    export RSK_LAB_RESOURCES=${resources}
    exec ${pkgs.python3}/bin/python -B ${runtime}/lab.py "$@"
  '';
in
{
  inherit device guest launcher classic;
  imageElf = labFirmware elf;
  baselineElf = labFirmware firmware.packages.firmware-no-touch;
  image = import ./lab-image.nix { inherit pkgs launcher version; };
}
