# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

{
  pkgs,
  toolchain,
  nixpkgs,
  rskPython,
  ccidOverlay,
  sdl2,
  firmware,
}:
let
  inherit (pkgs) lib;
  host = pkgs.stdenv.hostPlatform.rust.rustcTarget;
  emu = builtins.fromTOML (builtins.readFile ../tools/emu/Cargo.toml);
  picoem = pkgs.fetchgit {
    url = emu.dependencies.rp2350-emu.git;
    inherit (emu.dependencies.rp2350-emu) rev;
    hash = "sha256-obIF9JrWv3ggOzO7qqqI/mmrZUuA+RLVZF0CpyvFGWM=";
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
    cargoDeps = pkgs.rustPlatform.importCargoLock {
      lockFile = ../tools/emu/Cargo.lock;
      outputHashes = {
        "embassy-futures-0.1.2" = firmware.embassyHash;
        "rp2350-emu-0.2.6" = picoem.outputHash;
      };
    };
    nativeBuildInputs = [
      pkgs.rustPlatform.cargoSetupHook
      toolchain
      pkgs.pkg-config
      pkgs.removeReferencesTo
    ];
    buildInputs = [
      sdl2
      pkgs.udev
      pkgs.pcsclite
    ];
    # Panic locations must not pull the compiler and its manuals into the image.
    postFixup = ''
      remove-references-to -t ${toolchain} "$out/bin/rsk-emu"
    '';
    disallowedReferences = [ toolchain ];
    buildPhase = ''
      cargo build --frozen --release \
        --target ${host} --features rsk-fido/advertise-pqc,rsk-fido/composite-pqc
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
  guest = import ./lab-guest.nix {
    inherit
      pkgs
      nixpkgs
      rskPython
      ccidOverlay
      ;
  };
  elf = firmware.lib.mkFirmware {
    name = "lab-firmware";
    cargoFlags = [
      "--features"
      "no-touch,advertise-pqc,composite-pqc"
    ];
  };
  arch = pkgs.stdenv.hostPlatform.qemuArch;
  resources = pkgs.writeText "rs-key-lab.json" (
    builtins.toJSON {
      inherit guest arch;
      emu = "${device}/bin/rsk-emu";
      image = "${elf}/lab-firmware.elf";
      rom = "${device}/share/bootrom.bin";
      nc = "${pkgs.netcat}/bin/nc";
      qemu = "${pkgs.qemu_kvm}/bin/qemu-system-${arch}";
    }
  );
  launcher = pkgs.writeShellScriptBin "rs-key-lab" ''
    export RSK_LAB_RESOURCES=${resources}
    exec ${pkgs.python3}/bin/python -B ${../tools/lab}/lab.py "$@"
  '';
in
{
  inherit device guest launcher;
  image = import ./lab-image.nix { inherit pkgs launcher; };
}
