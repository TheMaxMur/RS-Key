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
  version = "1.0.0";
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
      pkgs.patchelf
      pkgs.removeReferencesTo
    ];
    buildInputs = [
      sdl2
      pkgs.udev
      pkgs.pcsclite
    ];
    # Panic locations must not pull the compiler and its manuals into the image.
    postFixup = ''
      patchelf --set-rpath "${
        lib.makeLibraryPath [
          sdl2
          pkgs.stdenv.cc.cc.lib
          pkgs.stdenv.cc.libc
        ]
      }" "$out/bin/rsk-emu"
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
  classic = device.overrideAttrs {
    pname = "rs-key-lab-classic";
    buildPhase = "cargo build --frozen --release --target ${host}";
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
  rfc = pkgs.fetchurl {
    url = "https://www.rfc-editor.org/rfc/rfc10073.txt";
    hash = "sha256-88Gh4kme7GDFSmM0KBszQTByFMQZOCMKZdu3Edr7Q8A=";
  };
  fixtures = pkgs.runCommand "lab-public-fixtures" { } ''
    mkdir "$out"
    cp ${../tests/_device.py} "$out/_device.py"
    cp ${../tests/71_oath.py} "$out/71_oath.py"
    cp ${../tests/72_yubico_otp.py} "$out/72_yubico_otp.py"
    ${pkgs.python3}/bin/python ${../tools/lab/fixtures/rfc10073.py} ${rfc} > "$out/rfc10073.json"
  '';
  arch = pkgs.stdenv.hostPlatform.qemuArch;
  resources = pkgs.writeText "rs-key-lab.json" (
    builtins.toJSON {
      inherit guest arch;
      tests = fixtures;
      manifest = {
        inherit arch version;
        firefox = pkgs.firefox.version;
        opensc = pkgs.opensc.version;
        gnupg = pkgs.gnupg.version;
        openssl = pkgs.openssl.version;
        pythonFido2 = pkgs.python3Packages.fido2.version;
        draft = "draft-ietf-jose-pq-composite-sigs-07";
        firmware = elf.version;
        picoem = emu.dependencies.rp2350-emu.rev;
        qemu = pkgs.qemu_kvm.version;
        features = [
          "no-touch"
          "advertise-pqc"
          "composite-pqc"
        ];
        clients = {
          stable = {
            libfido2 = pkgs.libfido2.version;
            openssh = pkgs.openssh.version;
          };
          preview =
            let
              c = import ./lab-clients.nix { inherit pkgs; };
            in
            {
              libfido2 = c.libfido2.src.rev;
              openssh = c.openssh.src.rev;
            };
        };
      };
      emu = "${device}/bin/rsk-emu";
      image = "${elf}/lab-firmware.elf";
      classicEmu = "${classic}/bin/rsk-emu";
      classicImage = "${firmware.packages.firmware-no-touch}/firmware-no-touch.elf";
      displayImage = "${firmware.packages.firmware-display}/firmware-display.elf";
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
  image = import ./lab-image.nix { inherit pkgs launcher version; };
}
