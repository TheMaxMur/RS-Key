# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors
#
# `nix build` of the firmware image(s). Hand it pkgs + the cross target + the
# fenix toolchain (which carries the thumbv8m rust-std); it returns the package
# set and the `mkFirmware` builder. The output is an UNSIGNED firmware.uf2 —
# seal it with your secure-boot key separately (docs/production.md); the signing
# key never enters the build sandbox.
{
  pkgs,
  target,
  toolchain,
}:
let
  inherit (pkgs) lib;

  # Git deps (Cargo.lock) are vendored; these are their checkout hashes.
  # One per crate, but every embassy crate shares one git rev → one hash.
  embassyHash = "sha256-FhbDmObz+lZ3baMs0wDqm4an5XOPOYFqVBytCy4yeTc=";
  rpPacHash = "sha256-7WOfWaR5tofEveaM4NRFTFsX4GM2vja9YB0d+V1Mhng=";
  firmwareOutputHashes =
    (lib.genAttrs [
      "embassy-embedded-hal-0.6.0"
      "embassy-executor-0.10.0"
      "embassy-executor-macros-0.8.0"
      "embassy-executor-timer-queue-0.1.0"
      "embassy-futures-0.1.2"
      "embassy-hal-internal-0.5.0"
      "embassy-net-driver-0.2.0"
      "embassy-net-driver-channel-0.4.0"
      "embassy-rp-0.10.0"
      "embassy-sync-0.8.0"
      "embassy-time-0.5.1"
      "embassy-time-driver-0.2.2"
      "embassy-time-queue-utils-0.3.2"
      "embassy-usb-0.6.0"
      "embassy-usb-driver-0.2.2"
    ] (_: embassyHash))
    // {
      "rp-pac-7.0.0" = rpPacHash;
    };

  # Compile-time knobs (docs/build.md) are declarative Nix args on `mkFirmware`
  # — pure, no ambient env (see `firmware-pico` below and the exposed
  # `lib.${system}.mkFirmware`). As a convenience each arg also falls back to
  # the like-named env var, so `VIDPID=Pico nix build --impure .#firmware` works
  # too — but an explicit Nix arg always wins and needs no `--impure`.
  envOr =
    k: default:
    let
      v = builtins.getEnv k;
    in
    if v == "" then default else v;

  # Only documented firmware knobs enter the derivation; toolchain and secret
  # signing-key environment variables are deliberately not forwarded.
  firmwareKnobs = [
    "BOARD"
    "VIDPID"
    "USB_VID"
    "USB_PID"
    "USB_MANUFACTURER"
    "USB_PRODUCT"
    "FW_VERSION"
    "XOSC_DELAY_MULT"
    "FLASH_SIZE"
    "KVMAIN"
    "LED_PIN"
    "LED_KIND"
    "LED_ORDER"
    "LED_POWER_PIN"
    "MAX_LEDS"
    "USR_LED_PIN"
    "USR_LED_ACTIVE_HIGH"
    "PRESENCE_PIN"
    "PRESENCE_ACTIVE_HIGH"
    "WAKE_PIN"
    "WAKE_ACTIVE_HIGH"
    "FAKE_MKEK"
    "FAKE_DEVK"
    "DISPLAY_TP_CHIP"
    "PK_DISPLAY_SPI_FREQ_HZ"
    "PK_DISPLAY_CS"
    "PK_DISPLAY_DC"
    "PK_DISPLAY_RST"
    "PK_DISPLAY_BL_PIN"
    "PK_DISPLAY_BL_PWM_SLICE"
    "PK_DISPLAY_BL_PWM_CHANNEL"
    "PK_DISPLAY_TP_RST"
    "PK_DISPLAY_I2C_FREQ_HZ"
    "PK_DISPLAY_INVERT_COLORS"
    "PK_DISPLAY_COLOR_ORDER"
  ];

  # Whole workspace minus build/VCS dirs (Cargo.lock + every crate source).
  firmwareSrc = lib.cleanSourceWith {
    src = ../.;
    filter =
      path: type:
      let
        b = baseNameOf path;
      in
      !(type == "directory" && (b == "target" || b == "result" || b == ".git"));
  };

  # Vendored crates.io + git deps, resolved once (shared with nix/checks.nix).
  cargoDeps = pkgs.rustPlatform.importCargoLock {
    lockFile = ../Cargo.lock;
    outputHashes = firmwareOutputHashes;
  };

  # name → a derivation producing <name>.elf + <name>.uf2.
  # Plain mkDerivation (not buildRustPackage): its build hook force-passes the
  # host `--target`, which mis-compiles cortex-m for the bare-metal target. We
  # drive cargo ourselves with `--target ${target}`, vendoring via
  # cargoSetupHook + importCargoLock. The repo .cargo/config.toml supplies the
  # link args (link.x / cortex-m33).
  mkFirmware =
    {
      name,
      cargoFlags ? [ ],
      features ? envOr "FEATURES" "",
      env ? { },
      board ? null,
      vidpid ? null, # VIDPID preset (Yubikey5, Pico, Nitro3, …)
      usbVid ? null, # 0xHHHH raw VID override
      usbPid ? null, # 0xHHHH raw PID override
      fwVersion ? null, # X.Y.Z reported everywhere
      xoscDelayMult ? null, # 1..1024 crystal settle
      flashSize ? null, # bytes / 0xHEX / <n>K|M (default 4M)
      kvmain ? null, # KV main-partition size (default 1408K; shrink for 2 MB boards)
      ledPin ? null, # WS2812 data GPIO 0..=29 (default 16)
      ledKind ? null, # ws2812 | gpio | pimoroni | rgb_gpio | none (default ws2812)
      presencePin ? null, # BOOTSEL or GPIO 0..=29
      fakeMkek ? null, # 64 hex — TEST builds only
      fakeDevk ? null, # 64 hex — TEST builds only
      tpChip ? null, # cst328 (V1) | cst3530 (V2)
    }:
    let
      # Non-null knobs become build-time env vars build.rs reads; each is part
      # of the derivation, so changing one rebuilds (just that crate).
      explicitKnobs = lib.filterAttrs (_: v: v != null) {
        BOARD = board;
        VIDPID = vidpid;
        USB_VID = usbVid;
        USB_PID = usbPid;
        FW_VERSION = fwVersion;
        XOSC_DELAY_MULT = if xoscDelayMult == null then null else toString xoscDelayMult;
        FLASH_SIZE = if flashSize == null then null else toString flashSize;
        KVMAIN = if kvmain == null then null else toString kvmain;
        LED_PIN = if ledPin == null then null else toString ledPin;
        LED_KIND = ledKind;
        PRESENCE_PIN = if presencePin == null then null else toString presencePin;
        FAKE_MKEK = fakeMkek;
        FAKE_DEVK = fakeDevk;
        DISPLAY_TP_CHIP = tpChip;
      };
      knobEnv = lib.mapAttrs (_: toString) (
        (lib.filterAttrs (_: v: v != null) (lib.genAttrs firmwareKnobs (k: envOr k null)))
        // env
        // explicitKnobs
      );
      buildFlags =
        cargoFlags
        ++ lib.optionals (features != "") [
          "--features"
          features
        ];
      imageVersion = knobEnv.FW_VERSION or null;
    in
    assert lib.assertMsg (lib.all (k: lib.elem k firmwareKnobs) (
      builtins.attrNames env
    )) "mkFirmware.env contains an unsupported firmware knob";
    pkgs.stdenv.mkDerivation (
      {
        pname = name;
        # Follow the `fwVersion` knob rather than restating the default: a build
        # with `fwVersion = "2.0.0"` used to still call itself 5.7.4, which reads
        # as a pinned version and sent someone looking for it in the flake (#66).
        # The fallback is READ from the crate that owns the default, not typed
        # here — typed, it is a second copy of it, and it stayed at 5.7.4 through
        # the whole 5.8.0 bump while every image built from it reported 5.8.0.
        version =
          if imageVersion == null then
            builtins.head (
              builtins.match ''.*unwrap_or_else\(\|_\| "([0-9.]+)"\.into\(\)\).*'' (
                builtins.readFile ../crates/rsk-sdk/build.rs
              )
            )
          else
            imageVersion;
        src = firmwareSrc;
        inherit cargoDeps;
        nativeBuildInputs = [
          pkgs.rustPlatform.cargoSetupHook
          toolchain
          pkgs.gcc-arm-embedded # Secure TrustZone gateway and ARM image tools
          pkgs.picotool # ELF -> UF2
          pkgs.flip-link # .cargo/config.toml's linker (stack guard)
        ];
        buildPhase = ''
          runHook preBuild
          # flip-link shells out to `rust-lld`, which sits in the rustc sysroot
          # rather than on PATH.
          export PATH="${toolchain}/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin:$PATH"
          # Reproducibility: panic-Location strings (and DWARF in the .elf)
          # embed source paths, and two of them are absolute — the per-build
          # sandbox dir (random suffix: every build would differ) and the
          # toolchain store path (ties the bytes to one toolchain hash). Remap
          # both. CLI --config merges with the repo .cargo/config.toml
          # (rustflags arrays join); RUSTFLAGS env would *override* it and
          # drop the link args. The target key must stay UNQUOTED so it lands
          # on the same nested TOML key the repo config uses — a quoted
          # "thumbv8m.main-none-eabihf" is a different key and merges nothing.
          export CARGO_NET_OFFLINE=true
          export RSK_TZ_OUT="$PWD/target/trustzone"
          remap_config="target.${target}.rustflags=[\"--remap-path-prefix=$NIX_BUILD_TOP=/build\",\"--remap-path-prefix=${toolchain}=/toolchain\"]"
          bash scripts/build.sh --config "$remap_config" ${lib.escapeShellArgs buildFlags}
          runHook postBuild
        '';
        installPhase = ''
          runHook preInstall
          mkdir -p "$out"
          # The partition table is part of the shipped image, so it lands before
          # either artifact is published: the .elf and the UF2 are both things
          # people flash, and `picotool seal --sign` hashes whichever one it is
          # handed. Signing after this covers the table (a byte flipped in it
          # fails hash *and* signature), which is what turns the fence from
          # friction into something an attacker can not reflash around.
          cp "target/trustzone/combined.elf" "$out/${name}.elf"
          picotool uf2 convert "$out/${name}.elf" -t elf "$out/${name}.uf2"
          runHook postInstall
        '';
        doCheck = false;
        meta = {
          description = "RS-Key RP2350 firmware (${name}, unsigned UF2)";
          license = lib.licenses.agpl3Only;
        };
      }
      // knobEnv
    );
in
{
  # Reused by nix/checks.nix (host cargo tests share the src + vendored deps).
  inherit firmwareSrc cargoDeps;

  # `nix build` → default touch image; `.#firmware-no-touch` etc. mirror the CI
  # flavor matrix. All UNSIGNED — `picotool seal --sign` after.
  packages = {
    default = mkFirmware { name = "firmware"; };
    firmware = mkFirmware { name = "firmware"; };
    firmware-no-touch = mkFirmware {
      name = "firmware-no-touch";
      cargoFlags = [
        "--features"
        "no-touch"
      ];
    };
    firmware-fips = mkFirmware {
      name = "firmware-fips";
      cargoFlags = [
        "--features"
        "fips-profile"
      ];
    };
    firmware-pqc = mkFirmware {
      name = "firmware-pqc";
      cargoFlags = [
        "--features"
        "advertise-pqc"
      ];
    };
    # The remaining feature combinations, so all 8 release flavors
    # (no-touch x advertise-pqc x fips-profile) build reproducibly via nix —
    # the same matrix the CI `flavors` job covers.
    firmware-fips-pqc = mkFirmware {
      name = "firmware-fips-pqc";
      cargoFlags = [
        "--features"
        "fips-profile,advertise-pqc"
      ];
    };
    firmware-no-touch-pqc = mkFirmware {
      name = "firmware-no-touch-pqc";
      cargoFlags = [
        "--features"
        "no-touch,advertise-pqc"
      ];
    };
    firmware-no-touch-fips = mkFirmware {
      name = "firmware-no-touch-fips";
      cargoFlags = [
        "--features"
        "no-touch,fips-profile"
      ];
    };
    firmware-no-touch-fips-pqc = mkFirmware {
      name = "firmware-no-touch-fips-pqc";
      cargoFlags = [
        "--features"
        "no-touch,fips-profile,advertise-pqc"
      ];
    };
    # The `strong-pin` PIN-hardening policy as its own shipped pair (with/without
    # advertise-pqc), mirroring fips/fips-pqc. `fips-profile` already bundles this
    # same policy, so there is deliberately no strong-pin×fips flavor.
    firmware-strong-pin = mkFirmware {
      name = "firmware-strong-pin";
      cargoFlags = [
        "--features"
        "strong-pin"
      ];
    };
    firmware-strong-pin-pqc = mkFirmware {
      name = "firmware-strong-pin-pqc";
      cargoFlags = [
        "--features"
        "strong-pin,advertise-pqc"
      ];
    };
    # Behavior-preference flavors, shipped standalone (each with a pqc pair), NOT
    # crossed with the policy cube. `always-uv` bakes CTAP 2.1 alwaysUv on by
    # default (spec-conformant hardening). `strict-up` requires a touch on EVERY
    # assertion — deliberately NOT spec-conformant for the silent up:false
    # pre-flight (a WebAuthn allowList login asks for two touches); ship-with-caveat.
    firmware-always-uv = mkFirmware {
      name = "firmware-always-uv";
      cargoFlags = [
        "--features"
        "always-uv"
      ];
    };
    firmware-always-uv-pqc = mkFirmware {
      name = "firmware-always-uv-pqc";
      cargoFlags = [
        "--features"
        "always-uv,advertise-pqc"
      ];
    };
    firmware-strict-up = mkFirmware {
      name = "firmware-strict-up";
      cargoFlags = [
        "--features"
        "strict-up"
      ];
    };
    firmware-strict-up-pqc = mkFirmware {
      name = "firmware-strict-up-pqc";
      cargoFlags = [
        "--features"
        "strict-up,advertise-pqc"
      ];
    };
    # Worked example of a declarative identity preset — copy this and tweak the
    # knobs for your own pinned config (vidpid / fwVersion / usbVid …).
    firmware-pico = mkFirmware {
      name = "firmware-pico";
      vidpid = "Pico";
    };
    # Trusted-display flavor for the Waveshare RP2350-Touch-LCD-2.8: 16 MB flash,
    # and the ST7789 panel is the status indicator instead of an addressable LED
    # (LED_KIND=none), which also frees GPIO16 for the backlight. Experimental;
    # the panel is HW-verified (Phase 1), so it now ships in the signed release.
    firmware-display = mkFirmware {
      name = "firmware-display";
      flashSize = "16M";
      ledKind = "none";
      cargoFlags = [
        "--features"
        "display"
      ];
    };
    # The same trusted-display build for the **V2 revision** of that board, whose
    # touch controller is a CST3530 rather than the V1's CST328. Only the touch
    # driver changes: with the wrong one the panel draws and nothing responds, so
    # the two can not share an image.
    firmware-display-v2 = mkFirmware {
      name = "firmware-display-v2";
      flashSize = "16M";
      ledKind = "none";
      tpChip = "cst3530";
      cargoFlags = [
        "--features"
        "display"
      ];
    };
    # Touchless screen + button flavor for the Waveshare RP2350-GEEK: a 1.14"
    # partial-glass ST7789 panel lit as a plain GPIO (no brightness menu), and
    # the BOOTSEL button is the presence source. 16 MB flash, LED_KIND=none. An
    # adapted board with no published image is usable only by people who build
    # it themselves, so it ships like the touch display.
    firmware-display-keys = mkFirmware {
      name = "firmware-display-keys";
      board = "waveshare-geek";
      flashSize = "16M";
      ledKind = "none";
      cargoFlags = [
        "--features"
        "display-keys"
      ];
    };
    # Security-posture variants of the touchless board, standalone like the
    # default board's strong-pin / always-uv flavors.
    firmware-display-keys-strong-pin = mkFirmware {
      name = "firmware-display-keys-strong-pin";
      board = "waveshare-geek";
      flashSize = "16M";
      ledKind = "none";
      cargoFlags = [
        "--features"
        "display-keys,strong-pin"
      ];
    };
    firmware-display-keys-always-uv = mkFirmware {
      name = "firmware-display-keys-always-uv";
      board = "waveshare-geek";
      flashSize = "16M";
      ledKind = "none";
      cargoFlags = [
        "--features"
        "display-keys,always-uv"
      ];
    };
    # Default (feature-less, RS-Key identity) images for boards whose physical
    # flash is not the 4 MB default — the geometry siblings of `firmware`. The
    # FLASH_SIZE must match the chip (it is the embassy Flash const generic). A
    # 2 MB board needs a shrunk KVMAIN so ≥1 MiB is left for code (build.rs
    # assert_layout_fits); 16 MB keeps the default KVMAIN and only enlarges the
    # (unused) code region. The KV store does not grow with flash by design.
    firmware-2mb = mkFirmware {
      name = "firmware-2mb";
      flashSize = "2M";
      kvmain = "896K";
    };
    firmware-16mb = mkFirmware {
      name = "firmware-16mb";
      flashSize = "16M";
    };
    firmware-romu = mkFirmware {
      name = "firmware-romu";
      board = "romu";
    };
    # The strict admin-write posture as its own shipped flavor. The default
    # `firmware` is now the permissive, full-ykman-compatible admin surface;
    # `firmware-strict-config` restores the historical presence/PIN-gated config
    # writes and refuses the ungated transport writes (docs/threat-model.md).
    firmware-strict-config = mkFirmware {
      name = "firmware-strict-config";
      cargoFlags = [
        "--features"
        "strict-config"
      ];
    };
  };

  # The firmware builder itself, for arbitrary one-off declarative combos
  # without committing a package:
  #   nix build --impure --expr '(builtins.getFlake (toString ./.)).lib.${builtins.currentSystem}.mkFirmware { name = "fw"; vidpid = "Nitro3"; fwVersion = "2.0.0"; }'
  lib = { inherit mkFirmware; };
}
