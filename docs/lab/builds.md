<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Select a board and firmware build

The default configuration uses the standard board and no extra Cargo
features. Input control changes who answers a button request. Use the
same binary to compare automatic and manual presence.

## Choose features

Use the [PIN profile](profiles.md#start-with-a-pin) and a Linux Nix launcher.
Build the variant once and check that both emulators can use it offline.

```sh
rs-key-lab --backend both --features strong-pin build
rs-key-lab --offline --backend both --features strong-pin \
  --profile pin.toml --secrets ~/.lab/secrets.toml \
  exec -- python3 -c "$(cat pin_status.py)"
```

For a [local checkout](checkout.md#linux), export `RSK_LAB_SOURCE` before building.
An installed launcher uses its pinned revision. `build` reads no secret
values. `--offline` requires bundled or cached artifacts. `--cache DIR`
chooses the build cache. Use `version` with the same options to check hashes
and resolved features.

To keep build settings in the profile, add a `[build]` section with
`features = ["strong-pin", "strict-up"]`. Choose either this field or
`--features`. With a supplied `--image` or `--emulator`, leave the feature
list empty. Lab cannot attest the flags of an external binary.

On macOS the Nix wrapper invokes the separate builder for custom builds.
For local images set `RSK_LAB_IMAGE` and `RSK_LAB_BUILDER_IMAGE` to matching
tags. The builder needs access to its dependencies. The runtime has no
Docker socket or build toolchain. With Docker directly, use a dedicated
cache that the runtime user can read.

```sh
mkdir -p cache
docker run --rm -v "$PWD/cache:/cache" \
  ghcr.io/themaxmur/rs-key-lab-builder:develop \
  --cache /cache --features strong-pin

docker run --rm --network none -v "$PWD/cache:/cache:ro" \
  ghcr.io/themaxmur/rs-key-lab:develop \
  --cache /cache --offline --features strong-pin version
```

Pin both images to the same `sha-<commit>` for repeatable CI.

## Inspect the actual build

```sh
rs-key-lab --backend both version
rs-key-lab --backend both --features strong-pin version
```

Check the `builds` entry for each backend. `features` is the requested
set, `enabled` records implied supported features and, for the display
firmware, `display`. `origin` distinguishes bundled, built, cached and
custom binaries. `sha256` identifies the selected file. With an external
binary, `enabled` is null. A matching filename does not establish a match.

The native executable supports button and display profiles. In picoem
the board selects the firmware. The first display variant is bundled.
The second touch controller may require a build. A cache entry includes
the backend, architecture, build source, board and requested features.
Changing one can require another build. `version` also resolves builds,
so use `--offline` to inspect only available artifacts.

## Supply your own binary

When migrating from 2.1, remove `--classic`. Replace the Nix outputs
`rs-key-lab-baseline` and `rs-key-lab-baseline-elf` with
`rs-key-lab-device` and `rs-key-lab-elf`. If your tests expected extra
algorithms, request those Cargo features explicitly. For upgrade tests
pass each build explicitly via `--emulator FILE` (native Linux executable,
event format 2) or `--image FILE` (picoem). Run `version` with the same
options to record hashes. Custom display binaries allow manual panel
input. Automated prompt recognition needs a known build.

With picoem, `--stack --out results` records
`stack.json` and `--panel --out results` selects a display build and
records the 240 by 320 RGB565 frame in `panel.rgb565`. The built-in
display image targets the Waveshare RP2350-Touch-LCD-2.8 with 16 MB
flash. Use a matching display ELF and a separate store. Panel capture
cannot be combined with manual touch. Both diagnostics require
`--backend picoem`, a guest command, one round and `--out DIR`.

For the interactive screen, pair your binary with a matching
[board profile](profile-reference.md). For an example that compares
two binaries, see [firmware upgrades](upgrade.md).
