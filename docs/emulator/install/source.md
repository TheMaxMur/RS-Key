<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Build the application

Build `tools/emu` for the machine that runs the desktop and CLI. The
root Cargo target is the microcontroller. Use current stable Rust and
run from the checkout root. Linux needs a C toolchain, pkg-config, udev
and PC/SC development headers. macOS needs Xcode Command Line Tools.

```sh
host=$(rustc --print host-tuple)
cargo build --release --locked --manifest-path tools/emu/Cargo.toml --target "$host"
export PATH="$PWD/tools/emu/target/$host/release:$PATH"
rsk-emu doctor
```

On Windows use Developer PowerShell with MSVC build tools and Rust.

```powershell
cargo build --release --locked --manifest-path tools/emu/Cargo.toml --target x86_64-pc-windows-msvc
$env:Path = "$PWD\tools\emu\target\x86_64-pc-windows-msvc\release;$env:Path"
rsk-emu doctor
```

## Include Picoem

A plain build runs Native. For a self-contained firmware backend set
these environment variables to absolute filenames **before** invoking
Cargo. Use the same source revision for both boards.

| Input | Contents | Check in doctor |
| --- | --- | --- |
| `RSK_EMU_ELF` | [Combined TrustZone ELF](../../build.md) for the button | `picoem` |
| `RSK_EMU_DISPLAY_ELF` | Combined ELF for the touchscreen | `display_image` |
| `RSK_EMU_ROM` | `roms/rp2350/bootrom-combined.bin` from the Picoem pin in `tools/emu/Cargo.toml` | `bootrom` |

For a manual button build, put the firmware in a dedicated output
directory. Run these commands in the repository's Nix development
shell before the Cargo build above.

```sh
export RSK_TZ_OUT="$PWD/target/emu-button"
bash scripts/build.sh
export RSK_EMU_ELF="$RSK_TZ_OUT/combined.elf"
```

Set the display and ROM paths separately. The full project check ends
with a `no-touch` firmware build. Reusing that ELF can remove
the very gesture your test waits for. [Check input behavior](../backends.md#check-a-button-build-before-testing-refusal)
on a disposable account before saving a baseline.

On Linux and macOS, `nix build .#rsk-emu` assembles the resources.
Run `./result/bin/rsk-emu doctor`. Keep the Nix store closure with a
Nix installation. For a portable Linux archive run
`bash tools/emu/scripts/package_linux.sh` on Linux with those inputs,
binutils and the development dependencies. The script checks linkage
and emits a checksum. Build against the oldest glibc you intend to use.

## Test away from the checkout

Copy the archive to a clean directory, extract it, put the executable
on PATH and switch to another directory. Check each packaged backend.

```sh
rsk-emu --version
rsk-emu start --backend native --export-only --name probe
rsk-emu stop probe
rsk-emu start --backend picoem --export-only --name probe
rsk-emu stop probe
```

An unavailable image and a missing USB importer have separate remedies.
Check [device build inputs](../builds.md) for the first and your
[host installation](../overview.md#start-here) for the second.
