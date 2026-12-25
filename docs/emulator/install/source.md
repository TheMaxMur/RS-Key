<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Build from source

<a id="build-the-application"></a>Build `cfbk-emu` once for your computer.
The same executable opens the desktop with no arguments and runs CLI
commands from a terminal. A plain Cargo build runs **Native** with
either a button or a touchscreen.

Already have the emulator and want to try a different firmware revision
or Cargo feature? [Build the device from a profile](../builds.md).
`cfbk-emu build` puts the variant in the device cache and leaves the
installed application in place.

## Choose what to include

| What you want to run | What to prepare before the host build |
| --- | --- |
| Native only | [Host tools](#prepare-the-checkout), then [Cargo](#build-with-cargo) |
| Native and Picoem with a button | [Boot ROM](#get-the-matching-boot-rom) and [button ELF](#build-the-board-images) |
| Native and Picoem with both boards | [Boot ROM and both firmware images](#include-picoem) |

[![cfb-Key sources and optional Picoem inputs flow through the host Cargo build into one emulator executable](../../images/emulator/compile.svg)](../../images/emulator/compile.svg)

Native runs the Rust applets on your computer. Picoem boots the firmware
on a simulated RP2350. Both use the same desktop and CLI.
[Compare the two backends](../backends.md) or
[build the full package with Nix](#build-with-nix) on Linux or macOS.

## Prepare the checkout

Install Git and [current stable Rust](https://rust-lang.org/tools/install/).
Choose the tools for the machine that will run the emulator.

| Host | Build tools |
| --- | --- |
| [Linux](linux.md#build-from-source) | C compiler and linker, pkg-config, udev and PC/SC development headers |
| [macOS](macos.md#build-from-source) | Xcode Command Line Tools. Run `xcode-select --install` if needed |
| [Windows x64](windows.md#build-from-source) | Visual Studio **Desktop development with C++**, x64 MSVC tools and Windows SDK. Use Developer PowerShell |

On Debian and Ubuntu, install the host dependencies with this command.

```sh
sudo apt install git build-essential pkg-config libudev-dev libpcsclite-dev
```

If you already have the repository, open its root directory. Otherwise
clone it and select the revision that contains this guide.

```sh
git clone https://github.com/cofob/cfb-Key.git
cd cfb-Key
```

Keep the whole checkout. The emulator uses `scripts/build` and packages
the device sources for later builds. Cargo fetches dependencies on the
first build. You can compile and [test the executable](#test-away-from-the-checkout)
before installing a USB/IP client.

## Build with Cargo

For Picoem, [set the image paths](#include-picoem) first and return here
in the same terminal. For Native alone, start in a fresh terminal without
those variables.

The repository defaults to the RP2350 target. Pass the host target
explicitly so Cargo builds a program your OS can run.

### Linux and macOS

```sh
host=$(rustc --print host-tuple)
cargo build --release --locked --manifest-path tools/emu/Cargo.toml --target "$host"
export PATH="$PWD/tools/emu/target/$host/release:$PATH"
command -v cfbk-emu
cfbk-emu --version
```

### Windows x64

```powershell
cargo build --release --locked --manifest-path tools/emu/Cargo.toml --target x86_64-pc-windows-msvc
$env:Path = "$PWD\tools\emu\target\x86_64-pc-windows-msvc\release;$env:Path"
Get-Command cfbk-emu
cfbk-emu --version
```

Check that the reported path points into the release directory you just
built. If you set `CARGO_TARGET_DIR`, use it in place of `tools/emu/target`.
The PATH change lasts for this terminal session. Continue to
[test the executable](#test-away-from-the-checkout).

## Include Picoem

Cargo reads these absolute paths **at build time**. It copies the
contents into the executable. Changing a path after the build has no
effect until you run Cargo again.

| Variable | File | Field in `cfbk-emu doctor` |
| --- | --- | --- |
| `CFBK_EMU_ROM` | RP2350 boot ROM shared by both boards | `bootrom` |
| `CFBK_EMU_ELF` | Combined button firmware | `picoem` |
| `CFBK_EMU_DISPLAY_ELF` | Combined touchscreen firmware | `display_image` |

### Get the matching boot ROM

Find `rp2350-emu` in `tools/emu/Cargo.toml`. Use the commit in its `rev`
field. The example below uses this checkout's pin. If your revision
lists a different commit, substitute it in the second command.
Run these Git commands in the cfb-Key root on any host.

```sh
git clone --no-checkout https://github.com/TheMaxMur/picoem.git target/picoem
git -C target/picoem checkout --detach 26b2ceecf8ab6b407f02bf36934e00c48b1c45ea
```

Compare the calculated SHA-256 with the value in the sibling
`.sha256` file. Stop if they differ. Keep `LICENSE.TXT` with the ROM
when preparing a package.

**Linux and macOS**

```sh
rom="$PWD/target/picoem/roms/rp2350/bootrom-combined.bin"
shasum -a 256 "$rom"
cat "$rom.sha256"
```

On Linux you can also use `sha256sum "$rom"`.

**Windows PowerShell**

```powershell
$rom = "$PWD\target\picoem\roms\rp2350\bootrom-combined.bin"
Get-FileHash $rom -Algorithm SHA256
Get-Content "$rom.sha256"
```

### Build the board images

Use the same cfb-Key revision for both boards. If you already have the
combined ELFs, put them in the two locations below and skip to
[embedding the files](#embed-the-files).

| Board | Path relative to the checkout |
| --- | --- |
| Button | `target/emu-button/combined.elf` |
| Touchscreen | `target/emu-display/combined.elf` |

On Linux or macOS, use Bash with the Rust target
`thumbv8m.main-none-eabihf`, `flip-link`, `rust-lld`, ARM binutils
(`arm-none-eabi-objcopy` and `arm-none-eabi-nm`) and `picotool`.
The project's optional `nix develop` shell supplies these tools.
If you built Native already, check the firmware tools before compiling.

```sh
cfbk-emu doctor --build --backend picoem --export-only
```

Look for `build true`. With a Native-only executable, `run false` and
`no bundled firmware` are expected here. If you also see a missing tool,
install it and check that its directory is on PATH.

Start with the default [firmware settings](../../build.md). Clear any
custom board or feature overrides from earlier builds. The first command
builds the button image. Skip the second if you only need that board.

```sh
CFBK_TZ_OUT="$PWD/target/emu-button" bash scripts/build.sh
FLASH_SIZE=16M LED_KIND=none CFBK_TZ_OUT="$PWD/target/emu-display" \
  bash scripts/build.sh --features display
```

Each `combined.elf` contains both halves of the TrustZone firmware.
The touchscreen uses 16 MiB of flash and disables the board LED.
For a Windows host build, copy the ARM files into the matching
directories in the Windows checkout. Return to Developer PowerShell
for the next step.

Keep these outputs separate from `target/trustzone/combined.elf`.
The project test suite can leave a `no-touch` image there. Bundling
that file can make a registration succeed before you press the button.
[Check manual presence](../backends.md#check-a-button-build-before-testing-refusal)
before using the key in refusal tests.

### Embed the files

Use the terminal where you checked the ROM. For a button-only Picoem
build, omit the last line. Clear any previous display path with
`unset CFBK_EMU_DISPLAY_ELF` in Bash or
`$env:CFBK_EMU_DISPLAY_ELF = $null` in PowerShell.

**Linux and macOS**

```sh
export CFBK_EMU_ROM="$rom"
export CFBK_EMU_ELF="$PWD/target/emu-button/combined.elf"
export CFBK_EMU_DISPLAY_ELF="$PWD/target/emu-display/combined.elf"
```

**Windows PowerShell**

```powershell
$env:CFBK_EMU_ROM = $rom
$env:CFBK_EMU_ELF = "$PWD\target\emu-button\combined.elf"
$env:CFBK_EMU_DISPLAY_ELF = "$PWD\target\emu-display\combined.elf"
```

Now [build with Cargo](#build-with-cargo). If you only want to boot an
external ELF once and already have a working ROM, use
[`--image`](../builds.md#pin-the-result) instead.

## Build with Nix

On Linux or macOS with flakes enabled, the flake supplies the toolchain,
both firmware images and the matching boot ROM. You can skip the manual
Cargo and firmware steps.

```sh
nix build .#cfbk-emu
export PATH="$PWD/result/bin:$PATH"
cfbk-emu --version
```

The executable in `result/bin` and the [macOS app bundle](macos.md#use-nix)
refer to the Nix store. Keep the build result on that machine.

## Package the executable

**Linux.** For a portable archive, set all three image variables in a
shell with the distribution's Rust toolchain, binutils and the host
dependencies above. Build outside the Nix shell on the oldest glibc
version you intend to support.

```sh
bash tools/emu/scripts/package_linux.sh
```

The script builds for Linux x86-64 or ARM64, checks the executable with
`readelf` and `ldd`, and rejects missing libraries and Nix store paths.
It prints the SHA-256 of the archive. By default the archive lands in
`target/linux-package/` as `cfbk-emu-<host>.tar.gz`. If you set
`CARGO_TARGET_DIR`, look there instead. The archive contains `cfbk-emu`
and `LICENSE`. The target system still needs the
[Linux runtime libraries](linux.md#set-up-usbip).

**macOS.** Use the Cargo release executable for a Mac with the same
architecture. [Install it on PATH](macos.md#build-from-source). Cargo
produces a command-line executable that also opens the desktop.

**Windows x64.** Copy the release `cfbk-emu.exe` to a new folder. With
Python 3 you can stage that folder from the checkout using the helper.

```powershell
$release = "tools\emu\target\x86_64-pc-windows-msvc\release"
python tools\emu\scripts\package_windows.py $release .\cfbk-emu-windows
```

The destination must be new. The helper copies the executable as built.
It does not add firmware or install the USB driver.

## Test away from the checkout

Use a fresh terminal for the test if you already have active keys.
Put the executable you want to check first on PATH. For an archive,
extract it and select the extracted directory. Change to a temporary
directory and give the test its own key library.

**Linux and macOS**

```sh
cd "$(mktemp -d)"
export CFBK_EMU_HOME="$PWD/keys"
command -v cfbk-emu
```

**Windows PowerShell**

```powershell
$probe = Join-Path $env:TEMP (New-Guid)
New-Item -ItemType Directory -Path $probe | Out-Null
Set-Location $probe
$env:CFBK_EMU_HOME = "$PWD\keys"
Get-Command cfbk-emu
```

The remaining commands work in either shell. Check the build first.

```sh
cfbk-emu --version
cfbk-emu doctor
```

In the JSON, expect `native` to be true. `picoem` and `display_image`
report which ELFs are embedded. `bootrom` can also be true when the
original Picoem dependency checkout is still on disk. To test portability,
repeat on a machine without the build tree or its Cargo cache.

**Native.** Start a temporary key without importing it into the OS.

```sh
cfbk-emu doctor --backend native --export-only
cfbk-emu start --backend native --export-only --name probe
cfbk-emu status probe
cfbk-emu stop probe
```

**Picoem button.** Repeat with the embedded button firmware.

```sh
cfbk-emu doctor --backend picoem --export-only
cfbk-emu start --backend picoem --export-only --name probe
cfbk-emu status probe
cfbk-emu stop probe
```

For either button key, look for `"listening":true` in the status.
With no USB consumer, `"usb":false` and `"ready":false` are expected.

**Picoem touchscreen.** Check the panel before stopping the key.

```sh
cfbk-emu start --backend picoem --board display --export-only --name probe
cfbk-emu panel probe
```

The firmware can still be starting when the command returns. Repeat
`cfbk-emu panel probe` until `input_ready` is true. The fresh key waits
for [onboarding](../desktop/input.md#touchscreen).

```sh
cfbk-emu stop probe
cfbk-emu list
```

The test library should now report `[]`. Close the test terminal to
restore your usual library. To connect a key to applications, follow
the host instructions for [Linux](linux.md), [macOS](macos.md) or
[Windows](windows.md).

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Cargo targets `thumbv8m` or requests TrustZone link inputs | Run the [host build](#build-with-cargo) with both `--manifest-path` and `--target`. |
| `read firmware resource` during compilation | Check that each exported path is absolute and points to a readable file. Unset unused variables. An empty string still counts as a path. |
| `no bundled firmware` | Check which executable runs, then check the ELF for the selected board. The touchscreen needs its own image. |
| A board starts with `--export-only` but local attachment fails | Check `host` in `doctor` and the USB/IP client and permissions for your OS. |
| The Linux packaging script prints a Nix store path | Build again with a system toolchain in a new `CARGO_TARGET_DIR` outside the Nix shell. |
