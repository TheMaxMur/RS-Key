<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Install on macOS

<a id="macos"></a>To use a virtual key in a browser or test on your Mac,
install two applications. **cfb-Key Emulator** runs the key.
**MacUSBIP** connects it to macOS as a USB device.

1. [Get the emulator](#get-the-emulator), [build from source](#build-from-source)
   or [use Nix](#use-nix).
2. [Install MacUSBIP](#install-macusbip) once.
3. Start a key [in the desktop app](#start-a-key-in-the-desktop-app)
   or [in Terminal](#start-a-key-in-terminal).

[![cfb-Key Emulator connects over loopback to MacUSBIP. The macOS USB stack exposes FIDO and OTP through HID and smart cards through PC/SC.](../../images/emulator/macos-usb.svg)](../../images/emulator/macos-usb.svg)

The emulator starts the USB/IP client for you. Traffic stays on your Mac.
Leave **Sharing** off in MacUSBIP. You can use the key without a physical
authenticator, a VM or Docker.

[MacUSBIP](https://github.com/tarekwasfy01/MacUSBIP) requires
macOS 14 or later and supports Apple silicon and Intel. We tested the
[local USB connection](../compatibility.md) on Apple silicon with MacUSBIP
0.1.58. The emulator still needs testing on Intel Macs.

## Get the emulator

Check the **Assets** section of [cfb-Key releases](https://github.com/cofob/cfb-Key/releases)
for a macOS application. [Version 0.5.0](https://github.com/cofob/cfb-Key/releases/tag/v0.5.0)
ships firmware for physical boards and has no emulator app. For this
guide, use a matching source checkout if the app is missing.

If you have a standalone app archive for your Mac, unpack it and drag
**cfb-Key Emulator.app** to **Applications**. Continue to
[Install MacUSBIP](#install-macusbip). For terminal commands or the SDKs,
make the executable in the bundle available in your shell.

```sh
export PATH="/Applications/cfb-Key Emulator.app/Contents/MacOS:$PATH"
cfbk-emu --version
```

### Build from source

Install [stable Rust](https://rust-lang.org/tools/install/) and Apple's
[Command Line Tools](https://developer.apple.com/documentation/xcode/installing-the-command-line-tools/).
If you already have Xcode or its tools, skip this command.

```sh
xcode-select --install
```

After the installer finishes, open Terminal in your checkout or clone
the repository.

```sh
git clone https://github.com/cofob/cfb-Key.git
cd cfb-Key
```

Use the revision that contains this guide. If `tools/emu/src/app` is
missing, your checkout predates the desktop commands.

A standard build runs **Native**. To run firmware on the emulated RP2350
with **Picoem**, [prepare the two firmware images and boot ROM](source.md#include-picoem)
before invoking Cargo. The host target below selects your Mac's CPU.

```sh
host=$(rustc --print host-tuple)
cargo build --release --locked --manifest-path tools/emu/Cargo.toml --target "$host"
mkdir -p "$HOME/.local/bin"
install -m 755 "tools/emu/target/$host/release/cfbk-emu" "$HOME/.local/bin/cfbk-emu"
export PATH="$HOME/.local/bin:$PATH"
cfbk-emu --version
```

If you use `CARGO_TARGET_DIR`, replace `tools/emu/target` with that
directory. Keep the `export PATH` line in `~/.zshrc` for future zsh
sessions. The same executable opens the window when you run `cfbk-emu`
without arguments. Continue to [Install MacUSBIP](#install-macusbip).

### Use Nix

With flakes enabled, run `nix shell .#cfbk-emu` in the checkout for a
temporary shell, or `nix profile install .#cfbk-emu` for a persistent CLI.
The flake includes Native, Picoem and firmware for both boards.

<a id="open-a-bundle-built-with-nix"></a>Run `nix run .#cfbk-emu` to open
the desktop. To open the app bundle through Launch Services, use these
commands in the checkout.

```sh
nix build .#cfbk-emu
open "result/Applications/cfb-Key Emulator.app"
```

The bundle and `result/bin/cfbk-emu` both link to a binary in the Nix
store. Keep the Nix installation and build result. Copying that bundle
alone to another Mac leaves a broken link.

## Install MacUSBIP

1. Download the signed `.pkg` from [MacUSBIP releases](https://github.com/tarekwasfy01/MacUSBIP/releases/latest).
2. Open the package and follow Installer. The package includes a privileged
   helper for sharing devices and requests administrator approval.
3. In **Applications**, look for **USBIP Client.app**. That is the name
   MacUSBIP uses in Finder. Open it once and complete any macOS prompts.

If you prefer Homebrew, follow the project's
[custom tap instructions](https://github.com/tarekwasfy01/MacUSBIP#install),
then run `brew install --cask macusbip`. The cask installs the same
package. Choose one installation method.

If your organization restricts USB software, check with your administrator.
You can also [export a key to another consumer](../external-usb.md#usbip)
without installing MacUSBIP on the exporting Mac.

## Start a key in the desktop app

Open **cfb-Key Emulator** from Applications, or run `cfbk-emu` from the
shell where you installed it.

1. Click **Check USB client** at the bottom left. **Available** means the
   emulator found the MacUSBIP executable. Hover over **Unavailable** to
   see the reason.
2. Click **New key**. Use the name `default` and select **Native**.
   Leave all checkboxes clear for a temporary button key with manual
   confirmation.
3. Click **Start key**.

[![New key in an empty library. The USB client is available, Native is selected and Start key is at the bottom right.](../../images/emulator/mac-start.png)](../../images/emulator/mac-start.png)

Wait for **Connected** next to `default` and **USB/IP attached** under
its name. This is the point at which a local application can use the key.

[![The temporary key named default is connected on Native. The workspace shows the FIDO, CCID and OTP interfaces.](../../images/emulator/mac-online.png)](../../images/emulator/mac-online.png)

[Try a browser registration](../first-key.md#start-the-sample-site)
with this key already running. Choose the external security key in the
browser and confirm the request in the emulator. When finished, choose
**Actions → Stop**. Closing the window leaves the key running.

## Start a key in Terminal

Skip this section if you already started a key in the window.

```sh
command -v cfbk-emu
cfbk-emu doctor
```

<a id="check-which-client-the-owner-will-launch"></a>Check the JSON even
if the command exits successfully.

| Field | What `true` means |
| --- | --- |
| `host` | The configured MacUSBIP path points to an executable file. |
| `native` | Native is available. |
| `picoem` | The button firmware image is included. |
| `display_image` | The touchscreen firmware image is included. |
| `bootrom` | The emulator can load the RP2350 boot ROM. |

If `host` is false, read `diagnosis` and [check the client path](#macusbip-in-another-folder).
Otherwise start one temporary key with an unused name.

```sh
cfbk-emu start --name alice
cfbk-emu status alice
```

Look for `"ready":true` and a value for `hid`. On macOS `hid` is a
string containing an IORegistry entry ID. It can change on reconnect.
`otp_hid` identifies a separate interface. An empty `reader` is normal
for this start command.

Run `cfbk-emu attach alice` to see the same key in the window, or
[read its FIDO capabilities](../integrations.md#read-fido-capabilities).
When finished, run `cfbk-emu stop alice`.

## Find the key in macOS

With the key running, hold **Option**, open the **Apple menu** and
select [System Information](https://support.apple.com/guide/system-information/system-information-syspr35536/mac).
Under **Hardware → USB**, look for **cfb-Key Security Key**. Native
adds **(emulator)** to the default product name.

You can also query the USB tree from Terminal. This command filters for
the default product name on either backend.

```sh
ioreg -p IOUSB -w 0 | grep -F 'cfb-Key Security Key'
```

For the full report, run `system_profiler -listDataTypes | grep USB`
and use the USB data type listed on your Mac. On macOS 27.3 the command
was `system_profiler SPUSBHostDataType`. The older `SPUSBDataType`
returned no devices on that system.

[![Selected lines from System Information for a Native key, showing USB vendor ID 0x1209 and product ID 0xf1d2.](../../images/emulator/mac-usb-report.png)](../../images/emulator/mac-usb-report.png)

A [custom profile](../profiles.md) can change the name and IDs. When
several devices match, use the `hid` from the current status to select
the right FIDO interface. The USB parent's ID in `ioreg` belongs to
the whole device. After stopping the key, refresh the report to
check that its entry has disappeared.

## Use smart cards

For PIV or OpenPGP, start a fresh key with **Wait for PC/SC** checked.
In Terminal, stop the previous `alice` first, then run the following.

```sh
cfbk-emu start --name alice --wait-pcsc
cfbk-emu status alice
```

Check `reader` and [select the PIV applet](../integrations.md#select-piv-with-pcsc).
Here the reader returned `9000` for PIV SELECT and FIDO GetInfo
reported the supported versions. Both interfaces disappeared after stop.

[![One Native reader and one FIDO device appeared during the test. The matching device counts returned to zero after stop.](../../images/emulator/mac-reader.png)](../../images/emulator/mac-reader.png)

Stop the key with **Actions → Stop** or `cfbk-emu stop alice`. If macOS
cannot distinguish multiple readers, test one CCID key at a time.

## Trace a missing key

| Symptom | First check |
| --- | --- |
| `command not found: cfbk-emu` | Check `command -v cfbk-emu` and the PATH for [your installation](#get-the-emulator). |
| **USB client unavailable** or `"host":false` | Check for **USBIP Client.app** in Applications. For a custom location, set [the executable path](#macusbip-in-another-folder). |
| Terminal works, Finder fails | Launch the app from the shell with the working path. Restart the key after changing the environment. |
| `"host":true` but import fails | Open the installed MacUSBIP app and check macOS prompts. Check the [USB tree](#find-the-key-in-macos) after starting a key with **Export only** off. |
| USB is visible but the browser shows no key | Try [GetInfo](../integrations.md#read-fido-capabilities) under the same account, then check the [browser prompt](../first-key.md#recognize-the-browser-prompt). |
| FIDO works but PIV has no reader | Use [Wait for PC/SC](#use-smart-cards) and confirm the profile enables CCID. |
| Native works but Picoem is missing | Check the firmware and ROM fields in `doctor`. [Build with the firmware images](source.md#include-picoem). |

### MacUSBIP in another folder

The default path is `/Applications/USBIP Client.app/Contents/MacOS/USBIPMac`.
For an installation under your home directory, point to the executable
inside the app. Use an absolute path.

```sh
export CFBK_EMU_MACUSBIP="$HOME/Applications/USBIP Client.app/Contents/MacOS/USBIPMac"
test -x "$CFBK_EMU_MACUSBIP"
cfbk-emu doctor
```

If `test -x` fails, correct the path before continuing. Start
`cfbk-emu` from this shell. Finder does not inherit the export.
To pass it to one new instance of the [Nix bundle](#open-a-bundle-built-with-nix),
run the following from the checkout after setting the variable.

```sh
app="$PWD/result/Applications/cfb-Key Emulator.app"
open -n --env "CFBK_EMU_MACUSBIP=$CFBK_EMU_MACUSBIP" "$app"
```

If a key is already running, stop it before starting a replacement.
Opening another window on the same key preserves its original environment.

## Update or uninstall

Stop your keys and close the window. Replace the standalone app in
Applications or repeat the Cargo install step to update. To uninstall,
remove the app or the executable you installed in `~/.local/bin`.
For a Nix profile, identify the entry with `nix profile list` before
upgrading or removing it.

MacUSBIP is a separate installation. For a Homebrew installation use
`brew upgrade --cask macusbip` or `brew uninstall --cask macusbip`.
If you installed the PKG directly, check with the [MacUSBIP project](https://github.com/tarekwasfy01/MacUSBIP)
before removing its privileged helper. Other users may rely on it.

Removing the emulator leaves [saved keys and snapshots](../library.md#where-the-files-live)
in `~/Library/Application Support/cfbk-emu` or your custom `CFBK_EMU_HOME`.
