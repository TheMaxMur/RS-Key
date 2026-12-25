<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Install on Linux

<a id="linux"></a>Install `cfbk-emu` on the machine that runs your browser or tests. If the
application runs in a Linux VM, follow these instructions inside that VM.
For an emulator running elsewhere, see [external USB](../external-usb.md).

1. Choose a [Linux archive](#install-a-linux-archive), [build from source](#build-from-source)
   or [use Nix](#use-nix).
2. [Set up USB/IP](#set-up-usbip) once so Linux can import the virtual key.
3. [Start a key](#connect-to-local-applications) and check that your application can open it.

[![The virtual key connects over USB/IP to the Linux vhci_hcd controller. Applications access FIDO and OTP through hidraw and smart cards through PC/SC.](../../images/emulator/linux-usb.svg)](../../images/emulator/linux-usb.svg)

When you start a key, `cfbk-emu` runs `usbip attach` for you. The virtual
host controller (`vhci_hcd`) presents the key to Linux. A browser uses
FIDO HID, while a smart card application uses PC/SC.

## Install a Linux archive

Open [GitHub Releases](https://github.com/cofob/cfb-Key/releases) and look
for `cfbk-emu` under **Assets**. If the release only offers firmware and
source code, as in [v0.5.0](https://github.com/cofob/cfb-Key/releases/tag/v0.5.0),
[build from a matching checkout](#build-from-source). The `.uf2` files
are for physical boards.

Run `uname -m` and choose the matching archive for a glibc system.

| Output | Archive |
| --- | --- |
| `x86_64` | `cfbk-emu-x86_64-unknown-linux-gnu.tar.gz` |
| `aarch64` | `cfbk-emu-aarch64-unknown-linux-gnu.tar.gz` |

In a clean directory containing the archive, calculate its checksum.

```sh
archive="cfbk-emu-$(uname -m)-unknown-linux-gnu.tar.gz"
sha256sum "$archive"
```

Compare it with the SHA-256 from the release or the person who built the
archive. If it matches, install the executable for your user.

```sh
tar -xzf "$archive" cfbk-emu
install -Dm755 cfbk-emu "$HOME/.local/bin/cfbk-emu"
export PATH="$HOME/.local/bin:$PATH"
```

Keep `~/.local/bin` on your shell's PATH for future sessions.
Continue to [USB/IP setup](#set-up-usbip).

## Build from source

A standard Cargo build runs **Native**. It supports the desktop, the CLI
and local USB.

Install current stable Rust, Git, a C compiler and linker, pkg-config
and the development headers for udev and PC/SC. On Debian and Ubuntu use
the following packages in addition to Rust.

```sh
sudo apt install git build-essential pkg-config libudev-dev libpcsclite-dev
```

If you already have the source, start in the repository root.
Otherwise clone the project.

```sh
git clone https://github.com/cofob/cfb-Key.git
cd cfb-Key
```

Check out the revision that contains this guide. If `tools/emu/src/app`
is missing, that revision predates the desktop CLI. To include **Picoem**,
[prepare the firmware images and boot ROM](source.md#include-picoem)
before running Cargo.

Select the host explicitly. The default target is the microcontroller.

```sh
host=$(rustc --print host-tuple)
cargo build --release --locked --manifest-path tools/emu/Cargo.toml --target "$host"
install -Dm755 "tools/emu/target/$host/release/cfbk-emu" "$HOME/.local/bin/cfbk-emu"
export PATH="$HOME/.local/bin:$PATH"
```

If you set `CARGO_TARGET_DIR`, look for `$host/release/cfbk-emu` under
that directory. Continue to [USB/IP setup](#set-up-usbip).

## Use Nix

With flakes enabled, run `nix shell .#cfbk-emu` in the checkout for a
temporary shell. For a persistent installation, use
`nix profile install .#cfbk-emu` instead. The flake includes both backends
and the button and touchscreen firmware. On NixOS use the flake and
[configure the host](#nixos) in your system configuration.

## Set up USB/IP

Install the `usbip` client on the same machine as the application.
The emulator serves the key on loopback. You can leave `usbipd` off.

The Linux archive also loads `libpcsclite.so.1` at startup, even for
FIDO. Install the packages for your distribution. The [smart card
service](#use-smart-cards) is optional.

**[Debian](https://packages.debian.org/stable/usbip)**

```sh
sudo apt install usbip libpcsclite1
```

**[Ubuntu 24.04](https://packages.ubuntu.com/noble-updates/linux-tools-generic) with the generic kernel**

```sh
sudo apt install linux-tools-common "linux-tools-$(uname -r)" libpcsclite1
```

If `usbip` is missing, check the [wrapper in linux-tools-common](https://packages.ubuntu.com/en/noble-updates/all/linux-tools-common/filelist)
and the kernel-specific executable at `/usr/lib/linux-tools/$(uname -r)/usbip`.
If `modprobe` cannot find the module, install the matching kernel extras
with `sudo apt install "linux-modules-extra-$(uname -r)"`.

**[Fedora](https://packages.fedoraproject.org/pkgs/usbip/usbip/)**

```sh
sudo dnf install usbip pcsc-lite-libs
```

**[Arch Linux](https://archlinux.org/packages/extra/x86_64/usbip/)**

```sh
sudo pacman -S --needed usbip pcsclite
```

### NixOS

Merge these settings into your system configuration and run
`sudo nixos-rebuild switch`. Using the kernel's own package set keeps the
client in sync with the running kernel after a reboot.

```nix
{ config, ... }:
{
  environment.systemPackages = [ config.boot.kernelPackages.usbip ];
  boot.kernelModules = [ "vhci-hcd" ];
}
```

### Check the host

On systems that do not load the module at boot, run `sudo modprobe vhci_hcd`.
To load it on subsequent boots with systemd, put `vhci_hcd` on a line
in `/etc/modules-load.d/cfbk-emu.conf`.

Run the remaining commands as your regular user.

```sh
command -v cfbk-emu
cfbk-emu --version
usbip version
usbip port
cfbk-emu doctor
```

Keep the port list for comparison. An empty list is fine.
`"host":true` means the controller is present and the emulator can launch
`usbip`. A real connection also needs permission to import a device and
open its HID interfaces.

## Connect to local applications

Choose [the desktop](#start-a-key-in-the-desktop-app) or
[the terminal](#start-a-key-in-a-terminal) to start one temporary key.
Run the emulator and your application under your own account. If USB
import requires `sudo`, use the terminal option to start the key and
open its window.

### Start a key in the desktop app

1. Run `cfbk-emu` and click **Check USB client** at the bottom left.
   **Available** means the emulator found the USB/IP client and controller.
2. Click **New key**. Keep the name `default` and select **Native**.
   Leave the checkboxes clear for a temporary button key with manual
   confirmation.

[![New key on Linux with Native selected, USB client available and Start key at the bottom right.](../../images/emulator/linux-start.png)](../../images/emulator/linux-start.png)

Click **Start key**. Wait for **Connected** next to `default` and
**USB/IP attached** under its name. If the key stays at **Starting**
but appears in `usbip port`, [check access to both HID nodes](#fix-hid-access).

[![Connected Native key on Linux. Device summary lists FIDO, CCID and OTP. Session events pairs the GetInfo request in row 8 with the reply in row 9.](../../images/emulator/linux-online.png)](../../images/emulator/linux-online.png)

In this screenshot a [FIDO client](../integrations.md#read-fido-capabilities)
has already queried the key. In **Session events**, the `#8` in row 9
links the reply to the `GetInfo` request in row 8. Before a client opens
the key, you may see only `listening`, `connected` and `ready`.

[Try a browser sign-in](../first-key.md#start-the-sample-site) with the
key already running. Choose **Actions → Stop** when finished. Closing
the window leaves the key running.

### Start a key in a terminal

If your account can import USB devices directly, run
`cfbk-emu start --name alice`. If your administrator has enabled
non-interactive sudo for the USB/IP client, use
`cfbk-emu start --name alice --sudo-usbip` instead.

`--sudo-usbip` runs `sudo -n usbip` for port lookup, attach and detach.
It cannot prompt for a password. Run `cfbk-emu attach alice` to open
the same key in the desktop. If you have no import permission,
you can [export the key to another consumer](../external-usb.md#usbip).

### Verify the connection

If you started the key in the desktop, replace `alice` with the name
in the sidebar (`default` in the screenshots).

```sh
cfbk-emu status alice
usbip port
```

Look for `"ready":true`, a FIDO path in `hid` and a new USB/IP port.
The default key also reports `otp_hid`. The importing account can see
the export URL ending in `/cfbk-emu`. Other accounts may see only the port.

[Try a browser sign-in](../first-key.md#start-the-sample-site) with the
key already running, or [read its FIDO capabilities](../integrations.md#read-fido-capabilities).
When done, stop the key and compare the list with the one you saved.

```sh
cfbk-emu stop alice
usbip port
```

Only your key's port should disappear. In this Linux ARM64 VM the local
USB database said `unknown product`. The key still answered FIDO GetInfo,
PIV SELECT (`9000`) and an OTP firmware query.

[![Native on Linux ARM64 with port 00, FIDO, PIV and OTP results, followed by an empty port list after stop](../../images/emulator/linux-port.png)](../../images/emulator/linux-port.png)

### Fix HID access

If the port appears but the key never becomes ready, check read and write
access to **both** HID nodes as the user running the tests. Run
`udevadm monitor --udev --subsystem-match=hidraw` in a second terminal
while starting the key to see the node numbers. Check each node with
`getfacl /dev/hidrawN`. USB/IP import permission alone does not grant
HID access.

For an active local desktop session with systemd-logind, put this rule in
`/etc/udev/rules.d/70-cfbk-emu.rules` before the seat ACL rules. It matches
the default USB IDs on the virtual controller, leaving physical USB ports
alone.

```text
SUBSYSTEM=="hidraw", DEVPATH=="*/vhci_hcd.*/*", \
  ATTRS{idVendor}=="1209", ATTRS{idProduct}=="f1d2", TAG+="uaccess"
```

Run `sudo udevadm control --reload-rules` and reconnect the key.
Adjust both IDs for a [custom profile](../profiles.md). For a CI service
without a local seat, ask the administrator for a dedicated group with
access to the matching nodes.

### Use smart cards

For PIV or OpenPGP, install the PC/SC service and a CCID driver.

| System | Smart card support |
| --- | --- |
| Debian or Ubuntu | `sudo apt install pcscd libccid` |
| Fedora | `sudo dnf install pcsc-lite pcsc-lite-ccid` |
| Arch Linux | `sudo pacman -S --needed ccid` |
| NixOS | Set `services.pcscd.enable = true;` and rebuild. |

Check the [CCID reader list](../../linux.md#the-ccid-drivers-reader-list-default-identity-only).
If your driver omits `1209:f1d2`, the default key can appear in
`usbip port` while PC/SC sees no reader.

On systemd, check `systemctl status pcscd.socket`. With the previous key
stopped, add `--wait-pcsc` to your start command.

```sh
cfbk-emu start --name alice --wait-pcsc
cfbk-emu status alice
```

Look for `reader`, then [select the PIV applet](../integrations.md#select-piv-with-pcsc).
Stop the key with `cfbk-emu stop alice` when finished.

## If something fails

| Symptom | Next check |
| --- | --- |
| The executable will not start | Run `ldd "$(command -v cfbk-emu)"` on your trusted binary. Install missing libraries. For a newer glibc requirement, build from source on this host. |
| `doctor` reports `"host":false` | Read `diagnosis`. Check `usbip version` and `/sys/devices/platform/vhci_hcd.0` in the OS running the application. |
| Import fails with a permission error | Check [USB/IP privileges](#connect-to-local-applications) for the account starting the key. |
| The browser never offers the key | Check [HID access](#fix-hid-access), then try [GetInfo](../integrations.md#read-fido-capabilities) under the browser's account. |
| Native works but Picoem is unavailable | Check `picoem`, `display_image` and `bootrom` in `doctor`. [Include the missing inputs](source.md#include-picoem) when rebuilding. |

To test the executable alone, run `cfbk-emu start --name trial --export-only`
and `cfbk-emu status trial`. Expect `"listening":true` and `"ready":false`.
Stop it with `cfbk-emu stop trial`. See [USB diagnostics](../troubleshooting.md)
for connection failures.

## Update or uninstall

Stop your running keys and close the window. For an archive or Cargo
installation, repeat the install step with the new executable, or
remove `~/.local/bin/cfbk-emu` to uninstall. For a Nix profile, use
`nix profile list` to identify the entry to upgrade or remove.

Your [saved keys and snapshots](../library.md#where-the-files-live) stay
in the data directory. Removing the executable leaves them in place.
