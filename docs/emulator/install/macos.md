<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# macOS

Use the app bundle or [build the terminal executable](source.md). From a
checkout with Nix flakes, `nix run .#rsk-emu` opens the window.
`nix shell .#rsk-emu` puts the same binary on PATH for the examples below.

Install MacUSBIP as **USBIP Client.app** under Applications. Open it once
and complete any macOS approval prompts for its USB components. If a
managed Mac blocks the driver, ask its administrator or use
[export only](../external-usb.md).

## Check which client the owner will launch

```sh
rsk-emu doctor
```

Read `host` even if the command exits successfully. With the client
path pointing to a missing executable, the probe returned `"host":false`
and the following `diagnosis`.

```text
install MacUSBIP or set RSK_EMU_MACUSBIP to the absolute USBIPMac executable
```

The standard executable is
`/Applications/USBIP Client.app/Contents/MacOS/USBIPMac`. For a different
location set the absolute executable path before starting the emulator.

```sh
export RSK_EMU_MACUSBIP="$HOME/Applications/USBIP Client.app/Contents/MacOS/USBIPMac"
test -x "$RSK_EMU_MACUSBIP"
rsk-emu doctor
```

A window opened from Finder does not inherit that shell export. Start
`rsk-emu` from the same shell or use the standard installation. **Check USB
client** tests availability. A successful import also needs the system to
enumerate the key.

```sh
rsk-emu start --name probe --wait-pcsc
rsk-emu status probe
system_profiler SPUSBDataType
rsk-emu stop probe
rsk-emu list
```

On macOS the FIDO path is an IORegistry identifier. Match it as a string.
A Native run on Apple silicon reported `RS-Key RS-Key Security Key (emulator)`
as the reader. A PIV SELECT returned `9000`. After stop the matching HID
and reader disappeared. Reader names can change with the profile. Test one
CCID key at a time if the system cannot distinguish multiple readers.

## Open a bundle built with Nix

After `nix build .#rsk-emu`, the app and the terminal launcher in
`result` point to the same executable. From the checkout root you can
pass a nonstandard client path to **one** new instance. Set the
variable above first.

```sh
app="$PWD/result/Applications/RS-Key Emulator.app"
open -n --env "RSK_EMU_MACUSBIP=$RSK_EMU_MACUSBIP" "$app"
```

This does not change Finder's environment. With the MacUSBIP client
outside Applications on the test Mac, launching the bundle through
Launch Services without the override gave `host=false`. With the
explicit path the same probe gave `host=true`. Both reported
`native=true` and `picoem=true`. These last two values tell you which
engines are available even if local USB import is unavailable.

## Trace a missing key

Start in the terminal where you set `RSK_EMU_MACUSBIP`. Run
`rsk-emu doctor` there, then open a fresh terminal without the export
and repeat. A change in the host result explains why an app opened
from Finder can fail to locate the same USB client. Quit the old
owner with `rsk-emu stop probe` before starting a replacement.
Opening a window on an existing owner keeps its original environment.

If the host check passes, start `probe`. Compare its `hid` with the
path reported by [python-fido2](../integrations.md). A visible reader
only establishes that the smart card interface arrived. If the HID
path also matches, examine [the pending browser request](../first-key.md#exercise-both-outcomes)
before changing the USB setup.

[![MacUSBIP test with one FIDO path and one reader between two empty inventories](../../images/emulator/mac-reader.png)](../../images/emulator/mac-reader.png)

The path `4295635825` identified this particular attachment. A reconnect
can give the same saved key another path.

A run with no other authenticators produced these results. The first
and last lines count matching HID devices and readers. The middle
lines show the PC/SC result and FIDO capabilities.

```text
before 0 0
RS-Key RS-Key Security Key (emulator) 9000
['U2F_V2', 'FIDO_2_0', 'FIDO_2_1', 'FIDO_2_3']
after 0 0
```

Next, [check both interfaces](../integrations.md) or
[register in a browser](../first-key.md).
