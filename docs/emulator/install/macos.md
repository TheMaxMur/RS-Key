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

With `"host":false` read `diagnosis`. The standard executable is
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
