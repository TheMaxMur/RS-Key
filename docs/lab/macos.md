<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Attach to macOS

Use this route if your application runs on the Mac. The native Nix
launcher starts the emulator and a foreground USB/IP client on loopback.
The application sees the key through macOS. You can leave Docker stopped.

## Before the first run

Use an isolated account and unplug unrelated keys. A browser or another
application might offer the virtual authenticator to a real website.
Use disposable test data. Stop other RS-Key readers for the PC/SC test.

Install [MacUSBIP](https://github.com/tarekwasfy01/MacUSBIP/releases/tag/v0.1.58)
separately. Lab was exercised with the signed 0.1.58 app on Apple silicon.
Keep macOS signature checks and SIP enabled. The app supplies the USB host
controller entitlement. Lab installs no drivers and needs no sudo on macOS.

The expected path is `/Applications/USBIP Client.app/Contents/MacOS/USBIPMac`.
For an app in another folder set `RSK_LAB_MACUSBIP` to the absolute path
of its executable. From a [checkout](checkout.md) run

```sh
nix run .#rs-key-lab -- doctor host
```

This checks the executable, CLI and IORegistry access without attaching.
For the following commands put [the launcher](install.md#nix-launcher)
on your PATH.

## Test your client

```sh
rs-key-lab with-key -- make test
rs-key-lab --backend picoem --wait-pcsc with-key -- make test
```

Lab passes `RSK_LAB_HID` as the decimal IORegistry entry ID for python-fido2.
With libfido2, use the `ioreg://` prefix. For example, with `fido2-token` installed

```sh
rs-key-lab with-key -- sh -c 'fido2-token -I "ioreg://$RSK_LAB_HID"'
```

The controller must belong to Lab's MacUSBIP child. Lab follows that
controller to the RS-Key device and FIDO usage page. With `--wait-pcsc`
it also checks the CCID driver below that parent and waits for one new,
ready `RSK_LAB_READER`. Ambiguous readers stop the run. After a reconnect
read the new HID ID from `device status`. The original process environment
cannot change.

## Keep a key attached

```sh
rs-key-lab device start
rs-key-lab device status
rs-key-lab device disconnect
rs-key-lab device connect
rs-key-lab device stop
```

Use `device serve` in a dedicated terminal to keep the owner in the
foreground. Ctrl+C there stops its own importer. If the owner was killed
abruptly, identify its surviving USBIPMac process by the exact loopback
port before interrupting it. Never detach every port to recover one key.

`disconnect` leaves the emulator running. `power-cycle` restarts it with the
same store. macOS has no Lab `host-reset` action. Add `--host` to `prepare`,
`build` or `version` to choose local artifacts. Card profile setup still
needs the managed guest. See [the SDK](sdk.md) for `Session.with_key()`.

## What has been exercised

Native and picoem both completed FIDO GetInfo, credential creation and
signature verification, and PIV and OpenPGP SELECT through PC/SC on macOS
27.3 arm64. Browser WebAuthn, OpenSSH and OTP keyboard input need separate
application tests. The system chooser can offer other authenticators.
A successful HID check cannot certify the browser path.
