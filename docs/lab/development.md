<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Develop with RS-Key Lab

## Bring your own tests

Keep your Dockerfile, scripts and CI configuration in your project.
An image can use its usual ENTRYPOINT, CMD, working directory, environment
and user. Pass arguments after `--` to replace CMD and keep ENTRYPOINT.

```sh
rs-key-lab run my-tests -- pytest -q
rs-key-lab --input fixtures --out results run my-tests
rs-key-lab --wait-pcsc run my-card-tests
```

`/input` is read-only. Lab omits symlinks, special files, `.git`, `.env`,
`build` and `target`. Supply a dedicated input directory. With `--out`,
write reports under `/artifacts` in the image. Use `/out/files` for a
plain guest command. Lab supplies `RSK_LAB_BACKEND` and `RSK_LAB_HID`.
Clients may also use normal discovery. Select the HID interface if a
client lists the same key on both HID and PC/SC.

Lab normally starts the command once HID is ready. For smart cards use
`--wait-pcsc` to wait for the reader on each attachment, including
repeated runs. The command gets its name in `RSK_LAB_READER`.

## Attach to a Linux runner

Use a dedicated Linux runner with usbip, the vhci_hcd kernel module
and read/write permission on the virtual HID node. For smart cards,
start pcscd with a CCID driver that recognizes 1209:f1d2.
Use `--wait-pcsc` to wait for a single RS-Key reader and provide its
name in `RSK_LAB_READER`.
Run the test as your normal user.

```sh
rs-key-lab with-key -- make check
rs-key-lab device start
rs-key-lab device status
rs-key-lab device stop
```

If attach and detach require elevation, `--sudo-usbip` uses noninteractive
sudo for those operations only. The caller needs an existing permission
to perform them. Run `device serve` in the foreground for diagnostics.

`device disconnect` detaches the owned VHCI port. `device connect` imports
it again. A new USB/IP attachment starts a fresh device session. Do not rely
on RAM surviving a replug. `device reset` asks the kernel to reset the
attached USB device and needs write access to its USB bus node.
`device power-cycle` restarts the emulator and reattaches with the same
flash and OTP. It clears RAM and pending confirmations.

## Control a touch

In one Linux terminal run `rs-key-lab --manual run my-tests`. In another,
use `rs-key-lab device status` and then `rs-key-lab device touch` while
`waiting` is true. Set PINs through the normal client API. Lab rejects
touches without a pending request.

The local API accepts one JSON line such as `{"action":"status"}` per
Unix socket connection. The reply contains the backend, readiness,
pending touch, optional host HID path and supported actions, or an
`error` string. Select `--control PATH` under a private directory to
run concurrent sessions. The default socket lives in `rs-key-UID/control`
under XDG_RUNTIME_DIR or /tmp. A host command gets `RSK_LAB_CONTROL`
when you request control with `--control` or `--manual`.
The optional [Python client](https://github.com/TheMaxMur/RS-Key/blob/develop/tools/lab/rskey.py)
uses only the standard library. See the [pytest example](https://github.com/TheMaxMur/RS-Key/blob/develop/tools/lab/examples/conftest.py).

## Attach to your own VM

On Linux, start the foreground export in a private directory.

```sh
mkdir -m 700 sockets
rs-key-lab device export --usbredir "$PWD/sockets/key"
```

Add the following arguments to a QEMU command with USB redirection support.

```sh
-device qemu-xhci,id=labusb \
-chardev socket,id=key,path="$PWD/sockets/key" \
-device usb-redir,bus=labusb.0,chardev=key
```

QEMU connects directly to the emulator. The guest can enumerate the key
during boot. For an external VM, `device status` reports the USB connection.
Check PC/SC inside your VM. Run `rs-key-lab device stop` after the VM exits
to stop the emulator and remove its socket.

If you already have `rsk-emu` on Unix, you can also start it directly
with `rsk-emu --usbredir "$PWD/sockets/key"`. The same QEMU arguments
work for both backends. Remove the socket after stopping the standalone
emulator before using that path again.
