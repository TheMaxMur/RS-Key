<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# RS-Key Lab

RS-Key Lab gives you a Linux shell with a virtual USB security key attached.
You can try a client, build your own version or run the same test against
two emulators. You don't need a board or USB setup.

## Start with Docker

```sh
docker run --rm -it ghcr.io/themaxmur/rs-key-lab
```

Docker picks the image for your CPU. The first download is about 1.7 GB.
Allow a few minutes for Linux to boot. When you see `RS-Key attached`,
try these commands in the lab.

```sh
fido2-token -L
fido2-token -I "$RSK_LAB_HID"
```

The first command lists the virtual key. The second shows what it supports.
Type `exit` to close the lab. Each session starts with a fresh key.
The lab approves touches automatically, so use test accounts only.

## Start with Nix

```sh
nix run github:TheMaxMur/RS-Key#rs-key-lab
```

On Linux, Nix builds the lab on first use. On macOS, start Docker first.
The launcher downloads the image if needed. From a checkout, use
`nix run .#rs-key-lab`.

## Run a test from your terminal

```sh
docker run --rm ghcr.io/themaxmur/rs-key-lab demo
```

`demo` registers credentials and verifies signatures, then shuts down.
It prints the results as JSON and exits with status 0 on success.
Replace `demo` with `test openssh` to try SSH or `test browser` to run Firefox.

The default emulator runs the RS-Key applets directly. To boot the firmware
on an emulated RP2350, add `--backend picoem`.

```sh
docker run --rm -it ghcr.io/themaxmur/rs-key-lab --backend picoem
```

See [backends and tests](backends.md), [testing your own code](development.md)
and [image tags and CI](ci.md).
