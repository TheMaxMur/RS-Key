<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# RS-Key Lab

Use a virtual RS-Key from a Linux shell or run a test and get its exit
status. Both paths use the same HID and CCID device in a disposable Linux VM.
Use test accounts and synthetic data only. The bundled lab firmware grants
presence automatically.

## Start with Nix

From a checkout on Linux with flakes enabled, run

```sh
nix run .#rs-key-lab -- doctor
nix run .#rs-key-lab -- demo
nix run .#rs-key-lab -- --backend both test all
```

The first build needs access to the pinned inputs and a Linux builder.
`doctor` checks the local emulator, QEMU and VM files. `demo` boots the guest,
enumerates the USB device and verifies four classic FIDO signatures.
Run `nix run .#rs-key-lab` for the interactive shell. In it, try

```sh
fido2-token -L
fido2-token -I "$RSK_LAB_HID"
rsk --help
exit
```

The Nix entry point on macOS uses the local Docker CLI. Load the image
below first. Set `RSK_LAB_IMAGE` to select another local tag.

## Start with Docker

Load a locally built archive for your CPU. A machine running the container
only needs Docker with Linux containers. Build the archive on a Linux builder
of the matching architecture with `nix build .#rs-key-lab-image`. Transfer
the resulting archive as a regular file if the builder is remote.

```sh
docker load < result
docker run --rm --pull=never --network none --cap-drop=ALL rs-key-lab:local doctor
docker run --rm --pull=never --network none --cap-drop=ALL rs-key-lab:local demo
docker run --rm --pull=never --network none --cap-drop=ALL -it rs-key-lab:local
```

The archive contains its own kernel, USB/IP drivers, emulator, firmware,
tools and browser. Docker needs no USB devices, extra capabilities or KVM.
Allow at least 4 GiB for one container and additional space for the image.
CPU emulation can take minutes. Building client sources takes longer.
Use the archive for your architecture to avoid a second layer of emulation.

The two build targets are `packages.aarch64-linux.rs-key-lab-image` and
`packages.x86_64-linux.rs-key-lab-image`. Both archives load as
`rs-key-lab:local`. Retag a build you want to keep before loading another.
No registry is required.

See [backends](backends.md) for the test matrix,
[development](development.md) for custom inputs and [CI](ci.md) for reports.
