<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Install and check Lab

Choose one route. The examples on these pages use the checkout's Lab launcher,
Python SDK 3.0.0rc2 and Control API v1. Check the version you actually have. A local checkout
can be ahead of released images. In that case [run the checkout](checkout.md).

| I have | Start with | What else do I need? |
|---|---|---|
| Docker Engine on Linux or Docker Desktop on macOS | The runtime image | Nothing else for a guest shell or guest Python client |
| Docker Desktop on Windows | [PowerShell walkthrough](docker.md#windows-and-docker-desktop) | Linux containers, for example with the WSL 2 backend |
| Nix with flakes on Linux | The launcher | Docker only for a local image name, optional for archives |
| Nix with flakes on macOS | The launcher | Docker and a Linux image for guest commands, [MacUSBIP](macos.md) for host commands |
| A Linux or macOS desktop and a display key | The UI launcher | A graphical session and the corresponding USB client or guest runtime |

Docker Desktop provides the Linux environment on Windows. The same
image runs locally from PowerShell. This route has yet to be verified
on Windows. It runs the client in Lab's NixOS guest. If your application
needs the Windows USB stack, use [the Windows emulator folder](../emulator/overview.md#windows-folder)
or [your own guest OS](external.md#choose-a-guest-os).

For host commands alone, `nix shell .#rs-key-lab-host` provides
`rs-key-lab with-key` on Linux or macOS without the QEMU guest.
For a window or direct control start with [Emulator](../emulator/overview.md).

The managed guest uses QEMU software emulation. It needs no physical
key, kernel module on the host, KVM, privileged container or USB pass-through.
Use a Linux arm64 or amd64 client matching the guest. Leave room for the
client archive, its unpacked layers and a writable guest disk.

## Docker alone

```sh
docker run --rm ghcr.io/themaxmur/rs-key-lab version
docker run --rm ghcr.io/themaxmur/rs-key-lab doctor
```

The first command prints JSON with the version, architecture and build
hashes. The second checks local resources. On an arm64 build expect a line
like `rs-key-lab 3.0.0-rc.2 / aarch64 / QEMU TCG`. Neither runs your client.

For examples that use `rs-key-lab`, you can define this Bash or Zsh function in the
current terminal for `exec`, `version` and `doctor`. It runs the image
you just downloaded and needs no host mounts.

```sh
rs-key-lab() {
  docker run --rm --network none ghcr.io/themaxmur/rs-key-lab "$@"
}
```

For an interactive shell use [the command with a TTY](quickstart.md#try-the-key).
For host files and other images use [explicit mounts](docker.md).
The function cannot see a host image name, a host file or the desktop.

## Nix launcher

For a single command use the first line. To follow the tutorials use
the second line, which opens a shell containing `rs-key-lab`.

```sh
nix run github:TheMaxMur/RS-Key#rs-key-lab -- version
nix shell github:TheMaxMur/RS-Key#rs-key-lab
```

For a permanent installation, choose **one** package. Both provide the
same executable. The second includes the optional Tk window.

```sh
nix profile install github:TheMaxMur/RS-Key#rs-key-lab
```

```sh
nix profile install github:TheMaxMur/RS-Key#rs-key-lab-ui
```

Run these in the launcher shell.

```sh
rs-key-lab doctor
rs-key-lab version
```

Use [the first authentication](first-login.md) to check the guest and USB
path. If only `doctor` works, see [startup diagnostics](startup.md).

## Pin the build

A bare image name selects `latest`. Use `:develop` for development builds
or a registry digest for CI. Verify that the tag exists. Pin a Nix
revision with `github:TheMaxMur/RS-Key/REV#rs-key-lab`, replacing `REV`
with a tested commit. Use examples from that revision.

On macOS the wrapper normally looks for `sha-REV` using the full revision.
It checks the runtime's architecture, Lab version and API. For a local
build, set `RSK_LAB_IMAGE` to an existing local tag or an image reference
with digest. Set `RSK_LAB_BUILDER_IMAGE` as well for custom builds.
A local commit may have no corresponding registry image.
See [builds and caches](builds.md) for running offline.
