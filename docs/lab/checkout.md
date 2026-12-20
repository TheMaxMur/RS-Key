<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Run a checkout before release

Use this route if the documentation you are reading describes a change
that is still local. For a released version, start with [installation](install.md).
Your test project stays in its own directory in either case.

## Linux

From the root of your RS-Key checkout, open a shell with the launcher
and the matching guest. Keep this shell open while you follow the guides.

```sh
nix shell .#rs-key-lab
rs-key-lab version
rs-key-lab doctor
rs-key-lab exec -- true
```

The last command should finish with status zero after USB discovery.
To use the display, choose `nix shell .#rs-key-lab-ui` instead.
For a [custom feature build](builds.md), point the launcher at the
same source before changing to your client directory.

```sh
export RSK_LAB_SOURCE="git+file://$PWD"
rs-key-lab --features strong-pin build
```

Nix evaluates the Git source. Files outside that source selection do
not become part of a build. Keep local stores and private inputs outside
the checkout.

## Build an unpublished Docker image

For Docker Desktop on macOS or Windows, you can load a runtime archive
from the same revision. Building this archive needs a Linux builder of
the target architecture. Skip this step if you already have the archive
or can pull the published image.

On the builder, run

```sh
nix build .#rs-key-lab-image -o lab-runtime
```

If you need to compile additional variants on a Mac, also build
`nix build .#rs-key-lab-builder -o lab-builder` on Linux. Transfer the
archive contents to your workstation, keeping the names above. A symlink
to the builder's Nix store will not work.

On your workstation, open a terminal in the directory with the runtime
archive. This command works in Bash, Zsh and PowerShell.

```sh
docker load -i lab-runtime
```

Use the full image name and tag printed by Docker in place of
`ghcr.io/themaxmur/rs-key-lab` in the [Docker commands](docker.md)
or [PowerShell walkthrough](docker.md#windows-and-docker-desktop).

## macOS launcher

The local package builds the wrapper. You can check its parser with

```sh
nix run .#rs-key-lab -- --help
```

To use the loaded runtime with the wrapper, replace `IMAGE_NAME_AND_TAG`
with the name and tag printed by Docker.

```sh
export RSK_LAB_IMAGE=IMAGE_NAME_AND_TAG
```

Do the same for `lab-builder` and `RSK_LAB_BUILDER_IMAGE` if needed.
Export the variables in your shell. From the RS-Key checkout, run

```sh
nix shell .#rs-key-lab
rs-key-lab version
rs-key-lab doctor
```

The wrapper checks the runtime's architecture, Lab version and API.
Inspect the build hashes before comparing signatures or reusing a
prepared snapshot. A dirty checkout may have no revision tag at all.

## Install the matching Python package

Build both wheels in the checkout. Install them into your client's active
virtual environment. Use the same environment for pytest.

```sh
nix build '.#rs-key-emu-sdk^dist' -o emu-wheel
nix build '.#rs-key-lab-sdk^dist' -o lab-wheel
python -m pip install emu-wheel-dist/*.whl lab-wheel-dist/*.whl pytest
python -m pytest --help | grep rskey
```

You should see `--rskey-backend` and the other [plugin flags](pytest.md).
To install on another machine, copy both wheels. The installed
package calls the launcher on PATH. It needs no checkout at runtime.
Continue with [your first client](first-login.md) or
[the Python quick test](sdk.md#own-a-session).
