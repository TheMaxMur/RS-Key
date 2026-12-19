<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Integrate an existing project

Keep your source, tests, Dockerfile and pass criteria in your own
repository. A project can use Lab from any language that can already
use a USB key on Linux. No SDK registration or change upstream is needed.

The [integration diagram](architecture.md#integration-overview) follows
the image and result across the VM boundary. With a managed guest you
do not log in, clone the repository or copy the checkout into QEMU.

## Bring your own tests

Keep your Dockerfile, scripts and CI configuration in your project.
The commands below assume the Nix launcher. With Docker alone follow
the [archive example](docker.md) or [Windows instructions](docker.md#windows-and-docker-desktop).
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

## Adapt your current test

1. Build your project in its usual Linux test image. Install libraries
   before the VM starts, including the PC/SC client library for card tests.
2. Run an existing test that discovers one key. If you have a device
   selector, use the [provided paths](environment.md). Avoid hard-coded
   reader names and `/dev/hidraw0`.
3. Keep the verdict in your application. For example, check the selected
   applet's status or verify the assertion using the registered public key.
   Return a nonzero exit if the required checks do not run.
4. Save only the reports you need. Run once with a fresh device and
   once with the state your application expects. Inspect
   [the launcher's summary](results.md) as well as your test output.

Start with a two-file [Python client](project.md) or
[C client using libfido2](c-client.md).
For a local command use `rs-key-lab with-key -- make test`.

## Attach to your workstation

Select the USB client for [Linux](linux.md) or [macOS](macos.md).
Both support a command in the current directory and a persistent key.

## Control a touch

[Use two terminals](presence.md) to acknowledge a button request, or
[follow the display prompts](sign-in-cli.md) when the key has a screen.

## Attach to your own VM

[Export the key to QEMU](external.md) if you supply the OS, for example
to test device discovery in early boot.
