<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Launcher command reference

Run `rs-key-lab --help` or `rs-key-lab -h` for the installed parser. Use a matching launcher and image.
Check `rs-key-lab version` for the runtime capabilities. Put [launcher options](options.md) before the
command. The separator `--` ends launcher parsing. Everything after it
is an argument to your application. Brackets below mean optional text.

## Run a client

| Form | What happens |
|---|---|
| `rs-key-lab [shell]` | Open an interactive Linux guest with one key. Type `exit` to shut it down. |
| `rs-key-lab --guest-channel DIR guest` | [Keep one guest running](commands.md#drive-a-guest-from-a-second-terminal) across commands. |
| `rs-key-lab exec -- COMMAND [ARG…]` | Run a command from the guest system. |
| `rs-key-lab run IMAGE [-- ARG…]` | Export a local Docker image and start it in the guest. |
| `rs-key-lab run --docker-archive FILE [-- ARG…]` | Use a single image saved with `docker save`. |
| `rs-key-lab run --oci FILE [-- ARG…]` | Read an OCI image archive directly. |
| `rs-key-lab with-key -- COMMAND [ARG…]` | Attach the key on [Linux](linux.md) or [macOS](macos.md) for the lifetime of a host command. |

Select exactly one image source for `run`. Arguments replace the image
command and preserve its entrypoint. Guest commands have no interactive
stdin outside `shell`. See [choosing a command](commands.md),
[container examples](development.md) and [exit status](results.md).

## Inspect, build and prepare

| Form | Output |
|---|---|
| `doctor` | Check local runtime files, QEMU and emulator startup options. |
| `version` | JSON with the manifest, hashes and selected builds. |
| `build` | JSON describing each requested build. Resolve missing features through the builder unless offline. |
| `--profile FILE prepare DEST` | A reusable prepared snapshot in a new directory. |
| `--store DIR snapshot DEST` | A copy of an idle working store. |

For a configured device, start with [profiles](profiles.md). For a test
that changes state, read [store and restore](storage.md) first.

## Diagnose a run

| Command | Purpose |
|---|---|
| `doctor host` | Check local USB/IP prerequisites without attaching. |
| `inspect` | Open the inspector on an existing control socket. |
| `show-trace FILE` | Read a local trace archive without the original VM. |
| `--language NAME codegen FILE` | Turn recorded actions into a Python, pytest, CLI or TypeScript draft. |

Read [the trace guide](traces.md) before sharing reports.

## Start and control a device

Start a key on [Linux](linux.md), [macOS](macos.md) or an [external VM](external.md) with a
single backend. Use the same control socket for subsequent commands.
A USB redirection socket carries USB traffic. A control socket carries
[JSON requests](control.md).

| Command | Purpose |
|---|---|
| `device start`, `device serve` | Attach on Linux or macOS in the background or foreground. |
| `--usbredir PATH device export` | Serve USB for your own VM in the foreground. |
| `device status`, `device capabilities` | Read current attachment, interface paths and available actions. |
| `device step` | Record a numbered application step on the owner socket. |
| `--session ID --after N device events` | Poll after the last processed sequence. |
| `device prompt`, `device wait-for-prompt` | Read once or wait for a matching prompt. |
| `device touch`, `device deny` | Respond to a button request where supported. |
| `device approve`, `device select`, `device enter-pin` | Answer a screen request by ID. Use `device deny` to reject where available. |
| `device disconnect`, `device connect` | Detach or reattach an owned port. |
| `device reset`, `device host-reset`, `device power-cycle` | Perform a [supported reset](lifecycle.md). |
| `device cancel`, `device stop` | End a temporary command or a persistent owner respectively. |
| `--control PATH ui` | Open a window on an existing controller with the UI package. |
| `--control PATH service` | Run a separate [command owner](control.md#owner-operations). |

For input examples see [manual presence](presence.md) and
[terminal sign-in](sign-in-cli.md). Actions can vary by socket and
transport. Check `device capabilities` on the current owner.
