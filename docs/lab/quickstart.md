<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# RS-Key Lab

**Just need a key in an existing desktop application?** Start with
[RS-Key Emulator](../emulator/overview.md). Lab adds command execution,
isolated environments, test fixtures and reports. The
[RS-Key SDK](../emulator/sdk.md) also works with your own test runner.

Run your application against a virtual USB security key. The bundled
Linux guest sees a FIDO authenticator, a smart card reader and an OTP
keyboard. You can also [use your own guest OS](external.md). Your
client uses its usual libraries. You can run the same test against the Rust
applets or the board firmware without changing RS-Key.

| Allow host access | Verify the user | Confirm sign-in |
|:---:|:---:|:---:|
| [![Hold to approve host access](../images/lab-access.png)](../images/lab-access.png) | [![Empty FIDO PIN keypad](../images/lab-fido.png)](../images/lab-fido.png) | [![Sign in to lab.example](../images/lab-confirm.png)](../images/lab-confirm.png) |

These are [display key](sign-in.md) screens from the native emulator.
The standard key has a button. Lab answers touch requests automatically
so your first registration can run unattended.

## Try the key

Open a terminal on Linux, macOS or Windows. With Docker Desktop on
Windows, select Linux containers. Run the same command in PowerShell,
Bash or Zsh to start a disposable guest shell.

```sh
docker run --rm -it ghcr.io/themaxmur/rs-key-lab
```

For a Windows walkthrough see [Docker Desktop and PowerShell](docker.md#windows-and-docker-desktop).
You can run the Linux container locally without a separate Linux host.

With Nix, use `nix run github:TheMaxMur/RS-Key#rs-key-lab` instead.
For a guest on a Mac the Nix launcher also needs Docker. See [installation](install.md)
to choose a matching version. If the registry reports `denied` or this
version has not been published, [run a checkout](checkout.md). The Linux
Nix launcher can build and run the guest without a registry image.

**In the guest shell**, ask the key which versions it supports.

```sh
python3 - <<'PY'
import os
from fido2.ctap2 import Ctap2
from fido2.hid import open_device

with open_device(os.environ["RSK_LAB_HID"]) as key:
    print(Ctap2(key).info.versions)
PY
```

Look for `FIDO_2_0` in the list. You just sent a CTAP request over the
virtual HID interface. Type `exit` to shut down the guest. The key goes
away with it. [Register and verify a credential](first-login.md) next.
You need a text editor and a terminal. No checkout or SDK is required.

## Run your project

Keep your project on your workstation. Lab imports a test image and
returns the result. See the [integration overview](architecture.md#integration-overview)
for what crosses the VM boundary.

| What are you testing? | Where to start |
|---|---|
| A command that already runs in Linux | [Guest or host?](commands.md) |
| A C program using libfido2 | [Compile and run the two-file example](c-client.md) |
| A Linux image from Windows | [Docker Desktop and PowerShell](docker.md#windows-and-docker-desktop) |
| Your current test image | [Run a project in Docker or OCI](development.md) |
| A firmware binary or a particular board | [Choose a backend](backends.md) and [build](builds.md) |
| A Linux application expecting a plugged-in key | [Attach to the Linux host](linux.md) |
| A local Mac application | [Attach to macOS without Docker](macos.md) |
| An OS image that needs the key during boot | [Connect your VM](external.md) |
| A test requiring a PIN or physical interaction | [Set up a profile](profiles.md) and [use the window](sign-in.md) |
| An unattended suite | [CLI](sign-in-cli.md), [Python](sdk.md), [pytest](pytest.md), [Node.js](node.md) or [CI](ci.md) |
| A failing run | [Read the results](results.md) and [locate the failure](troubleshooting.md) |

See [how the components fit together](architecture.md) and
[which combinations work](compatibility.md). Use disposable test data.
A copy of a key's store includes its identity.
