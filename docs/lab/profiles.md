<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Start with a configured key

A profile is a TOML file in your project. It describes the build and
initial state of a disposable key. You choose the backend and transport
at launch. The same file can initialize native and picoem.

## Start with a PIN

Save `pin.toml` in an empty directory on the host. This profile asks
the FIDO applet to set its PIN using a test input named `login`.

```toml
version = 1

[fido]
pin = { secret = "login" }
```

Create a private file outside the project. These commands create an
empty file if necessary and restrict its permissions.

```sh
mkdir -p -m 700 ~/.lab
(umask 077 && touch ~/.lab/secrets.toml)
chmod 600 ~/.lab/secrets.toml
```

In an editor, set `login` to a quoted string of eight disposable test
digits. Replace the placeholder. The quotes preserve leading zeros.

```toml
login = "<your eight test digits>"
```

Save this as `pin_status.py` next to `pin.toml`. The program asks the
key what it advertises. Only the launcher needs the private file.

```python
import os
from fido2.ctap2 import Ctap2
from fido2.hid import open_device

with open_device(os.environ["RSK_LAB_HID"]) as key:
    print(Ctap2(key).info.options["clientPin"])
```

Use [Docker alone](docker-profiles.md) or run the program with the Nix launcher.

```sh
rs-key-lab --profile pin.toml --secrets ~/.lab/secrets.toml exec -- python3 -c "$(cat pin_status.py)"
```

Expect `True`. A PIN is configured. To show that your program can
authenticate, [verify a signed operation](verification.md). For a clean
key repeat the command without `--profile` and `--secrets` and expect
`False`. On Linux you can omit the file and type the secret at a terminal.

## Reuse a starting point

A profile on the command line prepares a fresh device. For a test suite,
[prepare and restore a pair](prepare.md) once. To keep mutations between
commands use a [working store](storage.md).

## Choose features

A profile can request a board or extra Cargo features. See [choosing
builds](builds.md) for caching, offline use and custom binaries.

## Use the screen

Save this as [display.toml](https://github.com/TheMaxMur/RS-Key/blob/develop/tools/lab/examples/python-fido/display.toml). The same `login` input now also works on the
keypad. You need the [window launcher](install.md#nix-launcher) or a
[terminal controller](sign-in-cli.md).

```toml
{{#include ../../tools/lab/examples/python-fido/display.toml}}
```

```sh
rs-key-lab --profile display.toml --secrets ~/.lab/secrets.toml --ui shell
```

Wait for the guest prompt and **Touch sensor ready**. Choose **Continue
without PIN** to skip the separate local lock. Exit the shell with `exit`.
For an actual registration follow [sign in on screen](sign-in.md).

## Other settings

[Profile reference](profile-reference.md) lists the available FIDO, local
lock, PIV, OpenPGP and OATH settings. Start with one applet. Add another
when your test needs both.
