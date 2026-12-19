<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Verify a sign-in on screen

Save [check.py and its Dockerfile](project.md#save-the-application) in an
empty directory. Add [display.toml](profiles.md#use-the-screen). Open a
terminal in this directory. The client registers
a credential for `lab.example`, signs a fresh challenge and checks the
signature. It runs in the guest with python-fido2.

Use the [UI launcher](install.md#nix-launcher). On Linux you need a
graphical desktop. On macOS start Docker first. The window stays on
your Mac. If you already installed it, skip the first command.

```sh
nix profile install github:TheMaxMur/RS-Key#rs-key-lab-ui
rs-key-lab exec -- python3 -c "$(cat check.py)"
```

Look for `Verified assertion`. The standard key accepts a button touch
automatically. To try the same client in its own container, run

```sh
docker build -t my-fido .
rs-key-lab run my-fido
```

## Set up the display key

The `display.toml` file asks for a FIDO PIN called `login`. Create
a private file outside the example directory. On an existing file,
check that only your account can read it.

```sh
mkdir -p -m 700 ~/.lab
(umask 077 && touch ~/.lab/test.toml)
chmod 600 ~/.lab/test.toml
```

Edit `~/.lab/test.toml`, replacing the placeholder with eight disposable
test digits. Keep the quotes to preserve leading zeros.

```toml
login = "<your eight test digits>"
```

Keep this PIN separate from any real key. Prepare both devices once.
Use a new directory each time you prepare a pair.

```sh
rs-key-lab --backend both --profile display.toml --secrets ~/.lab/test.toml prepare ~/.lab/ready
rs-key-lab --restore ~/.lab/ready --ui exec -- python3 -c "$(cat check.py)" uv
```

[Follow the actual screens](window.md) as the client runs.

1. Wait for **Touch sensor ready**. Choose **Continue without PIN** if
   prompted. This skips the local screen lock. The FIDO PIN is already set.
2. Read the host access prompt, hold to approve, enter the FIDO PIN
   on the keypad and save the registration.
3. Approve access again, enter the PIN and hold to confirm sign-in.

| First host request | Save registration | Sign in |
|:---:|:---:|:---:|
| [![Approve the host](../images/lab-access.png)](../images/lab-access.png) | [![Save the lab.example credential](../images/lab-save.png)](../images/lab-save.png) | [![Approve sign-in](../images/lab-confirm.png)](../images/lab-confirm.png) |

The client must print both `Verified on-device UV` and `Verified assertion`.
It asks the key to verify the user twice and checks the RP ID and both
UP and UV flags. To see a refusal, run it again and decline the first
access request. Expect a nonzero exit without a verified assertion.

To boot the firmware on picoem, repeat with

```sh
rs-key-lab --backend picoem --restore ~/.lab/ready --ui run my-fido -- uv
```

Each run gets a copy of the prepared key. On picoem the first frame can
appear before the sensor is ready. Keep the pointer on the button until
the hold indicator completes. You can also [use a terminal](sign-in-cli.md).
