<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Lab backends and commands

Use `native` for a quick check while editing a client. Choose `picoem`
when you need the firmware to boot on an emulated RP2350. To check that
both produce the same result, run the test with `--backend both`.

```sh
docker run --rm ghcr.io/themaxmur/rs-key-lab --backend both test openssh
```

The lab runs each emulator in turn. It compares what the clients observed
and whether signatures verified. Times and signature bytes can differ.

## Pick a test

With Nix, run `nix shell github:TheMaxMur/RS-Key#rs-key-lab` once to put
`rs-key-lab` on your path for this terminal session.

```sh
rs-key-lab test fido2
rs-key-lab test browser
rs-key-lab test cards
```

| Command | What it checks |
| --- | --- |
| `demo` or `test fido2` | Register a credential and verify an assertion with four signing algorithms |
| `test libfido2` | Create and verify credentials and assertions with the command-line tools |
| `test openssh` | Sign a file and log in to a local SSH server with a certificate |
| `test webauthn` | Register and sign in with python-fido2 |
| `test browser` | Register and sign in through Firefox |
| `test piv` | Select PIV and find the key through OpenSC's PKCS#11 module |
| `test openpgp` | Read the card status with GnuPG |
| `test oath` or `test otp` | Exercise the corresponding applet over PC/SC |
| `test cards` | Run all four smart card tests |
| `test all` | Run the standard suite in one session per emulator |

Run `rs-key-lab --help` for the full list. With no arguments the lab
opens a shell. Select one emulator for interactive use.

## Firmware tests

These tests boot a different image, restart the device or inspect the chip.
Run them separately.

```sh
rs-key-lab --backend both test upgrade
rs-key-lab --backend picoem test display
rs-key-lab --backend picoem test stack
```

`upgrade` checks that credentials survive a change of firmware and work
again when the original build returns. It boots each emulator three times.
`display` captures a 240 × 320 frame from the emulated ST7789 panel.
`stack` samples stack usage on both Secure cores and the Non-secure core.

## Options

- `--store DIR` keeps the virtual key between sessions. Start with an empty
  directory. The two emulators keep separate files. The `oath`, `otp`,
  `cards`, `all` and `upgrade` tests require disposable storage.
- `--touch-delay MS` makes the native emulator wait before approving a touch.
- `--clients stable|preview|both` selects the bundled client versions.
  The lab tests both by default. Run `rs-key-lab version` for the exact builds.
- `--timeout SECONDS` sets the time limit per automated boot. The default is 5400.
- `--out DIR` saves [test reports](ci.md) in an empty directory.
