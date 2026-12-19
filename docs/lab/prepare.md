<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Prepare a pair for repeatable tests

A test suite often needs many copies of one initial state. Prepare the
state once and restore a copy for each test. This also keeps preparation
time out of the measured client run.

## Create the pair

Start in the [PIN profile](profiles.md#start-with-a-pin) directory with
`pin.toml`, a private secrets file and the Nix launcher. Choose a new
destination. This example uses a standard button board.

```sh
rs-key-lab --backend both --profile pin.toml --secrets ~/.lab/secrets.toml prepare ~/.lab/pair
```

```mermaid
flowchart TB
    A["Profile and private inputs"] --> B["Resolve builds"]
    B --> C["Configure fresh native key"]
    B --> D["Configure fresh picoem key"]
    C --> E["Cold start and verify settings"]
    D --> E
    E --> F["Prepared directory and manifest"]
    F --> G["Restore native copy"]
    F --> H["Restore picoem copy"]
```

The launcher processes the backends sequentially. The two branches
produce independent identities. Companion files, including picoem OTP,
belong with the store. Move the entire directory if you need to move it.

## Restore without the secrets file

```sh
rs-key-lab --backend both --restore ~/.lab/pair exec -- sh -c 'echo "$RSK_LAB_BACKEND $RSK_LAB_HID"'
```

Look for `native` and `picoem` with one HID path each. The command can
run again without reconfiguring the keys. Each invocation gets its
original starting counters. To exercise changes across commands, use
`--restore` together with a **new** `--store` on the first run, then
pass only that store. An active session has its own RAM state.

## What preparation checks

The preparation client configures FIDO over CTAP and the card applets
over USB CCID. It enters a device lock on the panel. A second boot
checks the configured lock, FIDO settings, PIV and OpenPGP PINs and
OATH password where requested. For the PIV PUK it checks the change
response without using a recovery attempt. Your test still has to exercise
FIDO verification and any required PC/SC driver.

The manifest records the format, Lab and provisioner versions, board,
features, build hashes and state file hashes. Lab checks the selected
backends against the manifest. A snapshot of just native cannot supply
`both`. If a binary has changed, prepare a new pair for that build.
For an intentional migration use the [ordinary snapshot path](upgrade.md).
Leave the original directory unmodified.
