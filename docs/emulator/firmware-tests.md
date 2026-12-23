<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Check a specific firmware build

Use [the protocol harness](protocol-tests.md) for transport diagnostics
and [a normal USB key](integrations.md) for the application view.
These exercises use disposable emulated storage. Keep physical devices
disconnected. Never target a real bootloader or real OTP fuses.

## Attestation profiles

Start by checking the [FIDO guide](../guides/fido2.md) and
[attestation policy](../guides/attestation.md). Record the algorithm
list returned by GetInfo. Check the actual registration statement and
verify the login independently at the RP. Advertising an algorithm
does not determine its attestation type.

To exercise the optional ML-DSA-87 self-attestation path, save
`self.toml` in the checkout root.

```toml
version = 1

[build]
features = ["advertise-pqc", "pqc-self-attestation", "composite-pqc"]
```

```sh
rsk-emu doctor --build --backend both --profile self.toml
rsk-emu build --source . --backend both --profile self.toml
```

Copy the build ID for each backend. The test client below uses a
loopback USB/IP host. In the Nix development shell with the
[Python package](sdk/python.md) installed, substitute the actual ID.

```sh
PYTHONPATH="tools:tests/compat:$PYTHONPATH" python -m scenarios.attestation_run --backend native --build-id BUILD_ID
```

Repeat with `--backend picoem` and its own ID. Each output row includes
`credential`, `policy`, `registered` and `authenticated`. With this
profile the local run completed 11 rows on each backend. In particular
`-50` and `-57` reported `self`, `-8` reported `basic`, and the final
`-48` case requested `none`. Verify both booleans and the command exit
status. The feature choice is specific to this exercise.

Use a button board to run this set. With a matching touchscreen build,
`--display` exercises confirmation and `--display-uv` checks verification
on the device. Run these separately.
For issued statements use a matching client and follow the
[enterprise enrollment instructions](../guides/attestation.md#enroll-a-post-quantum-enterprise-key).
The extended test transport requires explicit support on both sides.
A rejected registration can still leave a credential on the key.
Discard the trial after each attempt.

## Virtual bootloader and mass storage

Use the [isolated USB suites](protocol-tests.md#picoboot-through-usbip)
to exercise PICOBOOT and MSC. Check the guest inventory before issuing
commands. The guest must see only the virtual target. Preserve the
combined ELF and test logs for comparison. [Testing](../testing.md)
explains where these checks fit alongside host and board tests.
