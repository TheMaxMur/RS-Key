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

### Verify the fixture before writing

The scripts start a Picoem process and ask its firmware to enter
BOOTSEL. The USB host then sees the ROM device instead of the
authenticator. A blank port list at the start helps you spot a failed
attach. Stop if the guest sees any physical USB device.

Use the `firmware-pt.elf` saved by the
[image suite](protocol-tests.md#picoboot-through-usbip).
An ordinary build can ask for confirmation. In our first run the
request returned `APDU 001f0100: 6985, expected 9000`. The failure
happened before any ROM transfer. We repeated the run with a partitioned
`no-touch` test image. Keep that image inside the test environment.

The Linux ARM64 guest ran kernel 6.18.59 with a virtual USB/IP
controller, picotool 2.3.1 and the ARM cross-binutils. Both scripts
used the same ELF and separate disposable stores.

| Evidence | PICOBOOT | MSC |
| --- | --- | --- |
| Device path | picotool selected the virtual bus and address | The guest exposed a FAT volume |
| Negative control | The protected store rejected a write | A UF2 sector with invalid magic left flash unchanged |
| Successful operation | The runner loaded and verified the firmware | 4,123 blocks written through the guest block device |
| After a cold boot | The enrolled OATH credential still worked | The OATH credential survived the reload |
| After cleanup | No imported ports | No imported ports |

The MSC run also queried picotool 20 times while the volume was
present. The block count depends on the ELF. Do not copy a disk
name from someone else's log.

In each new work directory, read `report.json`. Require `passed` to
be true and the runner to exit zero. Compare `image` and `emulator`
before comparing two reports. A failed transfer can leave a partial
report. Preserve the log for that attempt and use another directory
for the retry.
