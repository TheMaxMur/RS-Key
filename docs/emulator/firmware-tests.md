<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Check a specific firmware build

A build can advertise an algorithm, issue a credential for it and still
fail when the application checks the signature. This exercise runs the
same registration and sign-in checks against a Native worker and a
Picoem firmware image. It uses two build IDs so you can repeat a failure
without guessing which features were active.

For a browser or a smart card application, use [an imported key](integrations.md).
For a specific ELF or a direct command, use the [protocol harness](protocol-tests.md).
The [bootloader tests](#virtual-bootloader-and-mass-storage) need an isolated
Linux guest.

## Attestation profiles

Start with a button board. The example uses a private USB/IP client on
loopback and disposable keys. You need the cfb-Key checkout and `cfbk-emu`
on your path. The development shell supplies the build tools and Python
dependencies. No host USB import or physical key is involved.

[![Build a worker and an ELF from one profile. For each build read GetInfo, then register and sign in on a fresh key. An Ed25519 credential uses a separate ES256 registration signer.](../images/emulator/attestation-flow.svg)](../images/emulator/attestation-flow.svg)

### Build once and save both IDs

From the checkout root, run `mkdir -p target` and save the following
as `target/self.toml`. The first and last features expose additional
choices to the client. The middle one changes how the two ML-DSA-87
variants attest registrations.

```toml
version = 1

[build]
features = ["advertise-pqc", "pqc-self-attestation", "composite-pqc"]
```

Run these commands from the repository root in a POSIX shell.

```sh
nix develop
profile=target/self.toml
cfbk-emu profile validate "$profile"
cfbk-emu doctor --build --backend both --source . --profile "$profile"
cfbk-emu build --source . --backend both --profile "$profile" > target/attestation-builds.json
```

Check that the build exited successfully. The file contains
`native.build_id` and `picoem.build_id`. Keep it alongside your results.
The IDs refer to entries in your [local build cache](builds.md).
Keep the same emulator home for the next command. If the Cargo
dependencies are already available, you can add `--offline` to both
`doctor` and `build`.

### Check the advertised list, registration and login

Save the script as `target/check_attestation.py`. In the same shell,
add the checkout's SDK, host tools and test client to the Python search
path. Keep the entries set by the development shell.

<details id="check-attestation-py">
<summary><code>check_attestation.py</code> — verify the algorithms and signed responses on both builds</summary>

```python
"""Inspect the two builds from self.toml, then run the repository's RP checks."""

import argparse
import json
from pathlib import Path
import subprocess
import sys

from fido2 import cbor
from cfb_key import Emulator
from scenarios.emulated_hid import Key


def advertised(backend, build_id):
    with Emulator(backend=backend, build_id=build_id, offline=True,
                  export_only=True, auto=True) as device:
        with Key(device.status().export_port) as key:
            reply = key.exchange(0x90, b"\x04")
            if not reply or reply[0] != 0:
                raise RuntimeError("GetInfo failed")
            info = cbor.decode(reply[1:])
            return [entry["alg"] for entry in info[10]]


def check(backend, build_id):
    algorithms = advertised(backend, build_id)
    print(backend, "GetInfo", algorithms, flush=True)
    result = subprocess.check_output([
        sys.executable, "-m", "scenarios.attestation_run",
        "--backend", backend, "--build-id", build_id,
    ], text=True)
    print("credential   policy   signer   registered   authenticated")
    rows = [json.loads(line) for line in result.splitlines()]
    if not rows:
        raise RuntimeError("No registration results")
    for row in rows:
        credential, policy = row["credential"], row["policy"]
        signer = row["signer"] if row["signer"] is not None else "-"
        registered, authenticated = row["registered"], row["authenticated"]
        print(f"{credential:>10}   {policy:>6}   {signer:>6}   "
              f"{str(registered):>10}   {str(authenticated):>13}")
        if credential not in algorithms or not registered or not authenticated:
            raise RuntimeError(f"Check {backend} credential {credential}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("builds", type=Path, help="JSON from cfbk-emu build --backend both")
    args = parser.parse_args()
    builds = json.loads(args.builds.read_text(encoding="utf-8"))
    for name in ("native", "picoem"):
        check(name, builds[name]["build_id"])
```

</details>

```sh
export PYTHONPATH="tools:tests/compat:tools/cfb-key-sdk/python/src:${PYTHONPATH:-}"
python target/check_attestation.py target/attestation-builds.json
```

The script reads `GetInfo`
from one key, then starts the repository's test relying party (RP) with
a fresh key from the same build. The RP checks the registration statement,
keeps the public key and verifies the next assertion with it. The script
runs Native first, then Picoem.

[![Native lists twelve algorithms. All eleven registration and login pairs pass, including the final request without attestation.](../images/emulator/attestation-rows.png)](../images/emulator/attestation-rows.png)

On this checkout each backend returned 12 advertised algorithms and 11
test rows. The runner selected ten distinct algorithms, skipped `-35`
and `-36` and tried `-48` a second time with a different policy. Require
a zero exit status and both result columns to read `True` for every row.

| Credential | What to look for |
| --- | --- |
| `-8` | The Ed25519 credential receives a `basic` statement signed with ES256 (`-7`). Login uses the registered Ed25519 key. |
| `-50` and `-57` | Both use `self` with this profile. Remove `pqc-self-attestation` in a copy and rebuild to check the default `basic` policy for these variants. |
| `-48` | The first registration uses `self`. The final request asks for `none`, so there is no attestation signer. The RP still checks the login signature. |

### Inspect one result

For the individual JSON rows, replace `BUILD_ID` with the Native ID
from the saved file. To inspect the firmware image use `--backend picoem`
with the Picoem ID. This starts a new trial.

```sh
python -m scenarios.attestation_run --backend native --build-id BUILD_ID
```

Here are selected fields from the Ed25519 row. `issuer_trusted` reports
the issuer check separately. A verified login alone says nothing about
whether the RP trusts a certificate issuer.

```json
{
  "credential": -8, "policy": "basic", "signer": -7,
  "issuer_trusted": false, "uv_required": false,
  "registered": true, "authenticated": true
}
```

If the columns differ, check the selected backend, build ID and enabled
features first. Compare with the [FIDO guide](../guides/fido2.md) and
[attestation policy](../guides/attestation.md). A rejected registration
can leave a credential on the key. Use fresh storage for each trial.

For a matching touchscreen build, pass `--display` to the individual
runner for confirmation or `--display-uv` for verification on the device.
Run them separately. For issued statements, follow the
[enterprise enrollment instructions](../guides/attestation.md#enroll-a-post-quantum-enterprise-key).
The extended test transport requires explicit support on both sides.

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
[image suite](protocol-tests.md#image-laboratory).
An ordinary build can ask for confirmation. In our first run the
request returned `APDU 001f0100: 6985, expected 9000`. The failure
happened before any ROM transfer. We repeated the run with a partitioned
`no-touch` test image. Keep that image inside the test environment.

In a previous run the Linux ARM64 guest ran kernel 6.18.59 with a virtual USB/IP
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
