<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# RS-Key compatibility tests

For a host USB check, `standalone.py` takes a public SDK device and
uses its exact HID path with python-fido2. The helper verifies the
registration, assertion, flags, RP binding and signature.

The existing Linux guest matrix remains a repository regression fixture.
Its launcher and legacy session tests live here under `guest/` and
`legacy_sdk/`. They are excluded from the emulator and both SDK packages.
Build this fixture on Linux for the guest architecture.

```sh
nix shell .#rs-key-tests-runner
nix build .#rs-key-tests -o tests.tar
python tests/compat/check.py --oci tests.tar --out results
python tests/compat/check.py report --out results
```

For short CI runs, build `.#rs-key-tests-smoke` instead. It includes the
Python tests and fixtures for FIDO, upgrades, stack, display and vectors.
Use the full image for the other clients and source builds.
The image workflow runs `bash tests/compat/smoke.sh IMAGE tests.tar`.
Each transport must pass FIDO registration and assertion verification
and PIV SELECT with both backends. The first failing transport ends the step.

The image workflow builds each standalone Dockerfile from its own
directory. It runs `lab-examples.sh` outside the checkout with a fresh
Python environment and the wheel's pytest extra. This exercises the
guest fixture, installed SDK and both emulator backends
before the platform image can be published.

The guest controller uses the test launcher and files written by this image.
It compares operations on both emulators and writes report.json and
junit.xml. The report reader also accepts Lab 1.x reports.

```sh
python tests/compat/check.py upgrade --oci tests.tar --out migration --backend native \
  --old-build old/bin/rsk-emu --new-build new/bin/rsk-emu
```

Custom client builds take place inside the image. Provide complete source
trees with any required generated files. The VM has no internet access.

## User verification

Run `client-pin` on a fresh disposable button key. It checks a rejected
test PIN, a correct PIN, a PIN change and signed registration and login.
Run `policy-default`, `policy-strong-pin` or `policy-pinplus` on a fresh
key built with the corresponding settings to check the advertised PIN
floor and the outcome of setting the PIN.
For `internal-uv`, prepare a display key with a FIDO PIN. Use the
[controller](../../docs/emulator/control.md) to answer the prompts on the key.
The client requests built-in verification and never supplies a host PIN.
Use `deny-uv` to check an explicit refusal on the confirmation screen.
A timeout or a disconnected session fails this check.

With the SDK installed, run `python tests/compat/uv_check.py tests.tar`
to verify Client PIN results across both transports and both backends.

Use `webauthn-pin --uv required` with a fresh button key to have the
Python client set and supply its own test PIN. Use `webauthn --uv required`
with a prepared display key to request built-in UV. The latter has no
host PIN. Compare the client callbacks and signed flags on registration
and login with `--uv preferred` and `--uv discouraged`. The separate
`browser` suite runs Firefox and can require a browser dialog.

Run `secure-piv`, `secure-openpgp` and `button-ccid` with `--wait-pcsc`.
To exercise CCID independently of the driver, use `--usb` instead and
select `usb-verify-piv`, `usb-verify-openpgp` or `usb-verify-button`.
For `usb-deny-piv` and `usb-deny-openpgp`, decline the confirmation.
Use a display board for all these cases except the two button checks.
Run each case separately so the controller can check the prompt and the
client outcome for that case.
