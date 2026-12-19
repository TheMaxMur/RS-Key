<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# RS-Key compatibility tests

Build this consumer on Linux for the guest architecture. Install the
[Lab CLI](../lab/README.md) separately.

```sh
nix build .#rs-key-tests -o tests.tar
rs-key-lab --backend both run --oci tests.tar -- fido2
python tools/compat/check.py --oci tests.tar --out results
python tools/compat/check.py report --out results
```

For short CI runs, build `.#rs-key-tests-smoke` instead. It includes the
Python tests and fixtures for FIDO, upgrades, stack, display and vectors.
Use the full image for the other clients and source builds.
The image workflow runs `bash tools/compat/smoke.sh IMAGE tests.tar`.
Each transport must pass FIDO registration and assertion verification
and PIV SELECT with both backends. The first failing transport ends the step.

The image workflow builds each standalone Dockerfile from its own
directory. It runs `lab-examples.sh` outside the checkout with a fresh
Python environment and the wheel's pytest extra. This exercises the
public launcher, automatic plugin discovery and both SDK backends
before the platform image can be published.

The controller uses only the public CLI and files written by this image.
It compares operations on both emulators and writes report.json and
junit.xml. The report reader also accepts Lab 1.x reports.

| Lab 1.x | Test image or controller |
|---|---|
| `demo` | Pass `-- fido2` after the archive |
| `test all` | Run the image with no arguments |
| `test NAME` | Pass `-- NAME` for fido2, pqc, composite, webauthn, libfido2, openssh, browser, cards, piv, openpgp, oath or otp |
| `test upgrade` | Run check.py with `upgrade` for create, classic and restore against a disposable store |
| `test stack`, `test display` | Run check.py with `stack` or `display` and `--backend picoem` |
| `vectors` | Pass `-- vectors` and use the backend's vectors.json as input to `-- replay` |
| `--script` | Supply custom.py in an input directory and pass `-- custom` |
| `--libfido2`, `--openssh` | Supply source trees named libfido2 and openssh in the input directory |
| `--clients` | Pass `--clients stable`, `--clients preview` or `--clients both` to the consumer |

```sh
rs-key-lab --out sample run --oci tests.tar -- vectors
rs-key-lab --input sample/native run --oci tests.tar -- replay
rs-key-lab --input clients run --oci tests.tar -- openssh --clients stable
python tools/compat/check.py upgrade --oci tests.tar --out migration --backend native \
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
[controller](../../docs/lab/control.md) to answer the prompts on the key.
The client requests built-in verification and never supplies a host PIN.
Use `deny-uv` to check an explicit refusal on the confirmation screen.
A timeout or a disconnected session fails this check.

With the SDK installed, run `python tools/compat/uv_check.py tests.tar`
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
