<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# cfb-Key compatibility tests

For a host USB check, `standalone.py` takes a public SDK device and
uses its exact HID path with python-fido2. The helper verifies the
registration, assertion, flags, RP binding and signature.

With an installed SDK and launcher, run `python tests/compat/library_check.py`
to exercise saved devices and independent snapshots without a kernel USB
import. For a live host USB test, run `python tests/compat/snapshot_usb.py`.
It registers a credential, deletes the disposable original and verifies
a fresh signed assertion on each of two independent copies.

The Python sync, asyncio and Node checks share the variants and expected
errors in `tools/cfb-key-sdk/contracts/library.json`. To test the installed
packages outside this checkout, copy that file, `library_check.py` and
`library_check.mjs` to a directory with the npm package installed.
Run `python -I library_check.py` and `node library_check.mjs` there.
Each creates temporary libraries, reads real display frames, checks input
ownership, creates a backup during restore and imports an independent snapshot.
The suite checks event deadlines, observes shutdown and rejects incompatible
snapshot options. It resumes and cancels breakpoints locally. With `CI` set
it checks that interactive inspection fails immediately. The Python suite
also cross-checks SDK events against CLI commands and raw Control API replies.

## Guest USB matrix

The runner uses the installed `cfb_key` package and `cfbk-emu` on Linux.
QEMU boots the repository's guest kernel for the target architecture.
The host needs no USB driver. Run from the root of the checkout.

```sh
nix build .#cfb-key-tests-vm -o resources.json
nix build .#cfb-key-tests-smoke -o tests.tar
export CFBK_TEST_VM="$PWD/resources.json"
python tests/compat/check.py smoke --oci tests.tar --out results
python tests/compat/check.py report --out results
```

Add `--transport usbredir` for the second USB path. Build `.#cfb-key-tests`
for external clients and source builds. For suites that request additional
algorithms, prepare the matching emulator builds with
`cfbk-emu build --backend both --features advertise-pqc,composite-pqc`.
For `stack`, pass the matching combined ELF with `--image`. Board
instrumentation and firmware upgrades use `cfbk-emu raw` so they can
inspect the CPU or reuse the same test flash with two different builds.

The Linux jobs in **Emulator and SDK** run `bash tests/compat/smoke.sh tests.tar`
on x86-64 and ARM64 with the installed `cfbk-emu` executable.
Each transport must pass registration, assertion verification and PIV
SELECT on both backends. The jobs run the client PIN matrix separately.
Docker builds the example applications for the guest. The jobs run
`guest-examples.sh` with the installed SDK wheel. Each invocation boots a
VM with a read-only image archive and the selected input files. The application
runner owns parameterization, retries and assertions.

## Regression coverage after the Lab migration

| Earlier scenario | Current entry point | Evidence required |
|---|---|---|
| Command examples, invalid flag combinations | `cfbk-emu` parser and executable | `app/cli_tests.rs` and `tools/emu/tests/owner.rs` check parsing, help, rejected combinations and startup without a desktop. |
| Host attachment, button, panel, profiles, provisioning | `start`, `doctor`, `prepare`, `profile`, Control API v1 | Owner tests and installed SDK checks cover locked state, stale requests, input handoff and independent copies. The ELF display test reads the real framebuffer. |
| Old Python session, asyncio and Node clients | `Library`, `Emulator`, `Device` | Python SDK tests, `node/tests/sdk.mjs` and the shared library checks exercise ownership, bounded waits, failure, cancellation and fresh state per attempt. |
| Session recording and retry | `--record`, pytest and Playwright fixtures | Rust report tests and SDK tests check filtered events, interrupted recordings, links to attempts and retained failure reports. |
| USB/IP, usbredir and smart cards | `smoke.sh`, `uv_check.py` | The guest selects the matching HID and reader. Each transport must complete registration, signed login and PIV SELECT. |
| Reconnect while waiting, cancel, stale input | `guest/examples/sdk` with `usb_check.run` | A replaced request is refused, fresh requests work and cancellation reaps the VM. |
| Guest result, permissions, hotplug and file boundaries | `guest/tests/test_guest.py` and `test_live_nodes.py` | Reject a lost VM even after exit zero, ambiguous readers, symlink exports and stale device nodes. |
| Upgrades, stack and panel capture | `check.py` with `cfbk-emu raw` | Reopen one test store with two builds, collect watermarks or pixels before shutting down the guest. |

The old image wrapper, interactive guest shell and project command runner
have been retired. The guest scripts are private test fixtures. Variables
under `CFBK_TEST_*` belong to this suite. Consumers obtain the selected HID
and reader from device status.

The controller saves report.json and junit.xml. The reader also accepts
Lab 1.x reports.

```sh
python tests/compat/check.py upgrade --oci tests.tar --out migration --backend native \
  --old-build old/bin/cfbk-emu --new-build new/bin/cfbk-emu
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
[emulator window](../../docs/emulator/desktop/input.md) to answer the prompts on the key.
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
