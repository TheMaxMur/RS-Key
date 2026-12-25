<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# cfb-Key SDK

When your test clicks **Sign in**, the SDK can wait for the key to
request a touch and press the virtual button. Your application talks to
the key over USB as usual. Check the signed-in user to verify the result.

If you only need a key for the duration of a test, start one with
[the CLI](existing-tests.md). For a test that decides when to touch,
disconnect or take a snapshot, use the SDK. Other languages can talk to
the same process through the [local Control API](api.md).

<a id="install-only-what-you-use"></a>
## Pick a first example

Install [`cfbk-emu`](overview.md#start-here) separately and check
`cfbk-emu --version` from the terminal that runs your test. Start in
the first column if you have no USB/IP driver yet. The last column
runs the same FIDO client in each example.

| Language and first launch | Answer one prompt on a running key | Register and verify a sign-in |
| --- | --- | --- |
| <a id="python"></a>[Python](sdk/python.md) | [Borrow by name](sdk/python.md#borrow-a-running-key) | [Run a subprocess](sdk/python.md#register-and-sign-in) |
| [Python asyncio](sdk/asyncio.md) | [Await a button](sdk/asyncio.md#borrow-a-running-key) | [Watch the client and the key](sdk/asyncio.md#register-and-sign-in) |
| <a id="typescript-and-nodejs"></a>[TypeScript and Node.js](sdk/node.md) | [Join a desktop session](sdk/node.md#join-a-desktop-session) | [Run both promises](sdk/node.md#register-and-sign-in) |

You can also [test USB reconnects with Node alone](sdk/node.md#test-usb-with-node-alone).
The <a id="pytest"></a>[pytest](sdk/pytest.md) and
<a id="playwright"></a>[Playwright](sdk/playwright.md) integrations are optional.

## Who stops the key?

Start a fresh key for a test that must leave the workstation as it found
it. Attach to one you already have open when you want to keep inspecting
it after the test. Both give you a `Device`.

[![Starting a key makes the test responsible for stopping it. Attaching leaves the original owner running when the test closes its client.](../images/emulator/sdk-ownership.svg)](../images/emulator/sdk-ownership.svg)

| What the test needs | Python | TypeScript |
| --- | --- | --- |
| A new session | `with Emulator() as key:` | `const owner = await Emulator.start()` |
| The running key named `alice` | `with Emulator.attach(name="alice") as key:` | `const client = await Emulator.attach({ name: "alice" })` |
| A known control endpoint | `with Emulator.attach(control=path) as key:` | `const client = await Emulator.attach(path)` |
| Cleanup on success or error | Leave `with` or `async with` | Call `await owner.close()` or `await client.close()` in `finally` |

The name belongs to the running session. To share a private endpoint,
pass its control path to the other client. Keep the owner alive until
the client finishes.

**A borrowed key is writable.** A registration made through it stays on
that key. Attaching gives you no exclusive claim on input. A button
action claims input for the action and releases it afterwards. When a
person is also using the desktop, agree [who answers the next prompt](desktop/handoff.md).

## What counts as a successful sign-in?

All three examples launch [check_key.py](existing-tests.md#check-key-py) with
the HID path of their own key. The client asks for a credential for
`example.test`, then signs in with it. The SDK handles two touches.
Here are the events from a Native run with Python.

[![The client sends MakeCredential and GetAssertion over HID. The SDK confirms each button request. The client verifies the assertion with the registered public key.](../images/emulator/sdk-sign-in.svg)](../images/emulator/sdk-sign-in.svg)

The client checks the relying party hash and user presence on both
replies. It verifies the signature with the new public key and a fresh
client data hash. Look for **Signature verified** and a zero exit code.
A `confirmed` event only tells you the key accepted a touch.

[![Python on Native and TypeScript on Picoem both finish with Signature verified](../images/emulator/sdk-login.png)](../images/emulator/sdk-login.png)

This is a direct FIDO2 test. For a browser, check the signed-in user on
[the site](first-key.md#sign-in) as well.

<a id="work-with-a-library"></a>
<a id="two-attempts-from-one-snapshot"></a>
## Keep the right state

| If you need to… | Use |
| --- | --- |
| Register a new credential in each run | A fresh `Emulator` session |
| Reopen the same key tomorrow | A `Library` and a `SavedDevice`. Start the saved device to get a live `Device` |
| Try two outcomes after registration | Take a named `Snapshot` of the stopped saved device. Fork a temporary key per attempt |
| Understand a failure after the test exits | Start with `record` and keep the [recording](recordings.md) alongside the application result |

[Save and restore state](sdk/state.md) shows the library calls in each
language. For an existing test, [match calls across languages](sdk/reference.md),
[look up an operation](sdk/operations.md), [read a status record](sdk/fields.md)
or [wait for a specific request](sdk/input.md).

## Related tasks

- <a id="check-an-attestation-build"></a>[Check an attestation build](firmware-tests.md)
- <a id="prepare-a-device-build"></a>[Prepare a device build](builds.md)
- <a id="version-matrix-in-your-ci"></a><a id="ci-on-a-workstation-or-a-dedicated-runner"></a>[Version matrix in your CI](ci.md)
- <a id="use-an-existing-usb-test"></a>[Use an existing USB test](existing-tests.md)
- <a id="hand-input-to-another-client"></a>[Hand input to another client](desktop/handoff.md)
- <a id="restore-a-baseline-and-keep-the-evidence"></a>[Restore a baseline and keep the evidence](reproduction.md)
- <a id="multiple-devices-and-recordings"></a>[Multiple devices and recordings](recordings.md)
