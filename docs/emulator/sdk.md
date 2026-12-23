<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# RS-Key SDK

Use the [CLI](control.md) to start and stop a key around an existing test.
Use the SDK when the next action depends on a prompt, event or assertion.
For another language the [local control protocol](api.md) exposes the
same owner. Your application still speaks USB through its own client.

Install <a id="python"></a>[Python](sdk/python.md), use [asyncio](sdk/asyncio.md) in an
event loop or install the <a id="typescript-and-nodejs"></a>[TypeScript package](sdk/node.md).
Each language has one SDK and one Device interface. The installed
`rsk-emu` executable is a separate prerequisite. The base packages
work without a test framework.

Already have a test? [Match calls across languages](sdk/reference.md),
[copy a working example](sdk/operations.md) or
[interpret a status record](sdk/fields.md).

```mermaid
flowchart TD
    Start[Start a key] --> Own[Emulator owns the session]
    Attach[Attach by name or control path] --> Borrow[Borrow an existing session]
    Own --> Device[Device]
    Borrow --> Device
    Device --> End[Return or exception]
    End --> Cleanup{Who started the key?}
    Cleanup -->|This context| Stop[Release input and stop owner]
    Cleanup -->|Another client| Leave[Release client and leave owner running]
```

| Object | What it represents |
| --- | --- |
| `Emulator` | Launch or attach, prepare builds and manage the session lifetime |
| `Device` | Read status and prompts, answer requests, observe events and recordings |
| `Library` | Find or create saved objects in one directory |
| `SavedDevice` | Reference to mutable persistent state. Start it to obtain a live device |
| `Snapshot` | Reference to independent state. Fork a temporary trial or create a persistent copy |

Attaching does not grant exclusive control. A borrowed client can still
change the live key. Reserve input only while needed. See [events and
locators](sdk/input.md), <a id="work-with-a-library"></a><a id="two-attempts-from-one-snapshot"></a>[snapshot examples](sdk/state.md),
<a id="install-only-what-you-use"></a>[API differences](sdk/reference.md), <a id="pytest"></a>[pytest](sdk/pytest.md) and
<a id="playwright"></a>[Playwright](sdk/playwright.md).

## Related tasks

- <a id="check-an-attestation-build"></a>[Check an attestation build](firmware-tests.md)
- <a id="prepare-a-device-build"></a>[Prepare a device build](builds.md)
- <a id="version-matrix-in-your-ci"></a><a id="ci-on-a-workstation-or-a-dedicated-runner"></a>[Version matrix in your CI](ci.md)
- <a id="use-an-existing-usb-test"></a>[Use an existing USB test](existing-tests.md)
- <a id="hand-input-to-another-client"></a>[Hand input to another client](desktop/handoff.md)
- <a id="restore-a-baseline-and-keep-the-evidence"></a>[Restore a baseline and keep the evidence](reproduction.md)
- <a id="multiple-devices-and-recordings"></a>[Multiple devices and recordings](recordings.md)
