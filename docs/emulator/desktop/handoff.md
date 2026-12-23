<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Move control between a test and a person

Start a saved key named `alice` in the desktop. Run `rsk-emu status alice`
in a terminal. Both clients see the same session. Reading events needs
no lease. A lease reserves mutations and held input.

```mermaid
sequenceDiagram
    participant Test as SDK
    participant Key as Owner
    participant GUI as Desktop
    participant CLI as Terminal
    Test->>Key: Claim input
    CLI->>Key: Read status
    Key-->>CLI: Controller present
    CLI->>Key: Competing input
    Key-->>CLI: busy
    Test->>Key: Pause and release control
    GUI->>Key: Inspect and answer current prompt
    GUI->>Key: Resume matching pause
    Test->>Key: Read session and prompt again
    Note over Test,Key: Old tokens can be stale
```

With the [Python SDK](../sdk/python.md) installed, run this script in a
second terminal. It borrows the key and waits for you.

```python
from rs_key import Emulator

with Emulator.attach(name="alice") as key:
    key.pause(timeout=120)
    print(key.status().session, key.prompt())
```

[![Paused SDK at an onboarding prompt with Resume in the Actions menu](../../images/emulator/handoff.png)](../../images/emulator/handoff.png)

The pause appears in Events. Use **Actions → Resume** or
`rsk-emu resume alice` after inspecting the key. Firmware and application
deadlines continue during the pause. The example prints the current prompt
and disconnects the SDK. Stop `alice` separately.

A direct API lease expires after 15 seconds without renewal. **Take
control** explicitly revokes a competing controller and releases held
input. Use it only after arranging the handoff. On `busy` wait or ask the
other client to yield. On `stale` read the new state. After a lost reply,
check Events before any further action. [Lease and pause fields](../reference/actions.md).
