<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Share a key between clients

Use `Session.with_key` when the command owns the test. Use an environment
when a second application should see the key that the first one registered.
Configure [Linux USB/IP](linux.md) or [MacUSBIP](macos.md) first.

## Keep the USB device attached

Save your application's registration and login tests in the same project.
Run the controller there. Both commands inherit its working directory and
the selected key's `RSK_LAB_HID`. Have the client open that exact device.
Other physical and virtual devices can still be visible to the OS.

```python
from rs_key_lab import Lab

with Lab().environment() as env:
    key = env.add_key("primary", backend="native")
    assert env.run(["python", "register.py"], key="primary") == 0
    assert env.run(["python", "login.py"], key="primary") == 0
```

The commands must share their relying party's registration data. Verify
the signed response in `login.py`. A connected key says nothing about
the result of an application request. When you need manual input use
`manual=True`, `env.start(...)`, answer the request on `key`, then check
the returned child's exit code. Exiting the context stops remaining
clients before detaching its keys. Use a fresh environment for each test.

## Compare two keys

```python
from pathlib import Path
from rs_key_lab import Lab, expect

with Lab().environment() as env:
    a = env.add_key("A", manual=True, trace="on", artifacts=Path("reports"))
    b = env.add_key("B", backend="picoem", manual=True)
    with a.expect_event("disconnected"):
        a.disconnect()
    expect(b).to_be_ready()
    with a.expect_event("ready"):
        a.connect()
    expect(a).to_be_ready()
    print(a.trace)
```

The name lasts for this environment. A reconnect changes the attachment
number and can change the HID path. Start a new operation with the new
path. Never reuse a pending request across that boundary. Select a key
explicitly when starting a client in a multi-key environment. An
application that enumerates all keys sees both. For independent PC/SC
selection check [the host restrictions](compatibility.md) first.

`backend="both"` in a Session runs the same command **in sequence**.
For repeatable initial state give each key its own `restore=Path(...)`
copy of a [snapshot](storage.md). Reusing a writable store shares state.

## Disconnect during an operation

Schedule the disconnect **before** starting your client. This example
requires a manual key and a client that waits for presence.

```python
from rs_key_lab import after

with after(key, "waiting", "disconnect", delay=0.1) as pending:
    child = env.start(["python", "register.py"], key="primary")
    pending.wait(30)
print(pending.transition)
assert child.wait(timeout=30) != 0
key.connect()
```

Check your client's specific error as well. The transition records
elapsed host monotonic seconds from receipt of the event, including
the action. The delay bounds the earliest start. The action must be
advertised by the owner and still target the same attachment. Start
a new registration explicitly after recovery.

## Run several processes in a single Linux guest

```python
from rs_key_lab import Session, expect

with Session(backend="both") as session:
    run = session.exec_many([["uname", "-m"], ["ls", "/dev"]])
    for result in expect(run).to_succeed():
        print(result.backend, result.stdout.decode())
```

The guest runs argument lists in order and stops at the first failure.
Each backend gets one VM and one combined result. Send the whole batch
up front. The VM closes when the batch ends. For an interactive guest
use [shell](commands.md). For clients with your own dependencies use
[an image](project.md).
