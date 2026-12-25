<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Move control between a test and a person

You can open **Events** while a test controls a key. To give a person a
turn at the controls, the test needs to **release input**. To keep the
test from running ahead while you inspect the key, **pause** it.

| Action | What changes | What stays live |
| --- | --- | --- |
| Enter `with key.control()` | The SDK reserves input and renews the lease | Other clients can read status and events |
| Leave the block | The SDK releases input | The test continues to its next line |
| Call `key.pause()` | The test waits for a matching resume | The current lease, USB traffic and firmware timers |
| Choose **Actions → Resume** | The waiting test can continue | Whoever holds input still holds it |

A pause **inside** `with key.control()` leaves the SDK in control.
Even after you click **Resume**, a competing write still returns
`busy` until the SDK yields. For a planned handoff, put the pause
**after** the block.

## Try it with two terminals

In terminal A, start a temporary key. This exercise uses the control
connection only. No USB client or credentials are required. Pick another
name throughout if you already have an `alice`.

```sh
cfbk-emu start --name alice --export-only
```

Open the desktop with `cfbk-emu`, select **alice → Events** and leave
the window open. With the [Python SDK](../sdk/python.md) installed,
save this as `handoff.py` and run `python handoff.py` in terminal B.
Use an interactive shell with `CI` unset. The SDK disables interactive
pauses when `CI` has a nonempty value.

```python
from cfb_key import Emulator

with Emulator.attach(name="alice") as key:
    with key.control():
        input("Try a CLI step now, then press Enter here. ")

    key.pause(timeout=120)
    with key.control():
        print(key.status().session, key.prompt())
        print("Step", key.step())
```

### 1. Check who holds input

Leave terminal B at its first prompt. Open **Actions**. In this session
event **#2** changed `controller` from `null` to `python`. Leave
**Take control** alone for now.

[![Event 2 shows the Python claim, the controller change and the Take control action](../../images/emulator/input-lease.png)](../../images/emulator/input-lease.png)

In A, try a read and then a write.

```sh
cfbk-emu status alice
cfbk-emu step alice
```

Status works. The second command should fail with `busy` and
`input belongs to another controller`. A step marks the timeline, so it
requires permission to change the session.

### 2. Yield and resume

Press Enter in B. Look for **control-released** followed by **pause**.
Select the pause row. Here `controller` is already `null` and
`control_epoch` is 2. You have 120 seconds to inspect the key.

[![Event 3 releases control before event 4 pauses the test. The Actions menu offers Resume](../../images/emulator/resume-test.png)](../../images/emulator/resume-test.png)

Choose **Actions → Resume** or run `cfbk-emu resume alice` in A. Use
one of them once. In B, expect the session ID, an empty prompt on this
idle key and a step number. In the [finished timeline](../../images/emulator/returned.png),
**#5** resumes the test, **#6–#8** show the new claim, step and release.
Here Python printed `Step 7`. Search for `#7` to find that marker.

[![Python claims input, the CLI gets busy, Python releases and pauses, the desktop resumes and Python records a step](../../images/emulator/control-handoff.svg)](../../images/emulator/control-handoff.svg)

The script borrowed the running key. After it exits, stop the temporary
key with `cfbk-emu stop alice` in A.

## When a person answers a live prompt

You can [open Actions during a prompt](../../images/emulator/handoff.png)
to inspect the screen. If you only need to look, leave the prompt
unchanged and resume. If you answer it, the prompt the test was waiting
on may already be gone.

In the [denied sign-in](events.md#follow-a-refusal-and-a-retry), Python
paused while the key was waiting. A person chose **Deny**. The client
received CTAP `27` and Python raised `StaleRequest`. The first result
describes the sign-in. The second tells the test to discard its previous
input target. Read `key.status()` and `key.prompt()` again. Let the
application start a new attempt before answering.

| Symptom | Next action |
| --- | --- |
| `busy` | Check **Actions** for the controller. Have it exit its control block. Python renews every 5 seconds. An unrenewed lease expires after 15 seconds |
| An abandoned client is still holding input | **Take control** revokes its lease and releases held input. Check the current prompt again before acting |
| `stale` on resume | Check the session, USB attachment, request and pause ID. A disconnect or a different pause can also invalidate the wait |
| No reply after an action | Inspect **Events** and the application before deciding what to do. Sending the same input again could answer a new request |

See [control actions](../reference/actions.md) for lease and pause
fields and [SDK input](../sdk/input.md) for binding an answer to a prompt.
