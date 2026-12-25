<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Repeat from a saved registration

Register once as Alice, then sign in from two independent copies.
Use `trial` for a test you want to discard and `spare` for a key you
can reopen tomorrow. Both start from the same snapshot, `enrolled`.

[![The server keeps Alice's public key. The saved key supplies the snapshot. Each copy signs a new challenge.](../images/emulator/state.svg)](../images/emulator/state.svg)

**Keep the site running.** The snapshot captures the key's persistent
state, including credentials, PIN retries and applet settings.
The relying party (RP) keeps its own account record. Browser cookies,
open USB handles and pending prompts stay outside the snapshot.

Without a USB driver you can [test restore and undo](#check-restore-without-usb)
using only the emulator and Python.

## Register a saved key

1. Start the [sample site](first-key.md#start-the-sample-site) with
   `python site.py`. Open [localhost:8765](http://localhost:8765).
   Check for **Alice · no key · signed out**.
2. Use the stopped `alice` from [Key library](library.md) or create one
   with `cfbk-emu create alice`. To use Picoem in a fresh library, run
   `cfbk-emu create alice --backend picoem` instead.
3. Run `cfbk-emu start alice`, then `cfbk-emu attach alice` to see the
   prompts. On Linux, add [`--sudo-usbip`](install/linux.md#set-up-usbip)
   to local starts if needed.
4. Choose **Register** on the site, select the USB security key and
   confirm in the emulator. Wait for **Registered**. Leave the site at
   **Alice · registered · signed out**. Close the emulator window if
   you need the terminal back.

If you registered with a temporary key in the [first exercise](first-key.md),
that registration belongs to that key. Stop it and choose **Reset** on
the disposable site before registering the saved one. Resetting the site
after taking the snapshot would erase the matching server record.

## In the desktop

Stop `alice` under **Actions**. Open **Library → Devices**, select
`alice` and enter `enrolled` in **Name**. Choose **Save snapshot**.

[![The stopped alice key with enrolled entered beside Save snapshot](../images/emulator/save-snapshot.png)](../images/emulator/save-snapshot.png)

Choose **Related snapshots** and select `enrolled`. **Copied from**
matches the device ID on the previous screen. Enter a short reminder
in **Note** and choose **Save note**. Use one line of up to 512 bytes.
Keep PINs and account details out of the note.

[![The enrolled snapshot selected under Snapshots of alice with spare entered for a saved copy](../images/emulator/related.png)](../images/emulator/related.png)

| Button | What to enter in Name | Where the next changes go |
| --- | --- | --- |
| **Start temporary copy** | Leave empty | A disposable session. Check its actual name in the sidebar |
| **Create copy** | A new name such as `spare` | A new saved key, initially stopped |
| **Create and start** | A new name | A new saved key that starts immediately. If attachment fails, find the saved copy under **Devices** |
| **Restore to named device** | An existing stopped key | [Replace its state after saving a backup](#restore-deliberately) |

Connect one copy per host at a time. Copies can have the same USB
identity and credentials. If you need parallel tests, isolate the USB
consumers and the test accounts.

## Repeat in a terminal

These commands start just after registration. Skip creation if you already
saved `enrolled` in the desktop. Use the same library in each terminal.

```sh
cfbk-emu stop alice
cfbk-emu snapshot create alice enrolled
cfbk-emu snapshot describe enrolled "Alice registered on localhost"
cfbk-emu snapshot show enrolled
```

Check `source_id` against the `id` of `alice` in `cfbk-emu list`.
The snapshot has its own ID and a `hashes` map for its files.
The backend and board follow the snapshot. A different profile or
build requires a new key.

### Discard the first sign-in

```sh
cfbk-emu start --snapshot enrolled --name trial
cfbk-emu status trial
```

Wait for `ready`. On the site choose **Sign in**. Approve on `trial`
in the desktop, or run `cfbk-emu touch trial` when prompted. Check
**Signature verified** on the site, then choose **Sign out**.

```sh
cfbk-emu stop trial
cfbk-emu snapshot show enrolled
```

The copy is gone. The snapshot's hashes are unchanged. Repeat the same
start command for a fresh attempt, even if a test changed the copy's PIN.

### Keep the second copy

```sh
cfbk-emu create spare --snapshot enrolled
cfbk-emu start spare
```

Sign in again, approve on `spare` and check the signature. Sign out and
run `cfbk-emu stop spare`. Next time, `cfbk-emu start spare` picks up
the changes made on that copy.

On a test server that checks signature counters, returning to an older
state can produce a counter the server has already seen. Restore the
matching test account data or use a separate account per run. The sample
site verifies the signature and keeps no counter history.

### Where did my snapshot go?

**Related snapshots** filters by the source ID. If you rename `alice`,
the relationship follows its ID. If you delete it, choose **Show all**
in **Snapshots** or run `cfbk-emu snapshot list`. Reusing the name
`alice` creates a different ID.

To rename the snapshot use `cfbk-emu snapshot rename enrolled baseline`.
The copies already created keep working. Use the new snapshot name
in subsequent commands. Delete only the snapshot you intend to remove
with `cfbk-emu snapshot delete baseline --yes`.

## Restore deliberately

Use **Create copy** first if you still need both versions. To put the
existing `spare` back at registration, stop it. In **Snapshots** select
`enrolled`, enter `spare` in **Name** and check the target ID on the
**Replace spare** line. Tick the confirmation box and choose
**Restore to named device**.

[![Restore targets the stopped spare device. Its ID appears directly above the confirmation box.](../images/emulator/restore-target.png)](../images/emulator/restore-target.png)

The equivalent terminal command returns `device`, `backup` and
`cleanup_pending`.

```sh
cfbk-emu restore spare --snapshot enrolled --yes
cfbk-emu snapshot list
```

The emulator checks the backend, board, features, artifact and build ID.
It verifies the copy and saves the previous state of `spare` under
a new `before-…` name before switching the device to the restored files.
The device ID stays the same. If `cleanup_pending` is true, the switch
succeeded but old files may remain. Keep the backup and check storage
before another restore.

[![Previous state saved as before-cf6fc212fcddb37d5c5e while the list still shows only snapshots of alice](../images/emulator/restore-backup.png)](../images/emulator/restore-backup.png)

**To undo**, choose **Show all**. The backup belongs to `spare`, so it
is hidden by the **Snapshots of alice** filter in this capture. Select
the exact name from the message or `backup.name`, verify **Copied from**
against the ID of `spare`, then restore that snapshot to `spare`.
Undo also makes a backup. Verify a fresh sign-in before deleting either.

### Check restore without USB

Save `check_restore.py` below and
[pin.toml](profiles.md#give-alice-a-test-pin) together. With Python 3 and `cfbk-emu` on
your path, run either command.

<details id="check-restore-py">
<summary><code>check_restore.py</code> — exercise restore and undo in a temporary library</summary>

```python
"""Restore a stopped test key and undo the change in a throwaway library."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def check(home, backend):
    env = dict(os.environ, CFBK_EMU_HOME=str(Path(home) / "library"))

    def run(*args):
        return json.loads(subprocess.check_output(["cfbk-emu", *args], env=env))

    def snapshot(key, name):
        return run("snapshot", "create", key, name)["hashes"]

    profile = Path(__file__).with_name("pin.toml")
    run("create", "alice", "--backend", backend, "--profile", profile)
    baseline = snapshot("alice", "with-pin")
    run("delete", "alice", "--yes")

    target = run("create", "spare", "--backend", backend)
    original = snapshot("spare", "blank")
    if original == baseline:
        raise RuntimeError("Expected two distinct starting states")

    result = run("restore", "spare", "--snapshot", "with-pin", "--yes")
    backup = result["backup"]
    if result["device"]["id"] != target["id"] or snapshot("spare", "restored") != baseline:
        raise RuntimeError("The target ID or restored files differ")
    if backup["source_id"] != target["id"] or backup["hashes"] != original:
        raise RuntimeError("Backup does not match the previous target state")
    print("Restored the snapshot after deleting its source")

    undo = run("restore", "spare", "--snapshot", backup["name"], "--yes")
    if undo["device"]["id"] != target["id"] or snapshot("spare", "undone") != original:
        raise RuntimeError("Undo did not recover the original key")
    print("Restored the backup and verified the original files")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backend", choices=["native", "picoem"], nargs="?", default="native")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        check(directory, options.backend)
```

</details>

```sh
python check_restore.py native
python check_restore.py picoem
```

Each run creates a private temporary library. It snapshots a key with
a test PIN, deletes that source, restores the snapshot onto a blank key
and checks the file hashes and device ID. Then it restores the automatic
backup and checks the original files. Expect these two lines on stdout.

```text
Restored the snapshot after deleting its source
Restored the backup and verified the original files
```

The CLI also warns about shared identity on stderr. The script removes
its temporary library on exit. For the SDK equivalents see
[Create a baseline you can use twice](sdk/operations.md#create-a-baseline-you-can-use-twice).

## Can I save a running key?

Yes, for a saved device. The owner disconnects USB, stops the worker,
copies the state and boots the worker again. Finish any prompt, release
buttons and screen touches, and detach an external consumer first.
Close old handles and read [connection status](connections.md) again.
If saving succeeded but restart failed, check `snapshot show` before
[recovering the worker](recovery.md#the-worker-stopped).

## Work with directories

Use new destination paths under a private directory. The first example
prepares a baseline from [pin.toml](profiles.md#give-alice-a-test-pin). The second
captures the stopped [directory store](library.md#when-your-test-already-manages-a-directory)
named `work`. Neither creates a named entry under **Snapshots**.

```sh
cfbk-emu prepare seed --profile pin.toml
cfbk-emu start --restore seed --name trial --export-only
cfbk-emu restore trial
cfbk-emu stop trial
```

```sh
cfbk-emu snapshot copy --store work
cfbk-emu start --restore copy --name trial --export-only
cfbk-emu stop trial
```

Here `--restore` reads a directory at startup. During the session,
`restore trial` resets a disposable key to its starting state and
reboots it. A saved key or writable `--store` has no such reset.
Use [named restore](#restore-deliberately) for a stopped library key.
