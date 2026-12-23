<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Repeat from a saved registration

Start the [local site](first-key.md). In an empty library run
`rsk-emu create alice` and `rsk-emu start alice`. Register once, sign
out if needed and **keep the server running**. Leave its Reset button
alone. Stop the key and make a named snapshot.

```sh
rsk-emu stop alice
rsk-emu snapshot create alice enrolled
rsk-emu snapshot show enrolled
rsk-emu start --snapshot enrolled --name trial
```

[![Branch a saved device into a snapshot and two independent test keys](../images/emulator/state.svg)](../images/emulator/state.svg)

[![Snapshots of alice lists enrolled while a disposable key called trial is exporting](../images/emulator/related.png)](../images/emulator/related.png)

In **Library → Devices**, select **alice → Related snapshots**. The
filter shows only snapshots of Alice. Use **Show all** to clear it.
Select **enrolled** and use **Save note** to label a known baseline.
Here the temporary key is waiting for an external importer. For a local
browser use the command above and check for **Connected**.

Sign in as Alice and check **Signature verified**. Sign out and run
`rsk-emu stop trial`. Start another trial from `enrolled` to repeat.
Only the copy changes. For a permanent branch use
`rsk-emu create spare --snapshot enrolled`. Connect only one copy per host.
Copies can share both the USB identity and credentials.

## In the desktop

In **Library → Devices** select the stopped key, enter `enrolled` and
click **Save snapshot**. **Related snapshots** filters the list.
In **Snapshots** use **Start temporary copy** or name a permanent copy
and choose **Create copy**. A live snapshot can briefly disconnect
USB and restart the worker. Finish prompts and release external
consumers first.

## Restore deliberately

```sh
rsk-emu snapshot describe enrolled "Alice after registration"
rsk-emu rename alice original
rsk-emu restore original --snapshot enrolled --yes
rsk-emu snapshot list
```

In the desktop select **Restore to named device** and verify the target.
Restore replaces a stopped device's state and creates a backup of its
previous state. Keep the backup until you confirm the result. Renaming
or deleting the source device leaves its independent snapshot available.
Delete the snapshot separately with `rsk-emu snapshot delete enrolled --yes`.

For an unnamed directory baseline, use `rsk-emu prepare seed --profile pin.toml`
and `rsk-emu start --restore seed`. To copy an existing managed store,
stop it and use `rsk-emu snapshot seed --store PATH` with an unused
destination. `restore` without arguments resets a running disposable key
to its initial state. It cannot reset a persistent store this way.

The RP's database, browser state and session cookies live outside the
snapshot. A server that tracks signature counters can reject an older
copy. Restore its test data separately or isolate accounts per attempt.
[Record what happens](recordings.md) without sharing the snapshot.
