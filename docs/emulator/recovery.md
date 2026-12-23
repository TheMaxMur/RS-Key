<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Recover without losing the original state

First identify the saved object and session. If the key is still running
read its status before doing anything that changes storage.

```sh
rsk-emu list
rsk-emu status alice
rsk-emu inspect alice
```

A stopped key has no live status endpoint. Use its library entry and
last recording. Keep a copy of the recording before restarting.

| Symptom | Safe next action |
| --- | --- |
| Window closed or observer lost | Reopen `rsk-emu attach alice`. Check the same session and wait for an abandoned lease to expire |
| SDK launched the device and exited | Check whether supervised cleanup already removed the owner. Only a saved key or explicit store preserves changes |
| USB disappeared | Close the stale application handle. If the owner is healthy, reconnect and wait for a fresh path |
| Worker fault | Check `fault` and the last request. If advertised, use `restart` and reopen USB. Recordings can be incomplete |
| Owner died | Look for `interrupted`. Preserve state before starting it again |
| Store reserved or busy | Check other clients and private endpoints. Never delete a lock to force another writer |
| Name already exists | Compare stable IDs. Use a new name to preserve both copies |
| Export failed | Keep the source, verify free space and permissions, then use a new destination. Treat a partial archive as private and unusable |

## Preserve an interrupted key

When there is no active owner and the library shows **Interrupted**,
save a copy in its current condition. The warning below followed the
loss of a foreground owner. Neither the stored key nor its snapshots
had been deleted.

[![Interrupted status and previous session warning on the stopped Alice key](../images/emulator/interrupted.png)](../images/emulator/interrupted.png)

```sh
rsk-emu snapshot create alice after-interruption
rsk-emu start alice
rsk-emu status alice
rsk-emu events alice --after 0
rsk-emu stop alice
```

Check for `previous-session-interrupted`. A clean stop clears the
warning. The Library should now show **Stopped**. Refresh the list
before deciding which copy to use.

[![Alice back in the Stopped state after a clean start and stop](../images/emulator/recovered.png)](../images/emulator/recovered.png)

To rehearse the interruption, use a throwaway library. In one terminal
run `rsk-emu create alice`, then `rsk-emu serve --device alice --export-only`.
Once `rsk-emu status alice` succeeds in a second terminal, force quit
only that foreground test process using the OS process manager. With
no importer this exercises owner recovery without interrupting USB I/O.
Inspect `rsk-emu list`, then follow the preservation steps above. For
a driverless restart use `rsk-emu start alice --export-only`.

An interruption snapshot can include interrupted writes.
If the application disagrees with the device, try a disposable copy
of an earlier [known-good snapshot](snapshots.md). On a missing build,
ambiguous identity or uncertain state-changing command, stop and
establish what succeeded first. Never resend a PIN change just because
its reply was lost.
