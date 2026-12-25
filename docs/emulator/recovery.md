<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Recover without losing the original state

Start with `cfbk-emu list` in the [same library](library.md#where-the-files-live).
Match the saved `id` and name before you change anything. If a PIN change,
registration or reset lost its reply, check what the application and the
key recorded before sending another request.

The **owner** holds the store lock and answers the control API. Its
**worker** runs Native or Picoem. Losing the window, the worker and the
owner calls for three different responses.

[![The owner may hold a private lock, remain available after a worker fault, or leave an interrupted device behind.](../images/emulator/recovery.svg)](../images/emulator/recovery.svg)

| What you find | Where to go |
| --- | --- |
| The key is listed with `process: true` and `fault: false` | [Reattach or check USB](#the-window-or-usb-connection-disappeared) |
| **In use**, `state: "reserved"` | [Locate the owner](#the-key-is-in-use) |
| **Unavailable**, live status has `fault: true` | [Read the events before restarting](#the-worker-stopped) |
| **Interrupted**, no active owner | [Save the current files first](#preserve-an-interrupted-key) |
| **Stopped** | The saved key has no live endpoint. Use `cfbk-emu start alice` when ready |
| Missing row or `unavailable: true` on a saved entry | [Check the library and permissions](#when-to-stop) |

## The window or USB connection disappeared

Closing the desktop leaves the owner running. For a live `alice`,
compare `session` with the one your test used.

```sh
cfbk-emu status alice
cfbk-emu attach alice
```

The same session means you can continue observing. If another client
owns input, wait for it to release the lease or follow
[the handoff procedure](desktop/handoff.md). If an SDK test launched the
owner, its cleanup may already have stopped it. A saved key or explicit
store retains the writes. A temporary session has no library row to reopen.

For a missing USB handle, read `host`, `listening` and `usb` in status.

- **Local key, listening, USB detached.** Close stale handles, run
  `cfbk-emu connect alice` and wait for `ready: true`. Read the new
  `attachment` and reopen the current HID path or PC/SC reader.
- **Local key, USB attached.** Check [the expected interface](connections.md#read-the-status-in-order)
  and its permissions before disconnecting anything.
- **External USB consumer.** With `host: false`, `ready` stays false
  even after import. Reattach from the [consuming OS](external-usb.md).
  Read the current `export_port` after a restart.

A different session invalidates the old event cursor and request tokens.
Start observation again. Check the current prompt before answering it.

## The key is in use

A saved device accepts one writer. The owner can be starting, stopping
or listening on a private `--control` path. In the last case, a normal
`list` can show `reserved` with `process: false` even though the owner
is healthy. The disabled buttons protect the open store.

[![Library shows alice In use and waits for its control endpoint. Start and file actions are disabled.](../images/emulator/reserved.png)](../images/emulator/reserved.png)

Refresh the list. If the launcher used a private path, ask it for the
exact path and run `cfbk-emu status --control PATH` with that value.
Compare `device_id` and `session`. Let the owner finish or stop it
through that same endpoint when the application is idle.

For `device store in use` on an explicit `--store` directory, find the
session that opened that path. Never remove lock files or rename live
directories to force a second writer.

## The worker stopped

If the owner still responds, get the status and the events separately.
On a fresh session these commands include the first event.

```sh
cfbk-emu status alice
cfbk-emu events alice --after 0
```

For a long session, continue from your [last event cursor](reference/events.md#subscribe-before-triggering-the-application).
Keep any [recording](recordings.md) before starting a new one. The
worker failure can leave it incomplete.

[![Unavailable with Restart in the upper right. Event 2 is backend-failed and fault changes to true.](../images/emulator/worker-failed.png)](../images/emulator/worker-failed.png)

Here the owner returned the following fields after its worker exited.
`inspect` also asks for the current prompt. That part can fail with
`backend offline` even when the owner can still return events.

```json
{
  "process": true,
  "state": "fault",
  "fault": true,
  "listening": false,
  "actions": ["status", "events", "stop", "power-cycle", "stop-recording"]
}
```

When `actions` includes `power-cycle`, click **Restart** or run the
commands below. This boots a new worker from the current store.
It keeps the owner session and discards pending input.

```sh
cfbk-emu restart alice
cfbk-emu status alice
```

[![Events in one session show listening, backend-failed, power-cycle and listening again. The key is exporting.](../images/emulator/worker-up.png)](../images/emulator/worker-up.png)

In this export-only run, **#2** records the fault, **#3** the restart
and **#4** the new listener. Check `fault: false` and `listening: true`.
For a touchscreen, finish any startup prompt. For a local application,
wait for a fresh [USB attachment](connections.md#compare-a-local-detach-and-reconnect)
before reopening the device.

## Preserve an interrupted key

When a saved key's owner disappears without closing the session,
the library can show **Interrupted**. Its files may contain an unfinished
write. Preserve them before starting the original.

1. In **Library → Devices**, refresh and check the ID of `alice`.
   Wait for any active owner to release the device.
2. Enter `after-interruption` under **Name** and choose **Save snapshot**.
   Use an unused name for each incident.
3. Open **Related snapshots** and select the new entry. Check **Copied
   from** against the original key ID.

[![The previous session warning on alice with after-interruption entered next to Save snapshot](../images/emulator/interrupted.png)](../images/emulator/interrupted.png)

[![The new after-interruption snapshot refers to alice while the sidebar still marks alice Interrupted](../images/emulator/preserved.png)](../images/emulator/preserved.png)

The equivalent terminal sequence leaves the original stopped.

```sh
cfbk-emu snapshot create alice after-interruption
cfbk-emu snapshot show after-interruption
```

A successful copy preserves the files as found. It cannot tell you
whether the last operation finished. For an uncertain write, choose
**Start temporary copy** and check the applet on the copy first.
Use a read-only check such as [GetInfo](integrations.md#read-fido-capabilities)
for connectivity. To confirm a registration, verify a fresh sign-in
against the matching test account. Stop the copy before starting `alice`.

### Return to the original

Once you know which state to keep, start the original. Here
`--export-only` lets you check the session without attaching USB.
For local application access, omit it.

```sh
cfbk-emu start alice --export-only
cfbk-emu status alice
cfbk-emu events alice --after 0
cfbk-emu stop alice
cfbk-emu list
```

The first start reports `interrupted: true` and
`previous-session-interrupted`. A clean stop clears the marker.
Refresh **Devices** and check for **Stopped** on the same ID.

[![After a clean stop alice retains its ID and the interruption warning is gone](../images/emulator/recovered.png)](../images/emulator/recovered.png)

If the copy fails an application check, keep the interruption snapshot.
Try an earlier [known-good snapshot](snapshots.md#discard-the-first-sign-in)
and its matching application data before replacing any saved state.

### Rehearse an interruption without a USB driver

Use a [new throwaway library](library.md#where-the-files-live) and the
same `CFBK_EMU_HOME` in both terminals. In the first, run a foreground
owner with no USB consumer.

```sh
cfbk-emu create alice
cfbk-emu serve --device alice --export-only
```

In the second, wait for `cfbk-emu status alice` to report `listening: true`.
In the OS process manager, verify the command line and force quit only
the test **serve** process. On Unix, Ctrl+C requests an orderly shutdown
and normally skips the warning. Run `cfbk-emu list` in the second terminal
and follow [the preservation steps](#preserve-an-interrupted-key).

## When to stop

| Symptom | Preserve first, then check |
| --- | --- |
| Name already exists | Compare IDs and choose a new destination. A name match alone cannot identify a previous run |
| No row for a saved device | Check the OS user, library path and launcher environment before creating anything with the same name |
| `unavailable: true` without a live owner | Check directory ownership, permissions and access to the state files. A worker restart needs a live owner |
| Missing build or incompatible artifact | Locate the [matching build](builds.md#pin-the-result). Keep the original archive and store intact |
| Private export failed | Check free space and permissions. Use a new destination. An existing file may belong to a previous export |
| Snapshot integrity failure or missing state files | Leave the files untouched. Work from a separately verified copy |
| Uncertain PIN change or registration | Check the application outcome and available evidence. Avoid repeating a write or spending another PIN attempt to guess what happened |
