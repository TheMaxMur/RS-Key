<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Find the right key in the desktop

Open `cfbk-emu`. If the key is already running, select its name in
the sidebar. If you stopped a saved key, open **Library → Devices**
and choose **Start**. Use **New key** when you want a separate device.

## Choose where the next registration will live

[![New key at 1024 by 768. Keep in library after stopping is clear and the bottom action is Start key](../../images/emulator/narrow.png)](../../images/emulator/narrow.png)

| You want to… | In **New key** | When you stop |
| --- | --- | --- |
| Try a site once | Leave **Keep in library after stopping** clear. Leave **Store** empty and choose **Start key** | The temporary key disappears |
| Sign in again tomorrow | Name the key `alice`, check **Keep in library after stopping** and choose **Create and start** | The saved key keeps its credentials |
| Prepare a device before attaching it | Check the same box and choose **Create** | The new key appears stopped in **Library** |

For the [first sign-in](../first-key.md), leave **Native** selected
and both automatic confirmation and **Touchscreen board** off.
At 1024 × 768, scroll inside the form to reach **Device version & build**.
The bottom line summarizes the settings you are about to start.

If creation succeeded but connection failed, open
[**Library → Devices**](../../images/emulator/library.png) and look for the
stopped key. Check the USB client, then retry **Start** on that device.
Creating a second blank key would leave your credentials on the first.

## Work with two keys

With `alice` running, start a temporary second key from a terminal.

```sh
cfbk-emu start --name observer --export-only
```

Leave its export unattached. Ask the [local site](../first-key.md)
to register a credential on `alice`. You should now see two rows but
only one connection.

[![Saved alice awaits confirmation on attachment 1. Temporary observer is exporting and the sidebar counts one connected key](../../images/emulator/workspace.png)](../../images/emulator/workspace.png)

Read the window from left to right.

1. **Sidebar** groups keys by storage. Here `alice` is saved and
   `observer` is temporary. **Check USB client** checks the host
   helper. **Available** alone tells you nothing about which key your
   application opened.
2. **Header** identifies the selected key, backend, board and
   attachment. Click `observer`. **Exporting** means it is waiting
   for a USB consumer. It has its own event stream.
3. **Prompt** belongs to the selected key. Switch back to `alice`.
   Check its name and request number in the banner before you
   [answer](input.md). Switching rows leaves the other key running.
   Each key remembers its tab and selection.

If you started the extra key for this exercise, stop it with
`cfbk-emu stop observer`. This leaves `alice` running.

## Find the detail you need

| Question | Where to look |
| --- | --- |
| What does the key need from me? | **Workspace** shows the physical button or firmware screen. The banner remains visible across tabs |
| What did the browser send? | From **Session events**, choose **Open inspector** or go to [**Events**](events.md). Select a row to compare both sides of the exchange |
| Which build and USB interface opened? | [**Device & build**](../../images/emulator/id.png) shows the session, interfaces, revision, features and build ID. Click a value to copy its full text. A detached export can have a port with no local reader |
| How do I keep a failure for later? | In [**Tests & recordings**](../recordings.md), start recording before reproducing it. Finish the recording, then use **Open recording** in the sidebar |
| Can I repeat a disconnect? | Start or cancel a reconnect series in **Tests & recordings**. Check the application after each new attachment |
| Why is input disabled? | Check **Actions** for a [controller or paused test](handoff.md). For a display, also check whether the screen is asleep |
| Where are copies and snapshots? | Open [**Library**](../library.md). Check the device ID before copying, renaming or deleting a saved key |

## Leave the key running or stop it

Closing the window leaves the owner running. Open `cfbk-emu` again or
run `cfbk-emu attach alice` to return to the same running key.

Use **Disconnect** to simulate removal and **Connect** to attach again.
**Restart** boots the worker again. After either operation,
[reopen the USB handles](../connections.md#compare-a-local-detach-and-reconnect).
On a temporary key, **Actions → Restore initial state** discards your
changes and starts over.

To finish, choose **Actions → Stop**. Check the name **and** the storage
warning before confirming. This last screenshot is from a separate run
with a **temporary** `alice`. Choose **Cancel** if you still need it.

[![Stop confirmation for temporary alice warns that its state will be deleted and offers Cancel or Stop](../../images/emulator/stop-check.png)](../../images/emulator/stop-check.png)

A saved key's dialog says its store will remain on disk. After stopping,
look under **Saved keys** for **Stopped**. Start that same device next
time to reuse its passkeys.
