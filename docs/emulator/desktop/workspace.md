<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Find the right key in the desktop

Choose **New key** to start from a blank board. Leave **Keep in library
after stopping** clear for a disposable run. For a saved device, give it
a name, check the box and choose **Create** or **Create and start**.
If connection fails after creation, find the stopped key in **Library**
and retry **Start** there.

[![New key at 1024 by 768 with storage, backend, profile and USB choices](../../images/emulator/narrow.png)](../../images/emulator/narrow.png)

At this width use the form's vertical scroll area to reach **Device
version & build**. **Start key** acts on the settings in the form.

## Work with two keys

[![One saved key waiting for a touch while a temporary key is exporting](../../images/emulator/workspace.png)](../../images/emulator/workspace.png)

Look at the highlighted row, name and attachment before clicking
**Confirm**. Here the saved key is handling a registration. The second
key was started with `rsk-emu start --name observer --export-only`.
Click a different row to switch. Each key remembers its tab and selection.

| Place | What you can do | Check afterwards |
| --- | --- | --- |
| Sidebar | Check USB client, create a key, open a recording or select a running session | Read the name and state above the tabs |
| Library | Search devices, profiles and snapshots. Rename, copy, export or delete the selected object | Check its stable ID. [Back up before deleting](../library.md) |
| Workspace | Answer the active prompt, operate the display, inspect a recent event | Watch the application for acceptance |
| Events | Search by applet, request or result. Open both sides of an exchange | Compare the response number and request reference |
| Device & build | Copy the complete USB path, ID or build value | Compare the actual hash to your expected build |
| Tests & recordings | Run or cancel a reconnect series, start or finish a recording | Review [the resulting files](../recordings.md) |
| Actions | Take control, resume a paused test, restore a temporary key or stop | Recheck availability. Stop discards temporary state |

**Disconnect** simulates removal. **Connect** attaches again. **Restart**
boots the worker again. The OS may assign new paths. Closing the window
keeps owners running. Use **Actions → Stop** on each key you started.
If input is unavailable, check [who controls it](handoff.md).
