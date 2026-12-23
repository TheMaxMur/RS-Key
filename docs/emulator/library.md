<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Manage saved keys

A temporary key starts blank and disappears at stop. A saved key keeps
the registrations, PIN attempts, counters, flash and OTP state. A
[profile](profiles.md) describes initial settings. A
[snapshot](snapshots.md) preserves device state at a point in time.

[![Library with alice stopped and a running trial export in the sidebar](../images/emulator/library.png)](../images/emulator/library.png)

Choose **Library → Devices**, select the stopped device and check its ID
before changing it. The sidebar also lists temporary keys. The window
can remember the selected saved ID across a rename.

For a template, choose **Configure new key** from the Profiles tab.
**Delete selected** requires confirmation. Verify the selected name and
object type before confirming. Device and snapshot deletion are separate.

## Where the files live

| Host | Default library |
| --- | --- |
| Linux | `$XDG_DATA_HOME/rsk-emu` or `~/.local/share/rsk-emu` |
| macOS | `~/Library/Application Support/rsk-emu` |
| Windows | `%LOCALAPPDATA%\rsk-emu` |

Set `RSK_EMU_HOME` to a private absolute directory before launching
all the clients for a test. It also separates discovery. A private
`--control` path stays outside ordinary discovery. Keep that path
to reconnect.

## Copy a stopped key

In a fresh shell on Unix, the first command isolates this example.

```sh
export RSK_EMU_HOME="$(mktemp -d)"
rsk-emu create alice
rsk-emu list
rsk-emu clone alice spare
rsk-emu rename spare backup
rsk-emu delete backup --yes
```

Use names of 1–32 ASCII letters, digits, hyphens or underscores.
Start with a letter or digit. Windows reserved device names and
32-digit hex IDs cannot be names. Names can change. IDs stay with
their object. Stopping releases the write lock. A reserved store can
belong to an owner using a private control path.

## Move state privately

Choose **Export private copy** or run `rsk-emu export alice --output alice.rsk`,
then `rsk-emu import alice.rsk imported` on a compatible installation.
The ZIP contains unencrypted credentials. Treat both the archive and
the import as keys. Verify the source separately. Embedded checksums
alone cannot authenticate the sender. Keep the exact device build.
Native workers usually differ across OS builds. Picoem needs the same
firmware hash.

A directory passed via `--store PATH` also persists changes and permits
one writer. A `raw --store` file has a different format. See
[recovery](recovery.md) before touching a busy or interrupted store.
