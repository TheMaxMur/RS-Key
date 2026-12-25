<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Manage saved keys

If you want to register a passkey today and sign in tomorrow, create a
**saved key** before registration. In **New key**, enter `alice`, check
**Keep in library after stopping** and choose **Create and start**.
Choose **Create** to leave the key stopped until you need it.

In a terminal, `cfbk-emu create alice` saves the key and `cfbk-emu start alice`
opens it. The similar-looking `cfbk-emu start --name alice` gives a new
session a name. With no store, its credentials disappear at stop.

[![Temporary keys lose changes at stop. Saved keys reopen by name or ID. Directory stores reopen by path.](../images/emulator/library.svg)](../images/emulator/library.svg)

## See what survives a stop

Try this in a [fresh library](#where-the-files-live). It works without
a USB driver. The two exports stay on loopback with no consumer attached.

```sh
cfbk-emu create alice
cfbk-emu start alice --export-only
cfbk-emu status alice
cfbk-emu start --name trial --export-only
cfbk-emu stop alice
cfbk-emu list
```

Open `cfbk-emu` from the same shell and choose **Library → Devices**.
Click `alice` to see its ID. The sidebar counts one saved key and one
temporary key. Closing the window leaves `trial` running.

[![Library shows alice stopped and trial exporting. Selecting alice reveals its ID and Start button.](../images/emulator/library.png)](../images/emulator/library.png)

```sh
cfbk-emu stop trial
cfbk-emu list
```

Only `alice` remains, with `state` set to `stopped`. You can now
[register it on a local site](snapshots.md). For browser access, start
it without `--export-only` on a host with a [USB client](overview.md#start-here).

### Which identifier should I keep?

| Value | What it identifies | When it changes |
| --- | --- | --- |
| `name` | A convenient name such as `alice` | Rename it or reuse the name after deletion |
| `id` in the saved row, `device_id` in live status | One saved device in this library | Cloning and importing allocate new IDs. Rename and restore preserve the target ID |
| `session` | The owner process you are talking to | Stop the owner and start a new one |
| `attachment` | A USB connection within that session | Reconnect the key. Reopen any [application handles](connections.md) |
| [USB serial](reference/profile.md#tell-the-identifiers-apart) | The identity seen by the host | Copies can present the same serial despite having different library IDs |

Use a saved ID in place of `alice` when a script must follow a rename.
For example, the ID from `create` also works with `start` and `status`.
A stopped key has a library row but no live `status`.

Names are case-insensitive within each of **Devices**, **Snapshots**
and **Profiles**. Use 1–32 ASCII letters, digits, hyphens or underscores.
Start with a letter or digit. The emulator reserves 32-character hex IDs
and Windows device names such as `CON`, `NUL` and `COM1` on all platforms.
A temporary session cannot take a saved device's name.

## Where the files live

| Host | Default library |
| --- | --- |
| Linux | `$XDG_DATA_HOME/cfbk-emu` or `~/.local/share/cfbk-emu` |
| macOS | `~/Library/Application Support/cfbk-emu` |
| Windows | `%LOCALAPPDATA%\cfbk-emu` |

To isolate the examples, open a fresh terminal. Pick one of the
following commands and keep that terminal open. To use the desktop,
launch it from this terminal so it inherits the same setting.

**Linux and macOS**

```sh
export CFBK_EMU_HOME="$(mktemp -d)"
echo "$CFBK_EMU_HOME"
```

**Windows PowerShell**

```powershell
$env:CFBK_EMU_HOME = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
$env:CFBK_EMU_HOME
```

Copy the printed absolute path to any other test terminals. Running the
setup twice creates two different libraries. `CFBK_EMU_HOME` also scopes
discovery of running keys. A separate `--control` path requires
[the original endpoint](recovery.md#the-key-is-in-use).

Use a directory you own with mode `0700` on Unix. On Windows, let the
emulator create the directory and set its permissions. Closing a shell
leaves the files on disk. Keep the path private and stop the test keys
before removing a throwaway library. Use a permanent location for keys
you plan to keep.

### When your test already manages a directory

Use `--store` if the project owns the working directory. Give it a new
path in a private location. Repeat the path on every start.

```sh
cfbk-emu start --name desk --store work --export-only
cfbk-emu stop desk
cfbk-emu start --name desk --store work --export-only
cfbk-emu stop desk
```

The path `work` holds the changes. The name `desk` only locates the
running session. A second writer gets `device store in use`. The
[folder snapshot commands](snapshots.md#work-with-directories) work
on this store. The low-level `raw --store` option takes a file in
a different format.

## Copy a stopped key

A [profile](profiles.md) gives several new keys the same settings.
**Create copy** also copies the credentials and current retry counters.
To keep a fixed starting point for many tests, save a
[named snapshot](snapshots.md) instead.

With `alice` stopped, select it under **Devices**, type `spare` in
**Name** and choose **Create copy**. Or run the equivalent sequence
below, including a rename of the new key.

```sh
cfbk-emu clone alice spare
cfbk-emu rename spare backup
cfbk-emu list
```

In the row for `backup`, compare `source_id` with the ID of `alice`.
The copy has its own `id` and `shared_identity` is true.
Changes to each store are independent.
Connect only one copy to a host at a time.

To remove the copy, select `backup`, verify the ID, tick the confirmation
box and choose **Delete selected**. The terminal equivalent is
`cfbk-emu delete backup --yes`. Existing snapshots remain available.
A busy key must [release its lock](recovery.md#the-key-is-in-use) first.

## Move state privately

**A .cfbk archive contains unencrypted credentials.** Use a private
directory outside your checkout and test reports. Verify the sender
separately. File hashes detect damage but cannot identify who made a copy.

1. Select the stopped `alice` in **Devices**. Enter an unused path
   such as `alice.cfbk` in **File**. Tick the confirmation box and
   choose **Export private copy**.
2. On the receiving installation, enter `alice.cfbk` in **File** and an
   unused name such as `imported` in **Name**. Choose **Import** and
   check the new entry before retiring the original.

[![The export warning and confirmation for alice.cfbk on a stopped key](../images/emulator/export-key.png)](../images/emulator/export-key.png)

[![The same file with imported as the new name and Import enabled](../images/emulator/import-key.png)](../images/emulator/import-key.png)

```sh
cfbk-emu export alice --output alice.cfbk
cfbk-emu import alice.cfbk imported
cfbk-emu list
```

For a snapshot named `enrolled`, use `--snapshot` on export. Import
reads the object type from the archive. Look under **Snapshots** for
the resulting entry.

```sh
cfbk-emu export enrolled --snapshot --output enrolled.cfbk
cfbk-emu import enrolled.cfbk baseline
cfbk-emu snapshot show baseline
```

The archive carries device files and build metadata. Bring the
[matching build](builds.md#pin-the-result) separately. Native checks
the worker binary and Picoem checks the firmware ELF. Even two Native
builds on the same Mac can give `incompatible artifact`. If import fails,
keep the original and the archive until you can use the matching build.
