<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Can my application open the key?

<a id="read-the-connection-state"></a>Run `cfbk-emu status alice` with the name of your running key. Look at
**host** first. It tells you where to check for a device.

- **`host: true`** means the owner manages the local USB/IP connection.
  Wait for `ready` and read the path your application needs.
- **`host: false`** means you manage the import. Wait for `usb` and
  find the device in the [importing OS](external-usb.md). In this mode
  `ready` stays false, even during a successful sign-in.

[![Local attachment goes from disconnected to connected and sets ready. Manual import goes from exported to external and leaves ready false. Both increment attachment on each import.](../images/emulator/connection-states.svg)](../images/emulator/connection-states.svg)

The connection can outlast a change in `state`. For example, the
label changes from `connected` to `waiting` while
the button prompt is open. The key is still attached. Read `usb` to
check the link and [`cfbk-emu prompt alice`](desktop/input.md) to see
what you can do. Older builds can omit the `state` label. The flags
in the diagram work without it.

## Read the status in order

| Check | What it tells you | If the check fails |
| --- | --- | --- |
| `process` is true and `fault` is false | The session is running with no reported backend failure. | Run `cfbk-emu list`. If the owner disappeared, [inspect the interrupted session](recovery.md). |
| `listening` is true | The USB endpoint has opened. It can stay open across detachments. | Check startup, the selected [image](backends.md) and any [screen prompt](desktop/input.md#touchscreen). |
| `usb` is true | A consumer has attached. | For a managed key check the local USB/IP client. For an export check the external importer. |
| `ready` is true on a managed key | The owner has discovered the local interfaces it was asked to watch. | Check `interfaces` and the corresponding OS drivers. |
| The application can open the interface | Your process can use the current OS handle or reader name. | Reopen the current path, check permissions and close clients that still hold the device. |

In `cfbk-emu doctor`, `host` answers a different question. It checks
whether the local USB/IP tools are available. An application can
still lack permission to open HID. Check the setup for [Linux](install/linux.md),
[macOS](install/macos.md) or [Windows](install/windows.md).

## Why is my reader null?

A default local launch can return these fields together.

```json
{
  "build": { "interfaces": ["fido", "ccid", "otp"] },
  "interfaces": ["hid", "otp_hid"],
  "ready": true,
  "reader": null
}
```

`build.interfaces` describes the USB configuration. The top-level
`interfaces` lists the local paths the owner watches. Here the key
exposes CCID, but the owner only looked up the two HID interfaces.
Polling the same session for `reader` will keep returning `null`.
For PC/SC, launch with `--wait-pcsc`. This waits for the reader when
connecting and again on reconnect.

| Configuration | Local fields to read after attachment |
| --- | --- |
| Default | `hid` for FIDO and `otp_hid` for OTP. Each has its own path. |
| Default with `--wait-pcsc` | Both HID paths and `reader` for PC/SC. |
| [FIDO only](reference/profile.md) | `hid`. A profile without CCID cannot use `--wait-pcsc`. |
| CCID only | `reader`. The owner waits for it automatically. Both HID fields are null. |
| `--export-only` or `--usbredir` | `interfaces` is empty and all three local fields are null. Inspect the consumer's OS. |

The same rule applies across platforms. A FIDO path might be
`/dev/hidraw1` on Linux, an IORegistry entry ID on macOS or a Windows
device path. Use the actual value from status. The [interface examples](integrations.md)
open the selected device and check its reply.

## Compare a local detach and reconnect

Use a free name on a machine with PC/SC configured. For a HID-only
exercise omit `--wait-pcsc` and skip the reader check. On Linux, keep
[`--sudo-usbip`](install/linux.md#start-a-key-in-a-terminal) on the start
command if your setup requires it.

```sh
cfbk-emu start --name trial --wait-pcsc
cfbk-emu status trial
```

Save `session`, `attachment` and `seq`. Close any application handles,
then unplug the virtual device. The owner should still answer.

```sh
cfbk-emu disconnect trial
cfbk-emu status trial
```

Plug it back in, then read the new paths before reopening them.

```sh
cfbk-emu connect trial
cfbk-emu status trial
```

These are three samples from one macOS session. The PC/SC reader
returned under the same name. The FIDO identifier changed.

| Phase | `listening` | `usb` | `ready` | `attachment` | `hid` |
| --- | --- | --- | --- | --- | --- |
| First import | true | true | true | 1 | `4295640077` |
| Disconnected | true | false | false | 1 | null |
| Reattached | true | true | true | 2 | `4295640117` |

[![Three status samples from the same macOS owner, with attachment increasing from 1 to 2 on reconnect.](../images/emulator/reconnect.png)](../images/emulator/reconnect.png)

For an automated check require the same `session`, a larger `attachment`
and a fresh response from the application. Use [events after the saved
sequence](reference/events.md#subscribe-before-triggering-the-application)
to see the disconnect even if the device has already returned. Release
old handles and discard any pending input when the attachment changes.
A new owner can also report attachment 1.

## Disconnect, reset, restart or stop?

| Action | What changes |
| --- | --- |
| `disconnect`, then `connect` | The worker stays alive. Expect `disconnected`, then `connected` and a local `ready` event. The old prompt is cancelled. |
| USB bus reset | The controller can reset the bus and cancel transfers while the device stays powered. A QEMU reset reaches the device through usbredir. A bus reset alone does not establish a new session or attachment. |
| `restart` on a connected local key | The owner records `power-cycle`, replaces the worker and opens the store again. Look for `listening` and a fresh attachment in the same session. The export port can change. |
| `stop` | The owner releases the key. A temporary store is discarded. A [saved key](library.md) retains its changes for the next start. |

Try the last two operations with the same key. On macOS, both
[Native and Picoem](backends.md) reached attachment 3 after this
restart. [GetInfo and PIV SELECT](integrations.md) worked again.

```sh
cfbk-emu restart trial
cfbk-emu status trial
cfbk-emu stop trial
```

An unexpected `usb-lost` means the owner detected a problem with the
managed connection. Inspect the importer and current status before
reconnecting. If the owner is gone, follow [recovery](recovery.md).
For a key in a VM, [disconnect from the consumer](external-usb.md).
