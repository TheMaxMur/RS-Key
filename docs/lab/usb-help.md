<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# When a client cannot find the key

First establish whether the guest can see HID without your application.

```sh
rs-key-lab exec -- sh -c 'ls -l "$RSK_LAB_HID"'
rs-key-lab --transport usbredir exec -- sh -c 'ls -l "$RSK_LAB_HID"'
```

Each command should list one character device. Now [read GetInfo](quickstart.md#try-the-key)
or run the [first authentication](first-login.md) with the failing
transport. A device node proves enumeration. A response proves a client
can exchange messages.

## Find the boundary

On a live [controlled session](lifecycle.md#observe-a-replug) read
`device status` on the same socket the owner supplied.

| Observation | Meaning and next check |
|---|---|
| Socket absent | Check the owner process, path and private parent directory. An automatic one-shot command needs an explicit control socket. |
| `process` true, `listening` false | The emulator has started. Check export startup and firmware boot. |
| `listening` true, `usb` false | Check the host controller, USB/IP import or QEMU redirection attachment. |
| `usb` true, `hid` null | Wait for discovery on managed guests. For external VMs inspect the OS inside that VM. |
| Guest works, image fails | Check permissions as the configured image user. Verify the image uses the provided [path](environment.md), its own dependencies and the right interface. |
| HID disappears after reconnect | Discard the old file descriptor. Wait for a new attachment, then reopen the live path. |

A reset can invalidate a pending button request. Read a fresh prompt
after reattachment. Avoid triggering a second operation until the first
client has observed its result.

## Linux host only

Use `usbip port` and inspect the device owned by the current session.
Check `vhci_hcd` and the permissions on the new HID node after enumeration.
A failed port listing and a failed attach are different operations.
Lab can retry discovery without issuing a second attach. See
[Linux setup](linux.md) for the foreground owner and cleanup.
