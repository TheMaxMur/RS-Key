<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Troubleshoot by symptom

Start with `rsk-emu doctor`, `rsk-emu list` and, for a running key,
`rsk-emu status alice`. Use the same user and library as the owner.
Keep identifiers, paths and local payloads private.

| Symptom | Check | Action and verification |
| --- | --- | --- |
| Command missing | `command -v rsk-emu` or `Get-Command rsk-emu` | Correct PATH and rerun `--version` in the application shell |
| Host unavailable | `doctor` → `host` and `diagnosis` | Set up [Linux](install/linux.md), [macOS](install/macos.md) or [Windows](install/windows.md). Verify with a real start |
| Linux attach denied | `usbip port` and VHCI module | Check attach rights, sudo policy and hidraw ACLs. Repeat on the same host |
| Visible in the window only | `listening` true, `usb` false | Check export-only mode or unfinished display setup. Wait for a real importer |
| Browser offers only platform passkeys | `hid` and [GetInfo](integrations.md) | Choose external security key and confirm site origin. Check for CTAPHID traffic |
| HID works, card missing | `reader` and CCID descriptors | Start with `--wait-pcsc`. Check card service, driver, supported IDs and exclusive clients. Repeat SELECT |
| OTP missing | `otp_hid` and `build.interfaces` | Enable OTP HID on a fresh profile and query status. Host typing stays disabled |
| Wrong key, busy or reserved | `list`, `session`, `controller` | Select by name or control path. Coordinate [handoff](desktop/handoff.md). Preserve locks |
| Stale request or delayed prompt | `prompt`, `attachment`, `seq` | Discard old tokens. Check a fresh request, issuer and deadline |
| Touch times out | `actions`, screen state and Events | Check automatic delay, hold duration and USB attachment. Start a new operation after timeout |
| Signed out after a positive response | RP challenge, public key and UV policy | Match the server record to the [snapshot](snapshots.md). Check the signed flags |
| Owner or worker vanished | `interrupted` or `fault` | Preserve a copy and follow [recovery](recovery.md) |
| Private directory rejected | Owner and access list | On Windows point `RSK_EMU_HOME` at a new child path. Let the emulator set its ACL |
| Old source or wrong image | `doctor --build` and resolved revision | Check target, worker protocol and board. Use a matching [build ID](builds.md) |
| Damaged cache or no space | `cache info ID`, disk usage and temporary directory | Keep active and saved builds. Preview cleanup, free space and rebuild from the same trusted source |
| Incomplete report | `complete`, `truncated` and `omitted` | Preserve the first trace, review the gap and record another attempt separately |

If the problem persists, keep one small failing example with [reviewed
diagnostics](limits.md). Include the first observed failure and the
specific command that reproduced it.
