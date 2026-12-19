<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Troubleshooting a session

Find the last thing that worked. In a managed session you can observe
each stage without reading raw device traffic.

| Last observation | Next check |
|---|---|
| The launcher did not reach the guest | [Version, runtime and guest startup](startup.md) |
| The guest booted but the client cannot find a key | [HID discovery and USB attachment](usb-help.md) |
| A reader is visible but the application fails | [PC/SC connection and card commands](card-help.md) |
| The client waits for input or reports missing verification | [Touch, PIN and UV](uv-help.md) |
| The client exited but the job failed | [Session status and incomplete reports](results.md) |
| Only a busy runner times out | [Clocks and resource use](performance.md) |

## Quick checks

Start with `rs-key-lab doctor` and `rs-key-lab version`. Save the reported
architecture, component versions and build hashes. For a guest command
add `--results runs` and capture launcher stderr separately.

| Symptom | What to check |
|---|---|
| MacUSBIP unavailable | Check `rs-key-lab doctor host`, the [executable path](macos.md) and macOS application approval. Docker cannot attach to macOS. |
| Ambiguous Mac reader | Stop the other test readers and start a fresh session. Use `--wait-pcsc`. Never select the first reader by name. |
| No HID | Run `rs-key-lab exec -- ls /dev`. In an image use the path in `RSK_LAB_HID`. Reopen the live node after a replug. On a Linux host check vhci_hcd and udev permissions. |
| `usbip port failed` on Linux | Check `usbip port` on the host. Lab retries this read during discovery and reports a persistent failure. It sends the attach command once. |
| No reader | Add `--wait-pcsc`. Check pcscd and the CCID driver entry for USB 1209:f1d2 in the OS that owns the key. For an OCI client, install a PC/SC client library and use the mounted socket. |
| Ambiguous reader | Use a separate guest or detach the other virtual session. A second device with the same serial prevents reliable host attribution. |
| PC/SC timeout | Record the failing operation, PC/SC code, transport, architecture and whether the CPU is translated. Compare a single run without other VMs. Reader discovery alone does not prove that a transfer finished. |
| Busy store | Stop the owning command. Snapshot after shutdown. Do not remove the lock file. Avoid simultaneous writers even across containers. |
| Wrong architecture | Build the test image for the architecture from `version`. A native emulator must be a compatible executable Linux ELF. A firmware ELF belongs to picoem. |
| Pending touch | Read `device status` on the right socket. Respond to the current request once. After a disconnect, timeout or event gap take a new snapshot of status. |
| Missing result | Check the launcher log and QEMU exit status. A negative value identifies the signal. For SIGKILL, check the host memory log and container limits before attributing the failure to memory pressure. Use separate empty directories for results and artifacts. |
| QEMU killed under parallel load | Check `df -h /tmp` on the Linux launcher. On tmpfs the copied client image and writes to the guest scratch disk compete with QEMU for memory. Run fewer VMs at once or set `TMPDIR` to a private directory on a disk with enough free space. |

For slow or translated hosts, run one VM at a time first. Record the
first result separately from any repeat under a different load. A card
can become unavailable after discovery. Preserve the client error and
check the guest log before repeating a transaction.

## Share a minimal report

When sharing a problem, include a minimal command, versions, event
sequence, error code and elapsed times. Redact personal paths and reader
serials. Keep stores, OTP, PINs, raw APDU and HID data, display frames and
unreviewed logs private. For local picoem diagnosis the emulator accepts
`RSK_EMU_USB_TIMING=1`. Its `urb` lines contain host and chip times in ns,
operation, transfer ID, endpoint and length. Lab's temporary emulator log
is removed on shutdown. Do not attach the entire emulator log.
