<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# What an emulator run establishes

If the test is “Can Alice sign in?”, check the result at the relying
party (RP). A connected USB device, a confirmed touch and a successful
reply each answer a narrower question.

## Read the result at the right place

Here are two attempts on the same Native button key. The numbers refer
to the [live Events capture](desktop/events.md#follow-a-refusal-and-a-retry).
The client made a fresh request on retry. Both attempts reached the key.

[![Request 51 received a denial at response 57 and the site stayed signed out. The retry at 66 received response 70. The server verified the signature and signed the user in.](../images/emulator/login-evidence.svg)](../images/emulator/login-evidence.svg)

The second assertion carried user presence (UP) but no user verification
(UV). That site accepted it. If your application requires verification,
request it and check the UV flag in the signed data at your server.
[Exercise the required-UV path](verification.md#verify-on-the-display)
and verify that a refusal leaves the account signed out.

| What passed | What you know | What to check next |
| --- | --- | --- |
| `doctor.host` | The launcher found the local USB prerequisites it checks. | Start a key and read [the current interface](connections.md). |
| `step` on an export | The owner received a control command. | Import the key and run a client in the [consuming OS](external-usb.md). |
| `ready` | The local attachment came up. | Open the specific FIDO, OTP or PC/SC handle the client needs. |
| GetInfo | The selected interface answered and advertised capabilities. | [Register and sign in](first-key.md) with the algorithm and policy you require. |
| PIV SELECT returned `9000` | The reader passed the selection command to the applet. | Test the actual card operation, slot and PIN policy your software uses. |
| OTP firmware report | The Linux client read the keyboard feature report. | Verify your intended OTP operation separately. No typing was required for this probe. |
| `follow` matched | The selected observations arrived in order. | Inspect the [reply and application outcome](reproduction.md#inspect-a-real-mismatch). |

### Two ways a green check can mislead

- **No one touched the button.** On Linux ARM64 a Picoem image returned
  signed UP with no input. Another image waited for a gesture. Both
  reported manual presence. For an input test, keep the [image hash](backends.md#check-a-button-build-before-testing-refusal)
  and require a pending prompt followed by your action.
- **The recording finished but the test stopped early.** We cancelled
  a series after one of five reconnects. The recorder set `complete:true`.
  The command failed and the trace contained `cycle-interrupted`. Check
  [the command result, event and count](recordings.md#stop-a-series-early).
  A gap can also hide events in a completed recording.

## Choose the test environment

| Question | Run it here | What remains outside the test |
| --- | --- | --- |
| Do my tests speak to the applets correctly? | [Native](backends.md) with your client | Native runs host code. It does not execute the combined firmware ELF. |
| Does this firmware image boot and respond? | [Picoem](protocol-tests.md#boot-a-combined-elf) with that image | The RP2350, display and USB peripherals are models. Record the board and ELF digest. |
| Does the host driver work? | The target OS with its own USB importer and application account | A socket test bypasses the OS USB driver. A Linux guest exercises Linux even when the laptop runs macOS or Windows. |
| Did the browser accept the key? | A real browser and test RP on the selected USB path | Direct HID access from an administrator session on Windows does not exercise Windows Security. |
| How long does reconnection take? | [Measure the series](recordings.md#read-the-timing-samples) on that host | The host scheduler, USB client and emulator clocks contribute to the result. Physical boot, power and electrical timing require a board. |

A Native button prompt can offer `deny`. A manual Picoem button can
be pressed or left alone. If the test cancels in the browser, record
**client cancellation** as its outcome. A refusal by the key is a
different observation.

Neither backend establishes resistance to physical tampering, correct
provisioning of hardware secure boot or certification. Virtual OTP
memory in a Picoem store is part of the test state. Copying that store
says nothing about irreversible fuse operations on a board. See the
[hardware assumptions](../threat-model.md) and [tested combinations](compatibility.md).

## Protect test data

### Before a run

Use disposable accounts and synthetic PINs. Keep each test's library
and control endpoint private. Other processes under your account can
reach the owner. An [input lease](desktop/handoff.md) coordinates
clients that share the key. Run untrusted jobs under separate accounts
or in separate VMs.

Keep loopback exports away from untrusted clients. Automatic touch can
approve a request from another application. Use it only on an isolated
test host. Leave keyboard output off on interactive desktops. Review
the source before building a new revision. Cargo can execute build
scripts with your account's permissions.

### When you restore a key

A [snapshot](snapshots.md) carries the credentials and identity from
that moment. Two copies can sign as the same registered key. Attach
only one copy at a time on the same host. A restore can move a counter
back while the RP still remembers a later value. Keep the matching
test account and check the RP's counter policy when a restored key
fails to sign in.

A profile can recreate settings. It cannot recreate a credential
registered later. A recording captures observations. To [repeat a
failure](reproduction.md#prepare-a-registered-key), keep a private
starting snapshot and the corresponding test server state separately.

### Before sharing a failure

| Material | Handling |
| --- | --- |
| Device store, snapshot, exported key archive, flash or OTP file | Keep private. Anyone with a usable copy can reproduce key state. Exclude these files from CI uploads. |
| Profile, secret source, imported template | Review inline values and file references. Replace real inputs with synthetic values in a separate minimal example. |
| Live Events, copied JSON or hex, private frames | Masked bytes appear as `**`. Check the surrounding data for site names, account details and device identifiers. Keep private frames out of reports. |
| `report.json`, `index.html` and `trace.zip` | The recording omits live raw payloads. The HTML embeds the data and the ZIP bundles both. Review paths, identifiers, timings and build details before extracting an excerpt. |
| Browser trace, test logs, screenshots and temporary files | These come from other capture paths. Inspect them independently. A page screenshot can show what the device inspector masked. |

Start with a short account of the failure. For example, these details
are enough to distinguish a missing reader name from a failed PIV
command on the Mac.

```text
macOS 27.3 ARM64, MacUSBIP 0.1.58, Native button, default interfaces
First run     GetInfo passed. The owner had no reader name.
              The client stopped before sending SELECT.
Second run    Added --wait-pcsc on a fresh key. PIV SELECT returned 9000.
```

[key_status.py](troubleshooting.md#key-status-py) prints a small set of flags,
the backend, attachment number and configured interfaces. It omits
paths, names, credentials and request contents. Review the result
alongside your failing command and exit code. Keep the full diagnostics
local until you know which details the reader needs.

Close clients, stop each key you own and confirm the import disappeared.
[Check an interrupted session](recovery.md) before deleting a store.
Apply your retention policy to private test data and copies.
