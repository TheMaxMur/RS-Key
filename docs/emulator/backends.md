<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Native and Picoem

<a id="choose-the-device-implementation"></a>Start with **Native** to exercise your application against the Rust
applets. Choose **Picoem** when the result depends on the firmware
image, the boot sequence or the way the board handles USB and input.
Both expose a USB device to the same application. You can switch
backends without changing the application or installing another SDK.

[![GetInfo through both engines. Native routes USB through an owner bridge to host code. Picoem runs the firmware and its USB controller model inside the worker.](../images/emulator/engines.svg)](../images/emulator/engines.svg)

## Ask both keys the same question

`GetInfo` reads the authenticator's capabilities without creating a
credential or asking for a touch. This makes it a useful first comparison
when a browser finds one key but misses the other.

Use a workstation with [local USB working](connections.md). Save
[get_info.py](integrations.md#get-info-py) and open a terminal in that directory.
Use a [Python environment](integrations.md#prepare-python) with `fido2`
2.x. Disconnect other authenticators and use a free name for `trial`.

```sh
cfbk-emu doctor
```

Check `host` for local USB support. Picoem also needs `bootrom` and
a firmware image. If `picoem` is false, supply a matching
[combined ELF](install/source.md#include-picoem) with
`--image combined.elf` on the Picoem start command. You can run
the Native half on its own.

On Linux, add [`--sudo-usbip`](install/linux.md#start-a-key-in-a-terminal)
to each start command if your host uses it for local import.

**First run, Native**

```sh
cfbk-emu start --name trial --backend native
cfbk-emu status trial
python get_info.py trial
cfbk-emu stop trial
```

**Second run, Picoem**

```sh
cfbk-emu start --name trial --backend picoem
cfbk-emu status trial
python get_info.py trial
cfbk-emu stop trial
```

Each `start --name` here creates a separate temporary key. Both trials
use a blank button board. On macOS ARM64 both returned the following
through MacUSBIP.

```text
Versions: U2F_V2, FIDO_2_0, FIDO_2_1, FIDO_2_3
Client PIN: False
```

`False` means the client PIN is supported and unset on these keys.
The script prints `unsupported` if the option is absent. To compare a
different initial configuration, pass the same [profile](profiles.md)
to both starts. Keep the two stores separate. A fresh key has its own
credentials, even when you reuse the name.

| What happened | Where to look next |
| --- | --- |
| Neither trial has `hid` | Check [attachment and interface selection](connections.md). A CCID-only profile has no FIDO HID path. |
| Only Picoem fails before a request appears | Check the selected ELF, board and boot screen, then look for USB enumeration in the importing OS. |
| Both reply but advertise different options | Compare the effective features and initial state. Open the two [GetInfo responses](desktop/exchanges.md#ctaphid-and-fido) in Events. |
| Both answer but the browser still fails | Repeat [registration and sign-in](first-key.md) with a fresh site account for each key. Check the requested algorithm, presence and verification flags. |

## What changes inside the worker

The owner starts one worker process. With Native it checks the worker's
identity, then forwards USB transfers over private IPC v1. With Picoem
the worker accepts USB connections directly, boots the RP2350 model
from ROM and runs the Secure and Non-secure halves of the firmware.

| Component | Native | Picoem |
| --- | --- | --- |
| Device code | Rust applets compiled for the host CPU | Applets and board firmware compiled for the RP2350 |
| USB | The owner bridges transfers to a virtual device in the worker. | The firmware services the modeled controller and its interrupts. |
| Button | Host presence logic can accept or refuse a pending prompt. | Firmware samples a board signal. A button can be pressed or left alone. |
| Screen | Host code renders the device UI and receives input. | Firmware draws to a modeled panel and reads the touch controller. |
| Persistent state | Virtual flash with the device's partition layout | Modeled flash and separate one-time programmable (OTP) memory |
| Restart | A new host process reopens the store. | A new worker boots the image again with the saved device state. |

For a touchscreen test, add `--board display` to a fresh launch. With
Picoem, check `display_image` in `doctor` or provide matching display
firmware. Use `cfbk-emu attach trial` to open the running key in the
desktop. Complete [onboarding or unlock](desktop/input.md#touchscreen)
before waiting for the application to find USB.

**Timing.** Native uses host time for button gestures. The managed
Picoem worker lets USB timers catch up to host time so keepalives can
reach the client. On a display board TIMER1 catches up while TIMER0,
touch holds and panel sampling follow emulated time. A slow login can
include boot, USB import, the wait for input and browser work. Compare
those [intervals](recordings.md) separately. Use [hardware](limits.md)
to measure physical latency, power or electrical behavior.

## Identify the code you tested

Open **Device & build** or keep the `build` object from each status
reply. The launcher version can be identical across different device
builds.

- Compare `board`, `target`, `source` and `revision`. Keep the resolved
  revision when a branch was requested. An unknown revision cannot
  identify the source.
- Compare `features` with `enabled`. A feature can enable others.
  Keep `build_id` and `source_hash` when present for a [cached build](builds.md).
- Keep `sha256` for each run. It identifies the worker executable on
  Native and the ELF on Picoem. Expect different hashes across targets.
  For a supplied ELF, keep its build instructions as well.

## Check a button build before testing refusal

If registration succeeds while your test is still waiting for the
first prompt, check whether the key ever waited for input.

1. Start a fresh button key without `--auto`. Check `build.presence`
   and `build.sha256`. Run `cfbk-emu capabilities trial` to see which
   actions the key supports.
2. On the [local site](first-key.md) choose **Reset**, then **Register**.
   Leave the button alone. While the browser waits, run
   `cfbk-emu prompt trial` and find the pending `MakeCredential` in
   [Events](desktop/events.md).
3. If the site completes registration on its own, check the selected
   image and whether the browser used another authenticator. Reset the
   site and repeat with a known manual build.
4. For a device refusal use a Native button key offering `deny`. For
   a Picoem button, cancel in the client or test its deadline. Record
   these as different outcomes. Wait for `request` to clear before
   trying again.

Two Linux ARM64 trials used the same Picoem executable, USB importer
and Chrome version. Both reported `presence=manual` and an empty
`features` array. The ELF hashes distinguished the two runs.

| ELF SHA-256 prefix | Observed behavior |
| --- | --- |
| `a12a4eca8743` from a local test archive | The SDK wait expired after 30 seconds. On a fresh trial, registration and login completed without input and the site reported `UP true`. |
| `d12d06401bcf` supplied with `--image` | The button prompt offered only `touch`. A direct `deny` returned `unsupported`. Cancelling at the site left it signed out. A fresh prompt and one touch completed the retry with a verified signature. |

The signed UP flag records the key's presence decision. For a manual
input test, also require a pending prompt and your test's response to it.
