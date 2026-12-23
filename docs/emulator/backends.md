<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Choose the device implementation

Use the same profile and the same client on both engines. Stop each
instance before the next. These runs begin with separate blank storage.

```sh
rsk-emu start --name trial --backend native
rsk-emu status trial
rsk-emu stop trial
rsk-emu start --name trial --backend picoem
rsk-emu status trial
rsk-emu stop trial
```

[![Native worker and picoem execute different device code behind the same USB port](../images/emulator/engines.svg)](../images/emulator/engines.svg)

| What to compare | Native | Picoem |
| --- | --- | --- |
| Executed code | Shared Rust applets with host hooks | Boot ROM and combined firmware ELF on a modeled RP2350 |
| USB | Host implementation of the virtual device | Firmware USB path and modeled controller |
| Button | Host input and presence timer | Board signals, device clock and firmware handling |
| Touchscreen | Host renderer and display logic | Firmware drawing to the modeled panel |
| Storage | Virtual flash and device state | Modeled flash and OTP state |
| Restart | New worker over persistent state | Firmware boots again from the selected image |
| Timing | Host scheduling | Emulated CPU, peripherals, host pacing and scheduling |

Use `--board display` on a fresh instance to exercise the screen.
Complete [onboarding](desktop/input.md) before depending on USB readiness.
Neither engine needs a physical board. A source build without extra features uses
the selected board's ordinary firmware options. For an exact revision, check
**Device & build** and `status.build`, including the actual hash, target,
features and build ID. `unknown` is insufficient for a version claim.
[Prepare custom builds](builds.md) explicitly.

A timing difference helps locate a regression. Host CPU, USB import,
client deadlines and display rendering all affect the measurement.
Physical timing, power and tamper properties require [hardware](limits.md).

## Check a button build before testing refusal

If a test waits for a touch but the page already shows **registered**,
the registration may have succeeded before the test had a chance to
refuse it. Raising the wait timeout will leave you waiting for a prompt
that has already passed.

1. Disconnect other authenticators. Start a fresh key without `--auto`.
   Check the board, `build.sha256` and `build.presence` in status.
2. On the [local site](first-key.md) choose **Reset**, then **Register**.
   Leave the button alone. The page should still be waiting while
   `rsk-emu status trial` shows a request. Match it to `MakeCredential`.
3. If the site completes registration on its own, stop the test.
   Check which ELF was packaged. Repeat from a blank key with a known
   button build and reset the site's account.
4. For a test that requires the **device** to refuse a button request,
   use Native and check for `deny`. Picoem models the button. On that
   board, cancel the pending operation in the client or test timeout.
   Keep the two outcomes distinct in assertions.

In the Linux ARM64 check, both Picoem trials used the same executable,
USB importer and Chrome version. Both builds reported `presence=manual`
and an empty features array. Their image hashes differed.

| SHA-256 prefix | Observation |
| --- | --- |
| `a12a4eca8743`, button ELF in a local test archive | The SDK wait expired after 30 seconds. On a fresh trial, registration and sign-in both finished without any button input. The site reported `UP true` |
| `d12d06401bcf`, supplied with `--image` | The test answered the pending requests and the site verified the signature. Calling `deny` on the button returned `unsupported` |

To check cancellation on the second image, we waited for the button
prompt, which listed only `touch`. We clicked **Cancel** on the
sample site and checked **signed out**. Once `request` cleared, a new
sign-in produced a fresh prompt. One touch completed that login and
the site verified the signature.

These prefixes identify the measured images. Keep the full hash
when reporting your own result. The signed UP flag records the
authenticator's presence decision. For a test about **manual** input,
also require the pending request and your test's response to it.
