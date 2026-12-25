<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# docs/images

Illustrations for the documentation. Referenced from the `docs/*.md` pages with
**relative** paths (`![…](images/foo.svg)`) so they render both on GitHub and in
the mdBook site.

- Prefer **SVG** for diagrams (crisp, tiny, no theme baked in), **PNG** for
  screenshots, **GIF/APNG** for motion. Keep binaries small: the versioned site
  duplicates `docs/` per build.
- Diagrams are hand-authored unless the Source column says **generated**.
  Keep SVGs self-contained for GitHub and mdBook. Match the light and dark
  colors in `assets/theme/docs.css` with `prefers-color-scheme` inside the SVG.
  Pair Geist with system fallbacks. Set commands and addresses in Geist Mono.
  Use the two blue arcs beside the title, thin rules between groups and open
  arrowheads for connections. Keep nodes neutral. Reserve blue for emphasis
  and teal for a second data series or storage. Use the dot grid behind flows
  and a plain background for tables and maps. Preserve the actual LED colors
  and terminal output in both themes.
- Third-party screenshots (browser dialogs, `ykman`, GnuPG, ...) keep their
  origin noted here.

| File | What | Source |
|---|---|---|
| `rp2350-one.webp` | RP2350-One on the documentation home page | cfb-Key landing page |
| `picoforge-overview.webp` | PicoForge Device Overview in the README and Quick start | [Original screenshot](https://github.com/librekeys/picoforge/blob/9abee1bb10d424712e3ff050ec687259d59ec7f8/data/screenshots/screenshot-1.webp) © 2026 Suyog Tandel and PicoForge contributors, [AGPL-3.0](https://github.com/librekeys/picoforge/blob/9abee1bb10d424712e3ff050ec687259d59ec7f8/LICENSE) |
| `what-it-is.svg` | Landing figure: board + this firmware = what it then does | original — from `README.md` / `index.md` |
| `flash-map.svg` | RP2350-One 4 MB flash address map | original — from `firmware/memory.x` / `flash_storage.rs` |
| `flash-map-sizes.svg` | 4 MB vs 16 MB layout (how `FLASH_SIZE` scales it) | original — from `firmware/build.rs` |
| `ctaphid-frame.svg` | CTAPHID 64-byte init + continuation frame layout | original — from `protocol.md` §1.2 / `tools/cfbk/ctaphid.py` |
| `apdu-cases.svg` | ISO-7816 short-APDU cases 1–4 (header, Lc, data, Le) | original — from `protocol.md` §1.1 / `tools/cfbk/ccid.py` |
| `phy-record.svg` | EF_PHY TLV record + a worked three-record example | original — from `crates/cfbk-phy/src/lib.rs` |
| `cred-box.svg` | FIDO credential box + 42-byte resident id byte layout | original — from `crates/cfbk-fido/src/credential.rs` |
| `boot-flow.svg` | Boot sequence: bootrom → provision (pre-attach) → serve | original — from `firmware/src/main.rs` |
| `crate-graph.svg` | Crate dependency layers | The book generates this diagram from the workspace manifests with `scripts/checks/crate_graph.py`. |
| `otp-fuse-map.svg` | OTP rows cfb-Key provisions, by page + write path | original — from `tools/cfbk/otp.py` / `secureboot.py` |
| `secure-boot-chain.svg` | Host sign → BOOTSEL flash → bootrom verify chain | original — from `production.md` / `picotool seal` |
| `rollback-timeline.svg` | 48-bit rollback thermometer + boot decision | original — from `anti-rollback.md` |
| `led-status.svg` | Status-LED cheat sheet (state → colour/effect), SMIL-animated | original — from `guides/led.md` |
| `tui-cockpit.svg` | cfbk-tui cockpit terminal mockup (Overview section) | original — modeled on the running cockpit (`tools/tui`), serial redacted |
| `threat-tiers.svg` | Defense tiers vs out-of-scope (what cfb-Key defends) | original — from `threat-model.md` |
| `soft-lock-states.svg` | Soft-lock state machine (Sealed / Locked / Unlocked) | original — from `guides/soft-lock.md` |
| `seed-backup-window.svg` | Seed-export one-time window (No seed / Open / Finalized) | original — from `guides/seed-backup.md` |
| `backup-key-redundancy.svg` | Primary + backup key enrolled at each account | original — from `guides/backup-key.md` |
| `display-home.png` | Trusted display — Home / "Ready" screen | original — rendered by `cfbk_ui::render` at the panel's 240×320 (`cfbk-emu raw --screenshots`) |
| `display-pin.png` | Trusted display — Device PIN pad | original — rendered by `cfbk_ui::render` at the panel's 240×320 (`cfbk-emu raw --screenshots`) |
| `display-passkeys.png` | Trusted display — Passkeys (empty) | original — rendered by `cfbk_ui::render` at the panel's 240×320 (`cfbk-emu raw --screenshots`) |
| `display-apps.png` | Trusted display — Apps browser | original — rendered by `cfbk_ui::render` at the panel's 240×320 (`cfbk-emu raw --screenshots`) |
| `display-settings.png` | Trusted display — Settings menu | original — rendered by `cfbk_ui::render` at the panel's 240×320 (`cfbk-emu raw --screenshots`) |
| `display-locked.png` | Trusted display — Locked screen | original — rendered by `cfbk_ui::render` at the panel's 240×320 (`cfbk-emu raw --screenshots`) |
| `display-approve.png` | Trusted display — Sign-in Approve / Deny prompt | original — rendered by `cfbk_ui::render` at the panel's 240×320 (`cfbk-emu raw --screenshots`) |
| `display-approve-lookalike.png` | Trusted display — Approve prompt, padded look-alike rpId clipped to its registrable domain | original — rendered by `cfbk_ui::render` at the panel's 240×320 (`cfbk-emu raw --screenshots`) |
| `display-register.png` | Trusted display — "Save new passkey?" enrollment prompt | original — rendered by `cfbk_ui::render` at the panel's 240×320 (`cfbk-emu raw --screenshots`) |
| `display-service.png` | Trusted display — Passkeys — per-service detail (accounts, rename) | original — rendered by `cfbk_ui::render` at the panel's 240×320 (`cfbk-emu raw --screenshots`) |
| `display-openpgp.png` | Trusted display — Apps — OpenPGP overview | original — rendered by `cfbk_ui::render` at the panel's 240×320 (`cfbk-emu raw --screenshots`) |
| `display-piv.png` | Trusted display — Apps — PIV overview | original — rendered by `cfbk_ui::render` at the panel's 240×320 (`cfbk-emu raw --screenshots`) |
| `display-oath.png` | Trusted display — Apps — OATH credential list | original — rendered by `cfbk_ui::render` at the panel's 240×320 (`cfbk-emu raw --screenshots`) |
| `display-firmware.png` | Trusted display — Settings — Firmware (build, serial, secure-boot state) | original — rendered by `cfbk_ui::render` at the panel's 240×320 (`cfbk-emu raw --screenshots`) |
| `display-audit.png` | Trusted display — Settings — Audit log | original — rendered by `cfbk_ui::render` at the panel's 240×320 (`cfbk-emu raw --screenshots`) |
| `display-backup.png` | Trusted display — Settings — Backup / seed-export window | original — rendered by `cfbk_ui::render` at the panel's 240×320 (`cfbk-emu raw --screenshots`) |
| `board-one.jpg` | Photo — Waveshare RP2350-One (reference board) | **Waveshare product photo**, used with attribution (hardware.md) |
| `board-zero.jpg` | Photo — Waveshare RP2350-Zero (mini USB-C stick) | **Waveshare product photo**, used with attribution |
| `board-display.jpg` | Photo — Waveshare RP2350-Touch-LCD-2.8 (display board) | **Waveshare product photo**, used with attribution |
| `board-tenstar.jpg` | Photo — TenStar RP2350-USB (mini USB-A stick) | own device photo, composited on white, EXIF stripped |

## Emulator illustrations

Open the [emulator manual](../emulator/overview.md) for the corresponding
exercises. The SVGs in `emulator/` show the owner, session state,
engines, USB consumers, build selection, snapshots, retries and CI jobs.
The [Linux](emulator/linux-usb.svg), [macOS](emulator/macos-usb.svg) and
[Windows](emulator/windows-usb.svg) installation diagrams follow the same
key through each OS's USB stack.
The [source build diagram](emulator/compile.svg) maps the inputs in
`tools/emu/build.rs` to the [Cargo build](../emulator/install/source.md).
The [two-terminal diagram](emulator/test-process.svg) follows
[an existing test](../emulator/existing-tests.md) through the host USB
stack and shows where the user answers a request.
The [owner map](emulator/owner.svg) shows the process boundaries.
Follow [one assertion](emulator/assertion-flow.svg) through the Native
bridge and [compare the two workers](emulator/engines.svg). The
[session diagram](emulator/session.svg) separates state from build inputs.
The [connection states](emulator/connection-states.svg) explain which
OS owns the handles on each [route into a VM](emulator/usb.svg).
For the desktop guides, match the numbers in [the two sign-ins](emulator/event-outcomes.svg),
[the split card reply](emulator/card-chain.svg) and [the control handoff](emulator/control-handoff.svg)
to the events in their respective captures. Keep each sequence together
if you replace a screenshot.
The [profile lifecycle](emulator/profile-life.svg) follows the saved
key after its template is gone. Check [interface requirements](emulator/profile-interfaces.svg)
against the applet settings, [PIN and UV](emulator/pin-uv.svg) against
the sign-in events and [build selection](emulator/builds.svg) against
the two backend results. The [storage choices](emulator/library.svg)
show what survives a stop. Follow [a registration](emulator/state.svg)
through two copies and [a failure](emulator/recovery.svg) through the
library, owner and worker checks.
The [control clients](emulator/control-clients.svg) share a running
key. The [event pages](emulator/event-pages.svg) show the boundary
of the 128-row history with a final sequence of 142.
Check the [reconnect times](emulator/reconnect-time.svg) against the
two-cycle CLI report and [repeat sign-in](emulator/retry.svg) against
the recorded decisions. The [test connections](emulator/raw-routes.svg)
show where the wrapper bypasses the OS USB driver. The
[attestation example](emulator/attestation-flow.svg) follows the Ed25519
row from the button profile on both builds.
The [USB diagnostic](emulator/diagnose-usb.svg) follows a listening
owner to the OS that can open the key. [Login evidence](emulator/login-evidence.svg)
uses the request and response numbers in the live Events captures.
The [SDK lifecycle](emulator/sdk-ownership.svg) follows the two ways
to obtain a Device. The [SDK sign-in](emulator/sdk-sign-in.svg) uses
the request, prompt, confirmation and response numbers from the same
Native recording as `sdk-response`.
The [two-client handoff](emulator/sdk-handoff.svg) follows the expired
choice in [handoff.ts](../emulator/sdk/input.md#handoff-ts). Check the
[two forks](emulator/fork-counters.svg) against the counters from
the signed replies in `fork-counters.png`.
Edit the labels and paths in the SVGs. Check both book themes at narrow width.

Use a clean `CFBK_EMU_HOME`, an isolated USB host and disposable credentials.
Capture the running app on the indicated OS at 1440 × 900 logical pixels, or
1024 × 768 for `narrow`. Export the framebuffer at 1×. Check every
screenshot for personal paths, physical keys, PINs and account details
before adding it. Keep the text instructions usable without the images.

| PNG files in `emulator/` | Capture point |
| --- | --- |
| linux-start, linux-online | On Linux ARM64 under X11, check the USB client in an empty library. Capture New key, start a temporary Native key named default and [read its FIDO capabilities](../emulator/integrations.md#read-fido-capabilities). Capture the connected workspace with the GetInfo reply selected |
| mac-start, mac-online | On macOS with MacUSBIP available, check the USB client in an empty library. Start a temporary Native key named default and capture its connected workspace |
| windows-start, windows-online | On Windows 11 x64 with usbip-win2, capture New key with Native selected, then the connected workspace for the temporary default key. Use the egui framebuffer at 1× |
| windows-device-manager | Open Properties for the virtual USB composite device. Select Details and Hardware Ids. Include the two default IDs without the computer name or other devices |
| new, narrow, connected, workspace | Open New key, then start Native with manual presence. Leave a localhost registration pending with another temporary export running |
| registered, denied, success | Run the [local site](../emulator/first-key.md) in Chrome at 950 × 536. Capture the first registration, sign in and out, deny the next request, cancel the chooser if needed and capture the signed-out state. Capture the verified retry |
| assertion, info | Select the localhost assertion with masked hex, then filter for GetInfo |
| gestures, stop-check | Start a temporary Native key with physical gestures. Send one click, two clicks and a 1,500 ms hold. Select the last release, then open the Stop confirmation |
| request-wait, request-denied, previous-error, request-retry | Register on localhost with a Native button key. Filter by the pending sign-in sequence. Pause a second client without a lease, deny in the window and capture the paired error. Clear the filters and jump to the denied row. Repeat the sign-in and approve it |
| piv, continuation | Filter by PIV and FIDO in turn. Keep SELECT and the following commands visible |
| openpgp-aid, management-config, otp-status, oath-empty, vendor-led, rescue-config | Send the [applet commands](../emulator/desktop/exchanges.md#compare-the-applets) on an empty Native key over an isolated USB/IP connection. Search by request number and select its response |
| card-origin, otp | Filter by the first CCID GetInfo request and select the last GET RESPONSE. Switch to the OTP HID configuration request after reading all feature reports |
| input-lease, resume-test, returned | Follow the [two-terminal handoff](../emulator/desktop/handoff.md). Open Actions during the claim and again during the pause. Resume in the desktop and capture the final release |
| panel, handoff | Start a fresh display key, then pause automation and open Actions |
| builder, features | Open Board & USB and expand Cargo features on a blank profile |
| pin-fields, pin-preview, pin-ref | [Create pin.toml](../emulator/profiles.md) in the editor. Scroll the PIN list to show both policy choices. Save and preview. Open shared.toml and show the reference name |
| screen-pins, usb-settings, app-led, strict-up | Use Edit a copy on screen.toml, usb.toml, apps.toml and strict.toml. Show the two masked PINs, FIDO alone, LED and app settings, and strict presence respectively |
| source-form | Select strict.toml in New key, expand Device version & build and scroll down to Check prerequisites |
| uv-accepted | Run the local relying party with UV required and pin.toml on a Native button key. After a denial, filter by the successful assertion and show both flags |
| unlock-display, uv-access, uv-keypad, uv-register, uv-sign-in | On Native with screen.toml, capture the locked screen, first host approval, empty FIDO keypad and save prompt. Deny a sign-in at the keypad, then capture the final hold on retry |
| library | Stop the saved key and keep a separate export alive |
| export-key, import-key | In a private directory, select the stopped alice key. Enter alice.cfbk and confirm the private export. After exporting, enter imported and the same path for Import |
| save-snapshot, related | Register alice on the sample site and stop it. Enter enrolled and save the snapshot. Open Related snapshots, select enrolled, add a note and type spare as the copy name |
| restore-target, restore-backup | Create the saved spare copy, use it for a sign-in and stop it. With the related filter still on alice, target spare, confirm and capture the screen before and after the restore |
| reserved | Open the device list while alice is running on a private control path outside normal discovery |
| worker-failed, worker-up | On a disposable Native export without an importer, interrupt only its worker. Capture the fault, restart the worker and show the four events together |
| interrupted, preserved, recovered | In a [throwaway library](../emulator/recovery.md#rehearse-an-interruption-without-a-usb-driver), interrupt the test owner. Enter after-interruption, save the snapshot, inspect its source ID and capture the same key after a clean stop |
| recording, cycle-progress, cycles | Open Tests & recordings on the Native key. Set two cycles, a 3000 ms interval, a 120 s timeout and the reports directory. Capture the form, the first reconnect and the completed series |
| report | Run [two reconnects](../emulator/recordings.md#in-a-terminal) with a 500 ms interval. Open the saved HTML report and select the second cycle-ready event |
| sdk-response | Run [the Python login](../emulator/sdk/python.md#register-and-sign-in) on Native with MacUSBIP. Open the saved HTML report, select usb-response, filter for FIDO and select GetAssertion. Capture through the selected event |
| history-cut | Send 4100 step markers during a fresh export-only recording, stop the key and view the gap in the saved report |
| pw-site, pw-retries | Run the [sign-in](../emulator/sdk/playwright.md) and [retry](../emulator/ci/reports.md) specs together with the local HTML reporter and one retry. Open each test and expand Attachments |
| bad-profile, id | Try a non-hex chip ID in the editor. In a separate run start the Native strict-up build and open Device & build |
| invalid-pin, valid-pin | Filter Events by ClientPIN during the [retry exercise](../emulator/verification.md), once after refusal and again after verification |
| refusal, difference | Follow [the failed sign-in](../emulator/reproduction.md). Use Open recording on the two stopped Native sessions. Search for denied in the original and confirmed in the changed attempt |
| rejected-reply | Open the original HTML report and select the USB response at sequence 19 for request 15. Keep the status code in view |
| screen-save, screen-hold, pair-response | With Native display and a local USB client, skip onboarding, register and assert for localhost. Capture both prompts and expand Response · hex in Events |
| chooser | Start [registration](../emulator/first-key.md) with no imported key. Capture the prompt from Chrome for Testing 161.0.8219.4 on Linux ARM64 in an isolated 1024 × 768 Xvfb display |
| sleeping, after-wake | Run the Native screen board. Wait for backlight zero, then use [Wake](../emulator/desktop/input.md) on the same connection |
| dependent, revision | Open the Native [build editor](../emulator/builds.md). Select the long attestation feature and inspect its required dependency. Enter v0.5.0 in the revision field |

For the terminal images below, replay the indicated lines of local
test output in xterm.js 5.5.0. Keep identifiers from the same
attachment together. The reconnect view groups selected fields from
each status response onto two lines.

| PNG files in `emulator/` | Output source |
| --- | --- |
| mac-usb-report | With the Native key connected, keep its product name, location, manufacturer and USB IDs from `system_profiler SPUSBHostDataType` on macOS 27.3. Omit serial numbers and other devices |
| windows-reader | With Native on Windows and `--wait-pcsc`, keep GetInfo, Smart Card service status, the matching reader name, PIV SELECT and the remaining device count after stop |
| linux-port, mac-reader, windows-pnp | [Linux VHCI inventory](../emulator/install/linux.md), [Mac reader and HID checks](../emulator/install/macos.md) and [Windows PnP classes](../emulator/install/windows.md) during import and cleanup |
| reconnect | Compare [three consecutive states](../emulator/connections.md) of one Native key on macOS |
| cli-demo | Run the [driverless CLI exercise](../emulator/control.md) with Native. Keep the prompt, marker, empty poll and rejected local connect |
| watch-login | Run [watch.mjs](../emulator/api.md#watch-mjs) with the Native key and a Python FIDO client on macOS. Deny a sign-in, mark the retry and approve it. Keep rows 53–69 together with the [sign-in explanation](../emulator/reference/events.md#read-a-sign-in) |
| raw-checks | Follow the [socket tests](../emulator/protocol-tests.md#socket-tests) on Native. Keep the command, selected output and verdict for suites 10, 11 and 34 |
| attestation-rows | Run [check_attestation.py](../emulator/firmware-tests.md#check-attestation-py) with the two build IDs from [self.toml](../emulator/firmware-tests.md#build-once-and-save-both-ids). Capture the Native GetInfo line and all eleven rows |
| linux-otp-check | In the Linux ARM64 VM run [key_status.py](../emulator/troubleshooting.md#key-status-py), GetInfo and OTP status with the FIDO-only profile. Compare with a fresh default Native key after reconnect using reader discovery |
| mac-pcsc-check | On macOS with MacUSBIP run the [reader checks](../emulator/troubleshooting.md#fido-works-but-piv-has-no-reader) on two temporary Native keys, first with default settings and then with --wait-pcsc |
| windows-reopen | On Windows 11 x64 disconnect and reconnect a Native key started with --wait-pcsc. Keep the failed GetInfo at attachment 1 and both successful probes at attachment 2 |
| sdk-login | Run [the Python client test](../emulator/sdk/python.md#register-and-sign-in) on Native and [the TypeScript test](../emulator/sdk/node.md#register-and-sign-in) on Picoem. Keep the command and output through signature verification for each |
| sdk-reconnect | Run [the Node USB test](../emulator/sdk/node.md#test-usb-with-node-alone) with the spec reporter. Include the two results and totals |
| fork-counters | Run [the fork test](../emulator/sdk/state.md#include-a-registration) with Python on Native and TypeScript on Picoem. Keep the registration and all three verified counters per run |
| sdk-reopen | Run [the interface checks](../emulator/sdk/state.md#reopen-after-a-disconnect) with Python on Picoem and TypeScript on Native. Keep both PIV results, the removal check and the attachment numbers |
| revision-conflict | Give the [profile and command line](../emulator/builds.md) different revisions. Capture the launcher error |
| pytest-phases | Run the [two-worker test](../emulator/sdk/pytest.md) and append the artifact count and worker names from the local checker |
