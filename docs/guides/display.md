<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Trusted display

**Experimental.** A cfb-Key variant for a screen-and-touch RP2350 board (the
reference target is the **Waveshare RP2350-Touch-LCD-2.8**). The screen turns the
key into a *trusted display*: the operations that matter (approving a sign-in,
typing a PIN) happen on the device's own glass, not on the host. A compromised or
phishing host cannot fake what you see or capture what you type. Concretely:

- An **Approve / Deny** prompt paints the *real* relying party for every
  signature. A signature cannot be obtained without a physical tap on a screen
  showing the true `rpId`.
- **PINs are entered on-screen** (a FIDO `clientPIN`/UV, a device PIN, and the
  OpenPGP / PIV PINs over CCID) and never cross USB.
- An on-device browser lets you **inspect and prune** credentials (delete a
  passkey, read the applet state) without a host.

The whole feature is `dep:`-gated. A standard key without a screen compiles
**none** of the UI or driver code (the gate asserts the `cfbk-ui` crate is absent
from the default firmware image), so an ordinary build is byte-for-byte
unaffected.

The splash screen and status bar read **cfb-Key**. USB product identification
stays the same. The two built-in cofob themes follow the
[cofob design system](https://design.cofob.dev/llms.txt), with colours
quantized to RGB565 for this panel.

| cofob Dark (default) | cofob Light |
|---|---|
| ![Ready with USB connected, PIN set and zero passkeys](../images/display-home.png) | ![The same Home screen in light mode](../images/display-home-light.png) |
| ![Sign-in request for cofob at github.com](../images/display-approve.png) | ![Sign-in request in light mode](../images/display-approve-light.png) |
| ![PIN entry with eight tries remaining](../images/display-pin.png) | ![PIN entry in light mode](../images/display-pin-light.png) |

The display uses four-bit coverage for Manrope labels and IBM Plex Mono
values. Icons, status indicators, rounded cards and controls
blend their edges into the surface below them. The device does this with integer
geometry even for controls narrower than their rounded corners.
It uses retained panel writes without a framebuffer or a heap. A full
page is recorded once as compact drawing commands. The firmware compares keyed
128-bit tags for 32×32 visual-state tiles and merges the changed tiles. Typed UI
components can provide smaller exact damage before composition. Idle Home polls
for touch every 16 ms, matching the tabs. Switching tabs keeps the status bar
in place and repaints the area covered by either page and the two navigation
items that changed. Opening a dialog or blanking the panel discards the saved
page bounds. The next tab then takes the full rendering path. Each changed
rectangle uses two 8-row RGB565 buffers while PIO DMA sends the other buffer.
The renderer clips each raster to the band once and writes runs of equal
pixels directly into the buffer. It copies common background rows from
templates in flash.
The buffers use the active stack and do not reduce permanent RAM. RLE checkpoints
and a vertical command index let each band start at its own data. One panel
address window stays open for each rectangle. Small animations still use direct
partial redraws, and there is no antialiasing setting to manage. A scene or SPI
failure stops UI input before an incomplete prompt can stay active.

The display build runs the RP2350 at 160 MHz. A TX-only PIO program emits one
serial bit every two cycles, for an 80 MHz panel clock. A complete 240×320
RGB565 transfer has a 15.36 ms wire-time floor. Both of those numbers are past
what the parts are rated for — the RP2350 is specified to 150 MHz and this
project had recorded 62.5 MHz as the ST7789's write ceiling — so what that costs,
and which of this repo's measurements stop covering this flavor, is written down
in [limitations.md](../limitations.md). A key without a screen sets no clock and
is unaffected.

## Try it without a board

The screens on this page are not photographs — they are what `cfbk_ui::render`
draws, at the panel's own 240×320. The same renderer runs in a window:

```sh
cargo run --manifest-path tools/emu/Cargo.toml --target "$HOST" --features raw-sdl -- raw --display
```

That is the whole flow, not a viewer. The ambient loop, the Approve/Deny hold,
the on-screen PIN pad and the Settings menu are the code the board runs
(`crates/cfbk-display`); a mouse held on a button enters it through the same
`TouchPad` a finger does, and the power button is the space bar. So the ceremony
this page is about — *a signature cannot be had without a tap on a screen naming
the true relying party* — can be tried before deciding whether to buy the
hardware.

`--taps <file>` replaces the mouse with a script — one contact per line,
`x,y[,hold_ms[,gap_ms]]` in panel pixels, `#` for a comment — so a sequence that
takes six taps to reach can be replayed instead of performed:

```text
# Settings → Security → FIDO PIN
209,301
119,162
119,123
```

Run `cfbk-emu raw --screenshots docs/images` to regenerate the examples.
Each screen has a dark version and a second file ending in `-light.png`.

To run the compiled firmware itself, build the ordinary display image below,
then launch it with `cfbk-emu raw --image target/trustzone/combined.elf --display`.
The window shows pixels captured from the firmware's PIO serial output. Mouse
contacts become CST328 or CST3530 I2C reports; Space drives the board's wake GPIO. Add
`--headless` for scripted runs. In image mode, tap-script hold and gap durations
follow the emulated clock, so a slow host cannot turn a short contact into a
long approval hold. See [display image testing](../testing.md#display-image-testing)
for the runner and its limits.

This exercises firmware instructions, rendering and USB framing against models
of the panel and touch controller. Physical display timing, electrical I2C
behaviour and touch calibration still require the board.

## Building and flashing

Use the package for your board revision. Both use the same ST7789 display,
but their touch controllers have different I²C addresses and register maps.
With the wrong image the screen draws normally and touches do not register.

| Board revision | Touch controller | I²C address | Nix package |
|---|---|---|---|
| V1 | CST328 | `0x1A` | `firmware-display` |
| V2 | CST3530 | `0x58` | `firmware-display-v2` |

Check the board silkscreen or the controller address to identify the revision.
[Waveshare board specifications](https://www.waveshare.com/wiki/RP2350-Touch-LCD-2.8)

```sh
nix build .#firmware-display     # V1 → result/firmware-display.uf2
nix build .#firmware-display-v2  # V2 → result/firmware-display-v2.uf2

# Build V2 from source with the TrustZone builder.
nix develop -c env BOARD=waveshare-touch-lcd DISPLAY_TP_CHIP=cst3530 \
  bash scripts/build.sh --features display
```

The source build writes `target/trustzone/combined.uf2`. Omit
`DISPLAY_TP_CHIP=cst3530` for V1. The board preset selects 16 MiB of flash
and disables the addressable LED, freeing GPIO16 for the backlight.

The board's BAT_PWR button (GPIO25 by default) wakes and sleeps the panel.
Sleeping blanks the screen, locks the on-device UI when a device PIN is set,
and aborts any interrupted host prompt. See [Build options](../build.md) for
`WAKE_PIN` and `WAKE_ACTIVE_HIGH`.

Flash it like any other image (BOOTSEL → `picotool load`, [hardware.md](../hardware.md)).
Two notes:

- The build output is **unsigned**. On a secure-boot device you still
  `picotool seal --sign` it before loading ([signing-keys.md](../signing-keys.md),
  [anti-rollback.md](../anti-rollback.md)). The RP2350 boot ROM verifies the
  signature on boot.
- You can reach BOOTSEL from the panel itself: **Settings → Firmware → reboot to
  BOOTSEL** (a deliberate hold). The reboot routes through the worker so live RAM
  secrets are scrubbed first.

## What's on screen

A bottom **navigation bar** carries four peer tabs, each captioned:

| Tab | What it shows |
|---|---|
| **Home** | A calm "Ready" and a status card: USB, whether a device PIN is set, and the resident-passkey count (cached, refreshed only at modal boundaries). |
| **Passkeys** | The resident credentials, one row per relying party. |
| **Apps** | A read-only browser for the OpenPGP / PIV / OATH applets. |
| **Settings** | Display, Security, Firmware, Audit log, Backup, Factory reset. |

## Approve / Deny — the anti-phishing core

Any operation that needs user presence paints a **trusted prompt** naming the
operation and the **real relying party**, and waits for a deliberate action:

- A WebAuthn **registration** shows an *Add passkey* screen (relying party +
  account, **Cancel / Save**).
- A **sign-in** and the generic OpenPGP / PIV touch prompts share an **approve**
  screen with the relying party and a **Hold to approve** button. **Deny** refuses
  with `OPERATION_DENIED`.

![Add passkey for cofob at github.com, with Cancel and Save](../images/display-register.png)
![Add passkey in light mode](../images/display-register-light.png)

Every prompt waits for the previous finger to lift before it will accept a tap,
and a prompt that runs out of time is denied rather than approved — a finger
resting on *Save* when the window expires cancels the registration, it does not
confirm it. The release wait has a floor of its own, so shortening the presence
timeout in the device config cannot shrink it away.

Because the device only knows the relying-party *string* (and its hash), it
shows that string verbatim, never a host-supplied brand logo. A relying-party id
too long for the box is **clipped with a truncation marker**, and the clip keeps
the **registrable-domain suffix** (a leading `…` ellipsis) rather than the head.
So a padded look-alike such as `accounts.google.com.attacker.com` can never hide
its real domain (`…attacker.com`) behind the cut.

![A clipped domain still shows attacker.com at the end](../images/display-approve-lookalike.png)

This holds on every screen that
shows an attacker-chosen `rpId`: the approve and enrollment prompts and the
Passkeys manager's list, service-detail title and Confirm-Delete card. A
device-local nickname (which you set, not the host) keeps its head instead.

## Entering a PIN on the trusted screen

![Device PIN with Scramble PIN pad enabled](../images/display-scrambled.png)
![Scrambled keypad in light mode](../images/display-scrambled-light.png)

The panel has an on-screen numeric **PIN pad**: digits are masked, an **eye
toggle** reveals them briefly so you can check before committing, and the minimum
length shows as placeholder dots. Every PIN screen **names which credential it is
collecting** in the header (**Device PIN**, **FIDO PIN**, **PIV PIN** / **PIV
PUK**, or the OpenPGP PINs), so the independent PINs are never confused. The
New / Confirm / current step rides in the caption beneath. The PIN never leaves
the device.

Whichever way the PIN arrives — typed on the pad or sent by the host — the panel asks
before a `pinUvAuthToken` is issued (CTAP 2.1 §6.5.5.7 requires the consent on any
authenticator with a display). Declining ends the operation with `OPERATION_DENIED`
and costs no PIN retry, since the question comes before the PIN is checked. So
`ykman fido` and anything else needing a token waits on a tap here.

This backs four things:

- **Built-in user verification.** getInfo advertises `options.uv`. A PIN typed on
  the pad mints a `pinUvAuthToken` via `clientPIN` (`getPinUvAuthTokenUsingUvWithPermissions`),
  checked against the same `EF_PIN` the host `clientPIN` path uses. A platform can
  also skip the token: `makeCredential` / `getAssertion` carrying `options: {uv:
  true}` collect the PIN on the pad directly (CTAP 2.1 §6.1.2 step 11.2), and that
  entry counts as the ceremony's user presence, so the response sets `up` without
  the spec requiring a second gesture. The panel still asks: pad first, then the
  Approve / Deny card, because that card is the only screen naming the relying
  party — the pad carries a trusted, firmware-supplied title and never
  relying-party text.
  With `alwaysUv` on, a request that brings no `pinUvAuthParam` takes the same
  route instead of being refused with `PUAT_REQUIRED`. Declining on the pad ends
  the operation with `OPERATION_DENIED` — deliberately, since the code CTAP would
  have the device send instead (`PUAT_REQUIRED`) asks the host to prompt for the
  same PIN, which would make the refusal meaningless. A wrong PIN still falls back
  to the host path.
- **CCID secure PIN entry (pinpad).** A display build advertises `bPINSupport`
  and handles `PC_to_RDR_Secure`, so GnuPG (OpenPGP PW1/PW3) and OpenSC (PIV PIN)
  collect the PIN on the trusted screen. The PIN never crosses USB in pinpad
  mode. Details and host-driver caveats: [protocol.md §1.3](../protocol.md).
- **U2F under alwaysUv.** A screenless key has to switch CTAP1/U2F off once
  `alwaysUv` is on, since a touch proves no verification. A pad with a PIN set is the
  exception CTAP 2.1 §7.2.4 allows, so U2F keeps working here — each register and
  authenticate names itself on screen (*Register key?* / *Sign in?*) and then collects
  the PIN on the panel. Turning `alwaysUv` on before setting a PIN still disables it;
  there would be nothing to verify against.
- **First-run onboarding.** A fresh, PIN-less device offers a *Set a PIN?* screen
  at first run. Declining is remembered (a flag in `EF_DISPLAY`) so the offer
  isn't repeated until a factory reset.

## Passkeys

![The trusted display's Passkeys tab on a device with no resident credentials, showing a key glyph and the empty-state message "No passkeys yet"](../images/display-passkeys.png)

The Passkeys tab lists resident credentials by relying party (real `rpId` +
account count) and drills into a per-account detail where a passkey can be
**deleted** on-device (gated by the device PIN, then a hold), decrypted on the
device, never on the host. The detail's pencil opens a character-wheel **rename**
that sets a short **device-local nickname** for the relying party, shown in place
of its `rpId`. The nickname is sealed at rest (a dedicated `EF_RPNICK` region),
wiped by a reset, and (unlike a host `updateUserInformation`) never re-seals the
credential, so the passkey keeps working. The trade-off: the nickname is
device-local and not seen by host credential managers.

![The trusted display's per-service passkey detail for github.com: a back chevron and a pencil rename affordance beside the title, two account rows (cofob, and cofob-work marked UV), and a "2 accounts" footer](../images/display-service.png)

## Apps — a read-only credential browser

![The trusted display's Apps tab listing three applets as read-only rows: OpenPGP (0 keys), PIV (0 slots) and OATH (0 codes), each with a chevron to drill in](../images/display-apps.png)

The Apps tab reads applet state **without a PIN**. No key material, PIN or public
point is ever shown, and no OATH code is computed (the device has no clock).

- **OpenPGP**: the Signature / Encryption / Authentication slots with each one's
  algorithm, the signature counter and PW1/PW3 attempts; a per-slot detail with
  the SHA-1 fingerprint and touch policy; and a **Card holder** row (name / login
  / URL / language).
- **PIV**: the 9A/9C/9D/9E slots with algorithm and PIN/PUK attempts, a per-slot
  detail (PIN/touch policy, key origin, cert presence), and a **Retired & F9** row
  listing the *populated* retired key-management slots (82–95) and F9. From it,
  **Generate key** creates a key (EC P-256/P-384, Ed25519, X25519, or RSA
  2048/3072/4096) into the next *free* retired slot, gated by the device PIN and
  a hold, restricted to empty slots (add-only, never overwrite). It writes the key
  alone, as a host generate does; make its certificate from the host. A slot whose key
  was moved or deleted still holds its certificate, so it is not free until that
  certificate is deleted (`ykman piv certificates delete 82`). There is no
  management-key auth: physical presence at the panel *is* the authorisation.
- **OATH**: the stored credentials (label, TOTP/HOTP, a padlock when
  touch-gated), each with a detail (type, HMAC algorithm, digits, TOTP step).

![The trusted display's OpenPGP overview: Signature (Ed25519), Encryption (X25519), an empty Authentication slot and a Card holder row, with the signature counter and PIN attempts along the bottom](../images/display-openpgp.png)
![The trusted display's PIV overview: Authentication (P-256), Signature (RSA-2048), empty Key Management and Card Auth slots, a "Retired & F9" row showing 2 populated slots, and the PIN / PUK attempt counts](../images/display-piv.png)
![The trusted display's OATH list: three credentials — GitHub:cofob (TOTP, padlocked for touch), AWS:root (TOTP) and Bank:counter (HOTP) — above the note that codes are shown in the cfb-Key app](../images/display-oath.png)

## Settings

### Display themes

Open **Settings → Display → Theme**. Tap **cofob Dark** or **cofob Light**
on the first page to switch immediately. A checkmark marks the current
selection. Each row previews the background, text and accent colours.
Use the arrows to browse the three pages. The original palette and all seven
Base16 choices remain available.

![Theme picker with cofob Dark selected](../images/display-theme.png)
![Theme picker with cofob Light selected](../images/display-theme-light.png)

The key saves a selection after a short pause or when you leave Settings.
A new or factory-reset key starts in **cofob Dark**. Upgrading keeps a
previously saved theme, including **cfb-Key Original**. A settings record
without a theme or with an unknown ID starts in **cofob Dark**.

### Settings menu

![The trusted display's Settings menu with three entries, Display, Security, and Firmware (showing the running bcdDevice build), above the navigation bar](../images/display-settings.png)

![The Display menu includes Theme](../images/display-controls-light.png)
![Security includes PIN settings, audit log, backup and reset](../images/display-security-light.png)

The three rows open the following menus.

- **Display**: backlight brightness (PWM), the display-sleep timeout,
  the touch timeout and the theme. All four persist across reboots. Brightness,
  sleep and theme use the `EF_DISPLAY` flash record. The touch timeout uses
  `EF_PHY`'s `PresenceTimeout`, the same field `cfbk hw --touch-timeout` writes,
  so the panel and the host tool stay in sync. A configuration lock shuts the host
  tool's write and not the panel's, which no host can reach.
- **Security**: set / change the **device PIN** and the **FIDO clientPIN** (each
  chosen entirely on the panel). Changing the clientPIN asks for the current one
  first, and that prompt *is* the card's `changePIN` check: a **wrong** entry
  spends a retry **and** ends any `pinUvAuthToken` a plugged-in platform holds,
  exactly as a wrong old PIN sent over USB does — the platform just asks for the
  PIN again. Then a **PIV PIN** sub-menu: change the PIV PIN,
  change the PUK, unblock a blocked PIN with the PUK, or **protect the management
  key**. *Protect mgmt key* generates a random AES-256 management key, seals it
  and marks it PIN-protected, the ykman `--protect` scheme, so a host then uses
  the management key with just the PIV PIN (which alone grants management access,
  a trade-off the panel states and gates behind the device PIN and a hold). Any
  existing host `PivmanData` (its PIN-change timestamp and other flags) is
  preserved (the obsolete derived-key salt is dropped, exactly as ykman does).
  Last on the page, **Scramble PIN pad** — a toggle, **off by default**. On, the
  ten digit keys are laid out afresh at random for every PIN entry (and again
  between the "New PIN" and "Confirm PIN" steps), so a fingerprint trail, a worn
  patch of glass, or an onlooker who sees your hand but not the panel learns
  nothing from *where* you tapped. It buys nothing against anyone who can see the
  screen — they read the digits off it — and it costs muscle memory: entry is
  slower and mistyping is likelier, against a limit of three wrong PINs per power
  cycle. That trade is the owner's to make, which is why it ships off.
- **Firmware**: the installed `bcdDevice` build and chip serial, the real OTP
  secure-boot fuse state (it warns when secure boot is off rather than claiming a
  check it isn't doing), and the hold-to-**reboot into BOOTSEL** for an over-USB
  update.

![The trusted display's Firmware screen: the installed build number under a chip glyph, "Updates arrive over USB." and an amber warning that updates are NOT verified, the chip serial, and a blue Verify & install button](../images/display-firmware.png)
- **Audit log**: the most recent device-journal events (sign-ins, passkeys
  added, PIN changes, lockouts, resets, power cycles), colour-coded, newest first.

![The trusted display's Audit log: five colour-coded rows newest first — Signed in (now), Passkey added (5m), PIN blocked (1h), PIN changed (2h), Powered on (1d) — with a "5 events" footer](../images/display-audit.png)
- **Backup**. An honest view of the recovery-seed export **window**: whether a
  seed is present and whether its one-time export has been **sealed**. While the
  window is open, **Show recovery** (gated by the device PIN) paints a 24-word
  **BIP-39** phrase or a `T`-of-`N` **SLIP-39** share set **on the trusted
  screen**, derived on the device, never crossing USB, behind a hold + warning,
  wiped the instant they're shown. **Seal backup** closes the window for good
  (until a factory reset). See [seed-backup.md](seed-backup.md).

![The trusted display's Backup screen: an amber "Review needed — Seed export still open." card above rows reading Seed: Present and Backup window: Open, with Show recovery phrase and Seal backup buttons](../images/display-backup.png)
- **Factory reset** clears user data across applets, scrubs flash and reboots
  after the device PIN and a hold. Org attestation, the [PIV F9
  identity](piv.md#attestation) and fused OTP / secure-boot state survive.

A display build is also exempt from the [power-up window](fido2.md#factory-reset)
that makes a screenless key refuse a host `authenticatorReset` more than ten
seconds after it was plugged in. That window exists to stop a wipe being approved
by a press collected under some other pretext; here the panel names the operation,
so a host reset is accepted whenever you confirm it on screen — no replug.

## Security model

![The trusted display's Locked screen: a padlock glyph centred above "Locked" and the hint "Touch to unlock"](../images/display-locked.png)

The device PIN (`EF_DEVICE_PIN`, its own sealed record + retry counter) gates the
on-device UI (unlock, on-device delete, factory reset) independently of FIDO.
The device **boot-locks** when a device PIN is set. A *forgotten* device PIN is
cleared only by a host `authenticatorReset` (the sole recovery, since the lock
gates on-device Settings). Every device-driven ceremony (a granted Approve, an
on-device delete, a factory wipe) ends on a brief success confirmation.

This is an experimental variant. Read [threat-model.md](../threat-model.md) and
[limitations.md](../limitations.md) for what the trusted display does and does not
defend against.

## See also

- [Build options](../build.md): the `display` feature and its knobs.
- [Hardware](../hardware.md): boards and flashing.
- [Host protocol §1.3](../protocol.md): CCID pinpad secure PIN entry.
- [FIDO2 / WebAuthn](fido2.md) · [PIV](piv.md) · [OpenPGP](openpgp.md) · [Seed backup](seed-backup.md).
