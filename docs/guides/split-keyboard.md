<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Piantor 36 split keyboard

The `zmk` feature combines a wired Piantor 36 keyboard and RS-Key on two
RP2350-Plus controllers with 16 MiB flash. Connect the computer to the left
half. Both halves run the pinned ZMK fork; the left half also runs the existing
RS-Key authenticator. The right half holds no authenticator credentials.

The images build together with the production RS-Key transport and applets.
Hardware validation of this Core1 port is still pending. The default-profile
TrustZone captures do not establish its isolation or flash-parking behavior.
Complete the checks below before provisioning credentials.

## Architecture

```mermaid
flowchart LR
    right["Right controller: ZMK peripheral"] <-->|"native ZMK wired split / TRRS"| board
    subgraph left["Left controller"]
        board["Core0 Secure: GPIO, PIN, USB, flash"]
        auth["Core0 Secure: RS-Key worker and applets"]
        monitor["Core1 Secure: copied-message monitor"]
        zmk["Core1 NS: Zephyr + ZMK + USB framing"]
        board <--> auth
        board <--> monitor
        monitor <--> zmk
    end
    board <-->|"one composite USB device"| host["Computer"]
```

Only Core0 operates physical USB, UART, GPIO and flash. Core1's Secure monitor
copies and validates messages before Core0 services them. No NS pointer is
retained in a Secure queue. Secure FIFO parking remains enabled while Core1
waits. Flash settings occupy a separate 64 KiB Non-secure tail, outside Secure
executable flash and the credential/counter partitions. Existing 16 MiB
credential addresses and capacities are preserved.

ZMK owns ordinary behavior: the real `.keymap`, hold-tap, layers, combos,
macros and Studio. Secure code samples the left GPIOs and intercepts protected
input before ZMK receives it. Only left-half keys can enter a PIN or confirm a
request. Core1 is no longer the parallel RSA prime-search helper in this
profile; RSA generation uses the existing single-core algorithm on Core0.

## Build both halves

```sh
nix develop .#zmk -c python scripts/zmk.py fetch

nix develop .#zmk -c env BOARD=piantor36-rp2350-plus \
  RSK_TZ_OUT=target/piantor-zmk-left bash scripts/build.sh --features zmk

nix develop .#zmk -c python scripts/zmk.py right
```

The left image is `target/piantor-zmk-left/combined.uf2`; its combined ELF
includes Secure RS-Key, Core1 NS ZMK and the credential storage fence. The
right image is `target/zmk-right/zephyr/zmk.uf2`. Do not flash a standalone
left NS image. Signing and flashing remain maintainer operations; see
[production](../production.md).

`firmware/zmk/sources.toml` pins ZMK, Zephyr and their required modules.
The included patches add the NS transport selection, skip the RP2350 hardware
reset hook on the left, fix two missing C declarations and filter duplicate
split events. The resynchronizer uses standard ZMK position-event frames;
both halves must use the matching supplied profile.

The profile fixes the status LED to GP25. Stored LED wiring cannot take a key
or UART pin. GPIO presence overrides, an LED power pin and a separate user LED
are rejected. `display` and `no-touch` cannot be combined with this profile.
Physical typing stays enabled when a saved USB interface mask omits OTP.

The older `split-keyboard`-only build and `firmware-split` scanner are retained
as a separate Rust profile. They use a different split protocol and are not
compatible with these ZMK images.

## Typing and Studio

The supplied `firmware/zmk/config/piantor.keymap` uses:

```text
 Q W E R T       Y U I O P
 A S D F G       H J K L ;
 Z X C V B       N M , . /
  Esc Space Tab   Enter Backspace Delete
```

Tap Space, Tab or Enter to type; hold them for numbers/navigation, symbols or
function/media keys respectively. Hold A/S/D/F for GUI/Alt/Ctrl/Shift; hold
J/K/L/semicolon for Shift/Ctrl/Alt/GUI on the right. Hold-tap uses ZMK's
balanced flavor with a 200 ms tapping term. The profile uses six ordinary
keys plus modifiers, USB boot protocol, consumer controls and mouse reports.

Edit the `.keymap` and rebuild to configure ZMK behaviors, combos or macros.
Studio is also enabled over USB CDC serial. Hold the right Enter thumb and
press left Z to unlock Studio; its keymap changes persist in the dedicated
settings partition. Studio cannot alter the fixed Secure PIN keypad or
access authenticator credentials. Its lock and disconnect policies are ZMK's
standard policies. Reset and BOOTSEL remain RS-Key management operations;
the left profile excludes ZMK reset/bootloader bindings. USB remote wake is
not enabled; resume the computer before typing.

The composite device exposes the original OTP HID interface, a separate ZMK
HID interface, FIDO and CCID, plus Studio serial. OTP output waits while ZMK
reports held keys. Protected input suppresses both keyboard interfaces. The
BOOTSEL button retains the existing idle OTP-slot click gestures.

The right half periodically refreshes individual positions. Duplicate events
are suppressed; missing releases are repaired by the next refresh. A link
silent for 500 ms releases its forwarded positions. Initial connection,
reconnection and protected-input exit require a complete neutral right half
before new right-hand presses are forwarded.

## Local PIN and confirmation

The protected-input gesture is the first and third left thumb keys, held together
for half a second. Only the left half can supply it. An already-held gesture
cannot approve a later request. The keyboard LED is controlled by Secure code
during a request, independently of configurable ambient effects and brightness.

An awaiting request blinks briefly once per second and immediately blocks
ordinary typing on both halves. This also keeps each part of a staggered
entry gesture off the computer. Press the local Cancel key to decline a
request before entering it. Hold the gesture and release it. A touch-only
request is now confirmed. For PIN entry, choose the
PIN purpose with a left top-row key:

| Key | PIN purpose |
|---|---|
| Q | FIDO clientPIN |
| W | OpenPGP user PIN, for signing or decrypt/authenticate |
| E | OpenPGP administrator PIN |
| R | PIV PIN |
| T | Device PIN, when a device-local policy requests it |

Only the purpose of the pending request is accepted. A different selection
does not check a PIN or spend an attempt. Release the selector before typing.
PIN entry uses only the left half; the right half is suppressed and receives
no PIN data. The local keypad is fixed and independent of the computer's
language, ordinary layers and key mappings:

```text
 1 2 3 4 5
 6 7 8 9 0
 - _ . Cancel Backspace
 Previous-page Next-page Enter
```

The initial page is numeric. Other pages contain lowercase a-m, lowercase
n-z, uppercase A-M, uppercase N-Z, then punctuation. The complete page tables
are in `rsk-keyboard/src/capture.rs`; every printable ASCII character is
available. Count the short LED pulses to identify the page (one to eight).
The local buffer accepts up to 127 bytes; the requested application and its
protocol enforce their own limits. Existing host-side Unicode PIN support
is retained; the physical keypad currently enters printable ASCII.

Enter submits the PIN to the existing application verifier. A too-short
entry stays open without spending an attempt. Backspace removes one byte.
Cancel, a transport reset, timeout and completion wipe the local PIN buffer.
The keyboard remains shielded after entry or cancellation: a solid LED means
that ordinary typing is still blocked. Hold the gesture again, then release
all left keys to return to typing. Right-hand input remains quarantined until
the entire right half has been observed released. If a further confirmation request
arrives, it requires another fresh gesture.

FIDO uses built-in user verification, including the regular PIN retry and
token policies. OpenPGP and PIV use CCID secure PIN entry and retain their
separate authentication sessions. Configure the client/PC/SC driver for pinpad
use as described in [the protocol](../protocol.md#13-ccid-secure-pin-entry-pinpad).
A client using host PIN entry will still ask for its PIN on the computer.
Set/change PIN operations remain available through the existing host tools.

Without a screen the keyboard cannot show a relying-party name or command
details. The local gesture confirms the pending operation without an on-device
description of its target. It does not have the display backend's reset-window
exemption.

## Wire-level tests

`nix develop -c python tests/93_split_keyboard.py` checks FIDO built-in UV and
captures keyboard HID reports throughout entry. It first requires a real Q
press/release as a positive control; an unreadable keyboard interface cannot
produce a false isolation pass. Use a disposable configured PIN and grant the
host's HID input permission where required.

For CCID, run `tests/53_ccid_pinpad.py --applet openpgp`, then
`--applet openpgp-admin` and `--applet piv`. These are interactive and require
a driver exposing `FEATURE_VERIFY_PIN_DIRECT`.

## Remote hardware checks

Share the source revision, exact feature/board settings and SHA-256 of both
images with the person testing the keyboard. Record which image is on each
half and the host OS, browser and PC/SC stack. Never send PINs or credential
material in diagnostic logs.

1. With no credentials provisioned, check all 18 switches on each half against
   the base layout. Check pull-ups, key release, fast typing, modifiers and layers.
2. Connect TRRS with USB disconnected. The Piantor manufacturer warns against
   plugging or unplugging TRRS while powered. Test link failure by stopping or
   resetting the peripheral; verify its keys and modifiers release. After a
   reconnect, all right keys must be released before they can type again.
3. Use a disposable FIDO PIN and test local built-in UV: correct PIN, wrong PIN,
   cancel, timeout, host cancel and USB reset. Capture keyboard HID reports and
   establish that none of the PIN digits or selection keys appears there.
4. Repeat secure PIN entry for OpenPGP user/admin and PIV with the matching
   application selected. Check wrong-purpose selection and retry counters.
5. Test touch policies for FIDO/U2F, OpenPGP, PIV, OATH and OTP. A right-half
   gesture or a gesture already held before the request must not approve it.
6. Unlock Studio, change a binding, reboot and verify persistence. Confirm that
   a Studio binding cannot move the fixed Secure PIN keypad.
7. Type during RSA operations and storage writes. Check for dropped presses,
   delayed releases and queue overruns. Exercise OTP typing with held modifiers.
