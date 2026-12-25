<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Try a display key in a browser

The browser emulator runs the firmware of the
[Waveshare touch display board](../guides/display.md) in a tab. You load a
`.uf2` file, it boots on a simulated RP2350, and you use its screen with a mouse
or a finger. You need no board, no USB/IP client and no installation.

**Use test accounts only.** The key's flash and fuses are kept unprotected in
the browser's storage.

## Build the page

The page is a directory of static files. Build it from the repository root and
serve it from your computer:

```sh
nix develop .#web -c ./scripts/build-web.sh
python3 -m http.server --directory target/web --bind 127.0.0.1 8000
```

Open `http://localhost:8000`. The page can also live on any static host, but
only over HTTPS: browsers give WebAuthn and the storage locks to secure pages.

## Load firmware

Use a `-display.uf2` file from the
[releases](https://github.com/TheMaxMur/RS-Key/releases), or
[build one](../guides/display.md). Both board revisions work. Choose the file or
drop it on the page. The file stays in the browser.

| Control | What it does |
|---|---|
| Screen | Touch, hold and slide |
| Button on the side of the board, or Space | The board's power button |
| **Replug** | Unplugs the board and plugs it in again |
| **Change firmware** | Boots another file over the same flash, as an update does |
| **Erase key** | Removes the key, its fuses and the firmware from this browser |

The key survives a reload of the page. One tab at a time can run it.

## Register and sign in

The page has a small test site. **Register** and **Sign in** call the ordinary
`navigator.credentials` API, and the key on the page answers. Hold the blue
button on its screen to approve. The site checks each signature.

**Require the key's FIDO PIN** needs a PIN on the key. Set it on the key's
screen under **Settings**, **Security**, **Set FIDO PIN**. The device PIN that
the first screen offers is a different one: it locks the menus.

## Embedding the emulator

The WebAssembly host also works with clients that provide their own WebAuthn
adapter. The small test site above requests only `credProps`. An adapter can
set credential blobs, PRF inputs and large blob operations on `Call` before
`Board.start`. Supply the WebAuthn PRF salt hashes, a fresh IV for each
exchange and a fresh nonce for each encrypted blob write. Compress large
blobs with raw DEFLATE and pass the original byte count separately. The
host handles both direct blob operations and the RS-Key encrypted array.

Poll `Board.packet()` while a call is running. Each entry describes one CTAP
request or reply, timed in emulated milliseconds from the start of the call.
PIN/UV commands and sensitive extension exchanges expose only the command,
status, length and time. Other packets can identify an account. Keep traces
private and discard them after inspection. Read PRF results from the outcome
only for the chosen credential. Never log or persist the results.

## What it does not do

- Other sites and other programs do not see this key. The page replaces the
  WebAuthn API for itself only. To connect a browser or an SSH client, use the
  [desktop emulator](overview.md).
- It speaks FIDO2 only. PIV, OpenPGP and OATH show on the screen, but no host on
  the page can reach them.
- The built-in test site answers only `credProps`. It returns `none` when
  a site does not ask for attestation.
- On a recent desktop computer the key runs in real time, and only its start
  takes about half a second longer than on the board. When a computer cannot keep
  up, the page shows the speed. The panel, the touch controller and USB are
  models. See the [emulator's limits](limits.md).
