<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Lab backends and commands

The examples use the executable name directly. With Nix, substitute
`nix run .#rs-key-lab --` for `rs-key-lab`. The same arguments follow
the image name in Docker.

| Backend | Executes | Choose it for |
| --- | --- | --- |
| `native` (default) | RS-Key applet crates compiled for the host | Fast iteration and client development |
| `picoem` | Combined Secure and Non-secure ELF on emulated RP2350 | BootROM, TrustZone, firmware, display and stack behavior |
| `both` | Separate sequential runs | Compare test outcomes and algorithms, ignoring random signature bytes and timing |

`rs-key-lab [options] [command] [suite]` accepts options before or after
the command. A missing command opens `shell`. Choose one backend for a
shell. `demo` runs `test fido2`. `test` defaults to `test all`.

| Suite | Checks |
| --- | --- |
| `fido2` | ES256, ES384, ES512 and Ed25519 registration and assertion |
| `pqc` | ML-DSA-44, ML-DSA-65 and ML-DSA-87 via CTAP |
| `composite` | Five draft combinations, independent verification and public RFC examples |
| `libfido2` | Command-line credential and assertion creation and verification |
| `openssh` | SK keys, file signatures and certificate-only login to a guest-local server |
| `webauthn` | python-fido2 client and relying party |
| `browser` | Headless Firefox using WebAuthn on localhost and the virtual USB key |
| `cards` | All four PC/SC suites below |
| `piv` | Application selection and OpenSC PKCS#11 slot enumeration |
| `openpgp` | Application selection and GnuPG card status |
| `oath`, `otp` | Existing RS-Key PC/SC tests on disposable state |
| `all` | All of the above in one guest per backend |

The following commands have distinct boot requirements and run separately.

```sh
rs-key-lab --backend both test upgrade
rs-key-lab --backend picoem test display
rs-key-lab --backend picoem test stack
```

`upgrade` creates ES256 and draft composite resident keys. It reopens the
same store with the classic build, verifies that only ES256 can be used
and discovered, then restores the draft build and verifies both signatures.
This uses three boots per backend and an ephemeral store.

`display` boots the display firmware and checks a nonuniform 240 × 320
ST7789 frame. Its digest identifies that capture. `stack` records aggregate
sampled high-water marks on both Secure cores and the Non-secure stack
during the five composite ceremonies through guest shutdown. Either test
opens the picoem inspection port on loopback for that run only.

## Options

- `--clients stable|preview|both` selects bundled clients. The default runs
  both. Stable tests cover classic algorithms. Preview also tests ML-DSA.
- `--touch-delay MS` delays native presence approval. The standard picoem
  test image uses no-touch firmware. The display test only reads the panel.
- `--store DIR` persists the virtual device between runs. Start with an empty
  directory. OATH, OTP, cards, all and upgrade use disposable stores only.
- `--timeout SECONDS` sets the automated timeout per boot (default 5400).
  Use `exit` to leave an interactive session.
- `--out DIR` selects the [report directory](ci.md).
  See [development](development.md) for client, firmware and script options.
