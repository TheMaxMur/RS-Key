<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# cfb-Key

**A USB security key with a screen worth looking at.** Turn a Raspberry Pi
RP2350 board into a passkey authenticator, SSH key and smart card. On the
touchscreen model, you can read the website and account name, enter your PIN
and approve a sign-in right on the key.

| Home | Sign in | Choose a theme |
|:---:|:---:|:---:|
| ![Dark home screen with USB, PIN and passkey status](docs/images/display-home.png) | ![Confirm a sign-in to github.com for cofob](docs/images/display-approve.png) | ![Dark theme picker](docs/images/display-theme.png) |
| ![Light home screen](docs/images/display-home-light.png) | ![Light sign-in prompt](docs/images/display-approve-light.png) | ![Light theme picker](docs/images/display-theme-light.png) |

## Why pick cfb-Key over upstream?

On a 240 × 320 screen, **a wider line for the domain makes a big difference**.
Moving the globe above the address gives the website 216 pixels instead of
163. Long names keep the right-hand end in view. Try spotting the real domain
in [this look-alike sign-in](docs/images/display-approve-lookalike.png).

- **Larger touch targets.** Apps and Settings have 60-pixel rows with a second
  line showing what each one opens.
- **A screen that feels like yours.** Choose cofob Light, cofob Dark or eight
  more palettes. The key remembers your choice, even on the next boot.
- **One board, several jobs.** Use [passkeys](docs/guides/fido2.md),
  [SSH](docs/guides/ssh.md), [Git signing](docs/guides/git.md),
  [OpenPGP](docs/guides/openpgp.md), [PIV](docs/guides/piv.md) and
  [OATH](docs/guides/oath.md).

## Try it

[Run the emulator](docs/emulator/overview.md) or build for the
**Waveshare RP2350-Touch-LCD-2.8 V1** with Nix.

```sh
git clone https://github.com/cofob/cfb-Key
cd cfb-Key
nix develop
BOARD=waveshare-touch-lcd DISPLAY_TP_CHIP=cst328 bash scripts/build.sh --features display
```

For V2 use `DISPLAY_TP_CHIP=cst3530`. See the [display guide](docs/guides/display.md)
for both revisions and [build options](docs/build.md) for other boards.

> **Experimental firmware.** The RP2350 lacks a secure element, and the project
> has had no independent security audit. Keep a second way into your accounts.
> Read the [threat model](docs/threat-model.md) and [limitations](docs/limitations.md)
> before using real credentials.

[CLI](docs/guides/cli.md) · [Terminal UI](docs/guides/tui.md) ·
[Contributing](CONTRIBUTING.md) · [AGPL-3.0-only](LICENSE) · [Credits](NOTICE)
