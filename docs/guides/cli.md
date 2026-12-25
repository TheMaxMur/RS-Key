<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# cfbk — the device CLI

`cfbk` is the host-side command-line tool for a cfb-Key. It consolidates every
day-to-day and production task into one command: device status, seed backup,
secure-boot provisioning, OTP fuses, FIDO2 management, OpenPGP reset, audit
verification, fleet inventory, offboarding. It talks to the device directly:
CTAPHID over hidapi for the FIDO interface, and the CCID applets over PC/SC.

It is the canonical interface. The [terminal cockpit (`cfbk-tui`)](tui.md) is a
read-mostly companion that points you back here for anything irreversible, and
[PicoForge](https://github.com/librekeys/picoforge) is a third-party desktop GUI
over the same device-config surface ([protocol.md
§11](../protocol.md#11-integration-notes-for-picoforge)) for anyone who would
rather click than type — it is not part of this repo. Most other guides in this
section assume `cfbk` is on your `PATH` and show the exact `cfbk <group> …` command
for the task.

```mermaid
flowchart LR
    cli["cfbk (host CLI)"] -->|hidapi / CTAPHID| fido["Device — FIDO<br/>backup · audit · lock · attestation"]
    cli -->|PC/SC / pcscd| ccid["Device — CCID applets<br/>OpenPGP · PIV · OATH · rescue"]
    cli -->|USB BOOTSEL / picotool| boot["Device — bootloader<br/>flash · secure-boot · OTP fuses"]
```

## Running it

### Storage initialization and upgrades

Storage v2 initializes wholly erased storage and migrates readable legacy
storage automatically during boot, before ordinary applets or seed/PIN
provisioning run. Firmware upgrades require no storage command or physical
confirmation. Use `cfbk storage status` to read the resulting state.

Migration preserves readable routed values and existing keys, needs temporary
main-partition space for its manifest and counter backups, and refuses before
counter erasure if those backups cannot be verified. An interrupted migration
resumes automatically at the next boot. A known SDK E10 padding suffix in an
otherwise unused counter sector is ignored by the legacy reader. Other occupied
page data still requires a compatible storage layout. Keep an independent backup before an
upgrade.

Damaged v2 authority, unreadable storage or a malformed legacy page layout
keeps the device in CCID rescue mode. Automatic boot never erases occupied
storage to turn it into a fresh device. The attended `cfbk storage initialize`
and `cfbk storage import-legacy` commands remain recovery tools, with physical
confirmation; normal initialization and upgrades do not need them.

If both commands return `6581`, check `cfbk storage status` and preserve
the flash image. Both commands check for an interrupted import first.
A damaged page marker can stop that check before either command writes.
Older firmware can also report an unreadable OTP key in this state, even
when the key is readable.

Import trusts the legacy records currently readable. It cannot reconstruct a
record already discarded by CRC or identify damage that already formed a valid
legacy record. After activation, integrity is checked before codec interpretation;
remaining v2 witnesses prevent unavailable authority from falling back to legacy. An activated v2 store
requires v2-aware firmware: downgrading to the old backend is unsupported.
Preserve the flash image when recovery fails; initialization does not repair
occupied media. Endurance costs and remaining freshness limits are described
in [Limitations](../limitations.md).

The software emulator follows the same automatic initialization, migration and
recovery rules. Existing images retain their magic and geometry. Authority is
bound to the configured serial.

In the Nix dev shell, `cfbk` is already on `PATH` with every dependency pinned:

```sh
nix develop
cfbk status            # FIDO getInfo + secure-boot + backup state
cfbk --help            # all command groups
cfbk <group> --help    # a group's subcommands and flags
```

### Without Nix

`cfbk` also runs on any host with Python ≥ 3.9, packaged at `tools/`. With
[uv](https://docs.astral.sh/uv/) (no install step, an ephemeral environment),
from the repo root:

```sh
uvx --from ./tools cfbk status
uvx --from ./tools cfbk --help
```

Or install it as a persistent tool, so plain `cfbk` is on your `PATH`:

```sh
uv tool install ./tools        # then: cfbk status
pipx install ./tools           # or pipx
pip install ./tools            # or a venv + pip
```

Two dependencies wrap system libraries: `hidapi` (the CTAPHID transport) and
`pyscard` (PC/SC, for the CCID applets). macOS ships both frameworks and the
wheels work out of the box. On Linux install `pcsclite` and run `pcscd` for the
CCID half, plus udev rules for non-root HID. The full setup and the Apple-Silicon
`pyscard` rebuild note are in [tools/README.md](https://github.com/cofob/cfb-Key/blob/main/tools/README.md)
and [Linux host setup](../linux.md).

The Nix shell stays the primary, reproducible path (it also carries `picotool`,
`ykman`, `gpg`, and the test suites). The uv/pip path is for hosts without Nix.

CCID reader selection recognizes `cfb-Key`, `CFBK`, or the firmware's appended
`(cfb-key-0001)` USB serial in the PC/SC reader name. Linux pcscd uses the
driver's friendly name in place of the USB product string on some systems.

## Command groups

| Group | What it does | Guide |
|---|---|---|
| `status` | one-shot device overview (FIDO getInfo + secure-boot + backup) | [quickstart](../quickstart.md) |
| `inventory` | fleet enumeration (`list`) + identity proof (`verify`) | [Fleet tooling](fleet.md) |
| `identify` | blink a key's indicator so you can tell it from the others plugged in | [LED](led.md#identify-ctaphid-wink) |
| `backup` | wallet-style seed export / restore / finalize (BIP-39, SLIP-39) | [Seed backup](seed-backup.md) |
| `pair` | guided primary + backup (two independent keys) enrollment | [Backup key](backup-key.md) |
| `lock` | at-rest soft-lock of the FIDO seed (`enable`/`unlock`/`disable`) | [Soft-lock](soft-lock.md) |
| `flash` | check a release image (signature, checksum, provenance), then write it over BOOTSEL | [Supply chain](../supply-chain.md#verifying-a-download) |
| `secure-boot` | secure-boot provisioning + key rotation **(irreversible)** | [Production](../production.md), [OTP fuses](../otp-fuses.md) |
| `otp` | burn and verify keys, automatically seal at boot; `otp status` reads the result **(burn/seal irreversible)** | [OTP fuses](../otp-fuses.md) |
| `fido` | FIDO2 management: `set-pin`, `list-passkeys`, `attestation` | [FIDO2](fido2.md), [Attestation](attestation.md) |
| `led` | LED color / brightness per device state | [LED](led.md) |
| `openpgp` | OpenPGP applet utilities (e.g. `reset` to factory PINs) | [OpenPGP card](openpgp.md) |
| `reboot` | reboot to the app or to BOOTSEL, over CCID | — |
| `audit` | read + cryptographically verify the tamper-evident journal | [Audit journal](audit.md) |
| `offboard` | guided full wipe + signed receipt; prompts for a replug **(destructive)** | [Fleet tooling](fleet.md) |

> Note the two distinct "OTP"s: **`cfbk otp`** burns the device's at-rest master
> key into RP2350 one-time-programmable fuses (a production ritual). The
> Yubico-style **[OTP slots](otp.md)** feature (touch-to-type codes) is a runtime
> applet managed with `ykman`. They share a name, not a mechanism.

## Conventions

These hold across the whole CLI, so each group's guide does not repeat them.

### Entering a PIN

Every command that needs the **FIDO2 clientPIN** accepts it the same way: pass
`--pin <value>` for scripting, **or** omit it and `cfbk` prompts interactively
(hidden input). You never have to remember which form a given command supports.

```sh
cfbk backup export --pin 1234     # explicit, for scripts / CI
cfbk backup export                # prompts:  FIDO2 PIN:
```

The prompt is **only** shown when the device actually has a clientPIN set. A
touch-only key is never asked, so the plug-and-touch flow is unchanged. If stdin
is not a terminal (a pipe) and no `--pin` was given, `cfbk` skips the prompt and
lets the device report `device requires a PIN` rather than hanging. The
PIN-gated commands are:

- `backup export` / `backup restore`
- `audit log` / `audit verify`
- `lock enable` / `lock disable`
- `inventory verify`
- `fido list-passkeys`, `fido attestation import` / `clear`
- `fido set-pin`: `--pin` is the *current* PIN when changing. `--new-pin` sets
  the new one (prompted, with confirmation, if omitted)

This is always the FIDO2 clientPIN (the one `cfbk fido set-pin` manages), never
an OpenPGP PW1/PW3 or a PIV PIN. Those are entered only in their own tools
(`gpg`, `ykman`).

### Touch

Operations that release or sign over a secret require a **physical touch**: a
press of the BOOTSEL button while the LED blinks, within a 30-second window.
`cfbk` prints `touch the device …` to stderr before blocking. Touch-gated
commands include `backup export`/`restore`/`finalize`, `audit verify`,
`inventory verify`, `lock enable`/`disable`, and `fido attestation import`/
`clear`. Read-only commands (`status`, `inventory list`, `*/status`) need no
touch. `audit log` needs one only on a device with no PIN (the PIN token gates
it otherwise).

**One press approves one operation.** Consent is per-operation, so a press is
spent the moment the ceremony it approved returns. Holding the button through a
second prompt does nothing: lift your finger and press again. This matters
because requests from every transport are serialised, so a browser, `gpg` and
`ykman` can queue behind each other — without the rule, one long hold would
approve whatever ran next. The touch window is 30 seconds by default and never
shorter than 10, even if the device config asks for less.

### Machine-readable output

`status` and `inventory list` take `--json` for scripting: a stable object you
can pipe to `jq`. Everything else is human-formatted text.

```sh
cfbk status --json | jq '.serial, .secure_boot, .fido.clientPin'
cfbk inventory list --json        # one JSON object per connected key, per line
```

From firmware build `0x0BFB`, both commands report the page 1 and 2
bootloader and Non-secure lock copies separately from hardening.
`secure_boot.policy` contains `page1_lock_complete`, `page2_lock_complete`
and `hardening_complete`. An unreadable page has a `null` result. An older
firmware response leaves the whole policy object `null`.

If Secure Boot is enabled and both locks are complete, an older device
can still have [incomplete hardening](../production.md#completing-older-debug-hardening).
`cfbk secure-boot status` in BOOTSEL shows the individual debug flags.

After a jump in rollback versions, older firmware can underreport the
floor in `cfbk status`. In BOOTSEL, `cfbk secure-boot status` from cfbk
0.3.59 or later reads OTP directly and uses the highest set bit after
majority voting, just as the boot ROM does.

### Irreversible actions

Destructive or fuse-burning commands (`offboard`, `secure-boot`, `otp`,
`lock enable`, `openpgp reset`) require a **typed confirmation**: you type an
exact token (e.g. `LOCK-SEED`) rather than pressing a single key. Anything else
aborts. The OTP and secure-boot rituals burn one-time-programmable fuses and
cannot be undone. Read [Production setup](../production.md) before running them.

`secure-boot harden` programs both `DEBUG_DISABLE` and
`SECURE_DEBUG_DISABLE`, plus the glitch policy, and verifies all eight CRIT1
copies. Interrupted writes can be retried while page 1 remains writable.
`secure-boot lock` refuses incomplete hardening; cold-boot and debug-denial
checks on the board still precede enforcement and page locking.

### Errors and exit codes

On failure `cfbk` prints `error: <message>` to stderr and exits non-zero (`1`),
so it composes in scripts. A device-reported status is surfaced with its CTAP
code where it helps (e.g. a wrong PIN, a sealed export window, a missing OTP
DEVK) instead of a bare stack trace.

## Where next

- A linear first-run walkthrough: [Quick start](../quickstart.md).
- The read-mostly TUI companion: [Terminal cockpit](tui.md).
- Each task in depth via the [Command groups](#command-groups) table above.

## For contributors

The CLI lives in `tools/cfbk/`: one module per group, each exposing a
`register(sub)` that adds its argparse subparser, wired together in
`__main__.py`. Shared helpers (error exit, the `--pin` flag + PIN resolution,
the picotool runner, the FIDO HID connect) live in `common.py`. The raw CTAPHID
transport and CBOR codec are in `ctaphid.py`.

PIN entry goes through one chokepoint, `common.resolve_pin` (flag-or-prompt)
and `common.add_pin_arg` (the shared flag), so consistency is structural, not
per-command discipline. The pure-logic unit tests need no device:

```sh
# from tools/ (or: uv run --extra test python -m pytest …)
nix develop -c bash -c 'cd tools && python -m pytest cfbk/'
```

Host-tool changes like these do **not** bump the firmware `bcdDevice`. See
[Versions](../versioning.md).
