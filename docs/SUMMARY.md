<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Summary

[Introduction](index.md)

# Getting started

- [Quick start](quickstart.md)
- [Hardware](hardware.md)
- [Build options](build.md)
- [Releases & verification](releases.md)
- [Supply chain](supply-chain.md)
- [Linux host setup](linux.md)
- [Windows host setup](windows.md)

# Using the device

- [The `rsk` CLI](guides/cli.md)
- [FIDO2 / WebAuthn / U2F](guides/fido2.md)
- [SSH keys (`-sk`)](guides/ssh.md)
- [Git: signing + auth](guides/git.md)
- [OpenPGP card](guides/openpgp.md)
- [PIV](guides/piv.md)
- [Check older device-generated RSA keys](guides/rsa-key-check.md)
- [`age` encryption + secretspec](guides/age.md)
- [OATH — TOTP / HOTP](guides/oath.md)
- [OTP slots](guides/otp.md)
- [Seed backup](guides/seed-backup.md)
- [Backup key (pair)](guides/backup-key.md)
- [Soft-lock](guides/soft-lock.md)
- [LED](guides/led.md)
- [Trusted display](guides/display.md)
- [Terminal cockpit (rsk-tui)](guides/tui.md)
- [Audit journal](guides/audit.md)
- [Enterprise attestation](guides/attestation.md)
- [AAGUID & metadata](guides/aaguid-metadata.md)
- [Fleet tooling](guides/fleet.md)
- [FIPS-style profile](guides/fips.md)

# Production hardening

- [Production setup](production.md)
- [Signing keys](signing-keys.md)
- [OTP fuses (RP2350)](otp-fuses.md)
- [Anti-rollback](anti-rollback.md)

# Security

- [Threat model](threat-model.md)
- [Assurance case](assurance-case.md)
- [Limitations](limitations.md)
- [`unsafe` audit](unsafe.md)
- [Constant-time audit](ct-audit.md)
- [Formal model](formal.md)
  - [Assurance matrix](assurance-matrix.md)
  - [Assurance vector](assurance-vector.md)
  - [Bounds](assurance-bounds.md)
  - [Platform assumptions](platform-assumptions.md)
  - [Authorization slice design](authorization-slice.md)
  - [Token refinement pilot](token-refinement.md)
  - [Cross-reset refinement pilot](reset-refinement.md)
  - [Store refinement pilot](store-refinement.md)
  - [Verified compilation decision](verified-compilation.md)

# RS-Key Emulator

- [Choose a task](emulator/overview.md)
  - [Install on Linux](emulator/install/linux.md)
  - [Install on macOS](emulator/install/macos.md)
  - [Install on Windows](emulator/install/windows.md)
  - [Build from source](emulator/install/source.md)
- [Try a display key in a browser](emulator/web.md)
- [Register and sign in](emulator/first-key.md)
  - [Run existing tests](emulator/existing-tests.md)
  - [Use HID and PC/SC](emulator/integrations.md)
- [How the emulator works](emulator/architecture.md)
  - [Native and picoem](emulator/backends.md)
  - [USB connections](emulator/connections.md)
  - [External hosts and VMs](emulator/external-usb.md)
- [Desktop workspace](emulator/desktop/workspace.md)
  - [Button and touchscreen](emulator/desktop/input.md)
  - [Inspect Events](emulator/desktop/events.md)
  - [Requests and responses](emulator/desktop/exchanges.md)
  - [Share control](emulator/desktop/handoff.md)
- [Create a profile](emulator/profiles.md)
  - [Profile fields](emulator/reference/profile.md)
  - [PINs and verification](emulator/verification.md)
  - [Features and versions](emulator/builds.md)
- [Key library](emulator/library.md)
  - [Snapshots and copies](emulator/snapshots.md)
  - [Recover a key](emulator/recovery.md)
- [Control a running key](emulator/control.md)
  - [CLI reference](emulator/reference/cli.md)
  - [Control API v1](emulator/api.md)
  - [Actions](emulator/reference/actions.md)
  - [Status, events and errors](emulator/reference/events.md)
- [Record a session](emulator/recordings.md)
  - [Reproduce a failure](emulator/reproduction.md)
- [Protocol tests](emulator/protocol-tests.md)
  - [Firmware and attestation](emulator/firmware-tests.md)
- [Troubleshooting](emulator/troubleshooting.md)
  - [Compatibility](emulator/compatibility.md)
  - [Limits](emulator/limits.md)

# RS-Key SDK

- [Choose an SDK workflow](emulator/sdk.md)
  - [Python](emulator/sdk/python.md)
  - [asyncio](emulator/sdk/asyncio.md)
  - [Node.js and TypeScript](emulator/sdk/node.md)
  - [Input, waits and cancellation](emulator/sdk/input.md)
  - [Save and restore state](emulator/sdk/state.md)
- [SDK reference](emulator/sdk/reference.md)
  - [Call examples](emulator/sdk/operations.md)
  - [Options and records](emulator/sdk/fields.md)
  - [Python signatures](emulator/sdk/python-api.md)
  - [TypeScript declarations](emulator/sdk/typescript-api.md)
- [Test automation](emulator/ci.md)
  - [pytest](emulator/sdk/pytest.md)
  - [Playwright](emulator/sdk/playwright.md)
  - [Reports and retries](emulator/ci/reports.md)

# Internals

- [Architecture](architecture.md)
- [Host protocol](protocol.md)
- [Testing](testing.md)
- [Reproducing the evidence](reproducing.md)
- [Versions](versioning.md)
- [Motivation](motivation.md)
- [Roadmap](roadmap.md)

<!-- The governance files (CONTRIBUTING, SECURITY, COMPLIANCE) live at the repo
     root and are linked from the Introduction page. They are intentionally not
     nav entries: mdBook does not support external URLs in SUMMARY.md (it rewrites
     .md -> .html and creates broken local stub files). -->
