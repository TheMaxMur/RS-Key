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

- [Connect a key to your workstation](emulator/overview.md)
- [Operating a key](emulator/control.md)
- [Emulator SDK](emulator/sdk.md)

# RS-Key Lab

- [Overview](lab/quickstart.md)
- [Install and check Lab](lab/install.md)
  - [Your first authentication](lab/first-login.md)
  - [Package a test client](lab/project.md)
  - [Choose an emulator](lab/backends.md)
  - [Run a checkout](lab/checkout.md)
- [Lab architecture](lab/architecture.md)
  - [USB/IP and usbredir](lab/transports.md)
  - [Device lifecycle and resets](lab/lifecycle.md)
  - [Isolation and limitations](lab/limits.md)
- [Device profiles](lab/profiles.md)
  - [Firmware and Cargo features](lab/builds.md)
  - [Prepare a key](lab/prepare.md)
  - [Keep a registration](lab/storage.md)
  - [Test an upgrade](lab/upgrade.md)
- [Interactive control](lab/window.md)
  - [Manual button presses](lab/presence.md)
  - [Verify a sign-in on screen](lab/sign-in.md)
  - [Repeat it from a terminal](lab/sign-in-cli.md)
- [Integrate a project](lab/development.md)
  - [Where to run a command](lab/commands.md)
  - [Launch with Docker](lab/docker.md)
  - [Profiles in Docker](lab/docker-profiles.md)
  - [Files and mounts](lab/files.md)
  - [Attach to Linux](lab/linux.md)
  - [Attach to macOS](lab/macos.md)
  - [Use your own VM](lab/external.md)
- [FIDO2 and WebAuthn](lab/verification.md)
  - [C client with libfido2](lab/c-client.md)
- [PIV and OpenPGP](lab/cards.md)
  - [Reader keypad](lab/secure.md)
- [OTP HID and raw USB](lab/otp.md)
- [Python SDK](lab/sdk.md)
  - [Test with pytest](lab/pytest.md)
  - [Share a key between clients](lab/environments.md)
  - [Unplug during registration](lab/reconnect.md)
- [Node.js and Playwright Test](lab/node.md)
- [CI integration](lab/ci.md)
  - [Read results](lab/results.md)
  - [GitHub Actions and GitLab](lab/pipelines.md)
- [Command reference](lab/cli.md)
  - [Launcher options](lab/options.md)
  - [Environment and paths](lab/environment.md)
  - [Profile schema](lab/profile-reference.md)
  - [Control API v1](lab/control.md)
  - [Python SDK reference](lab/sdk-reference.md)
  - [Trace and inspect a run](lab/traces.md)
  - [Supported combinations](lab/compatibility.md)
- [Troubleshooting](lab/troubleshooting.md)
  - [Startup and images](lab/startup.md)
  - [USB and HID](lab/usb-help.md)
  - [Touch, PIN and UV](lab/uv-help.md)
  - [PC/SC failures](lab/card-help.md)
  - [Clocks and timeouts](lab/performance.md)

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
