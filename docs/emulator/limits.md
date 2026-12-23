<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# What an emulator run establishes

A verified assertion proves that this client and test RP completed that
operation with the selected build and transport. It cannot establish
hardware tamper resistance, secure boot provisioning, timing on a real
board or certification. [Hardware assumptions](../threat-model.md)
still apply to physical deployments.

## Protect test data

* Use disposable accounts and synthetic PINs. A file with an inline
  value, imported profile or private secret source can disclose it.
* Treat stores, snapshots, OTP state, exported ZIPs and private frames
  as credentials. Copies share keys. Never upload them as CI artifacts.
* Keep control endpoints private. Other processes under your user can
  access the same owner. Keep loopback exports away from untrusted clients.
* Automatic touch accepts unrelated applications too. Restrict it to
  isolated tests. Leave keyboard output disabled on interactive hosts.
* Live event details can contain RP identifiers, algorithms and
  descriptors. Masking protects selected fields. Inspect screenshots,
  clipboard, trace contents, browser traces, test logs and temporary
  directories before sharing anything.
* Build only trusted revisions. Cargo can run build scripts. Verify
  source provenance independently before importing a private archive.

Prefer sharing a minimal reproduction with dummy inputs and reviewed
status codes. Close clients, stop each key you own and remove private
test data according to your local retention policy.
[Check an interrupted session](recovery.md) before deleting a store.
