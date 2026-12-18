<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# RS-Key Lab

See the [quickstart](../../docs/lab/quickstart.md),
[test matrix](../../docs/lab/backends.md), [custom inputs](../../docs/lab/development.md)
and [automation guide](../../docs/lab/ci.md).

Run `nix run .#rs-key-lab -- --backend both test all` from the repository root
on Linux. The default command opens a shell on the native backend. Run
`fido2-token -L` there and type `exit` to stop the VM.

Build the same controller and machines into an offline image with
`nix build .#rs-key-lab-image`, then `docker load < result` and
`docker run --rm --network none --cap-drop=ALL rs-key-lab:local demo`.

Use synthetic data only. The integrated emulator automatically grants presence,
the firmware image has no-touch enabled and the guest shell runs as root in the VM.
State is disposable unless you specify a dedicated `--store` directory.
The preview clients and draft composite algorithms are experimental.
