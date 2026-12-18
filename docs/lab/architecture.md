<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Lab architecture

The launcher starts one `rsk-emu` process and one Linux VM. A run with
`--backend both` repeats that sequence with the other emulator. The guest
and device have independent lifetimes. All automated commands stop both
processes on completion or timeout.

```text
Firefox / libfido2 / OpenSSH / OpenSC / GnuPG
                Linux HID and PC/SC
                       vhci
                        |
           restricted QEMU USB/IP link
                        |
            rsk-emu on host loopback
             /                   \
       applet crates         RP2350 in picoem
                             BootROM + S/NS ELF
```

The VM uses QEMU TCG, two virtual CPUs, 2 GiB of RAM and a read-only
SquashFS system image. Its root filesystem is temporary. A single guest
forwarding rule connects the USB/IP client to the current emulator on
loopback. There is no default route. The kernel USB stack, HID libraries,
PC/SC daemon, matching CCID driver and client software all run in the VM.
Both emulators limit IN completions to the host's USB request length, even
when the last packet contains more bytes than the remaining buffer.

The controller supplies a read-only input directory and a temporary output
directory via 9p. Each run copies only the requested source trees or files
and the built-in scenarios. The device store stays on the controller side.
Default stores are disposable. A dedicated `--store DIR` uses separate
backend filenames, an ownership marker and a lock. Keep these files private.
They can contain simulated flash, OTP and credential material.

The guest shell has root privileges inside the VM. Use trusted ELF images,
source trees and scripts. Client build scripts and custom tests can modify
the guest and its reports. Treat a shared host running another user's code
as a separate isolation problem. Run on a trusted machine and avoid mounting
a home directory or persistent credentials.

## Reproducibility

The flake locks the build inputs. The lab pins the
[RS-Key fork of picoem](https://github.com/TheMaxMur/picoem) at the revision
in the emulator manifest and checks the BootROM digest. The device package
retains the fork's licenses, notices and ROM license in `share/licenses`.
The two Nix client overrides pin source revisions and hashes. Run
`rs-key-lab version` to record the selected versions.

The composite checks use the five provisional COSE identifiers from
[JOSE/COSE draft 07](https://datatracker.ietf.org/doc/html/draft-ietf-jose-pq-composite-sigs-07).
The verifier checks both component signatures, rejects changes to either
component and checks the matching public examples from
[RFC 10073 Appendix E](https://www.rfc-editor.org/rfc/rfc10073.html#appendix-E)
with an empty application context. Only the message, public key and signature
are extracted for each example. This covers the signature construction.
Certificate issuance and a general X.509 validation profile are outside this test.

Real keys have different entropy, user presence and timing. Neither backend
measures physical RP2350 performance, electrical behavior or protection
against physical access.
