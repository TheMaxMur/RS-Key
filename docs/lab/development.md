<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Develop with RS-Key Lab

Start with `rs-key-lab doctor` and `rs-key-lab demo`. Everything needed to
speak FIDO to the emulator is already in the guest. The user's computer
needs no board, udev rules or USB/IP setup.

## Test a client checkout

```sh
rs-key-lab --libfido2 ./libfido2 test libfido2
rs-key-lab --openssh ./openssh-portable test openssh
rs-key-lab --libfido2 ./libfido2 --openssh ./openssh-portable test all
```

Supply clean trusted trees. The controller skips symbolic links, Git
metadata, `.env`, `target` and `build`. Keep unrelated files elsewhere.
The guest runs CMake for libfido2 and configure and make for OpenSSH,
installing to `/opt/lab`. The builds use the available offline toolchain.
OpenSSH alone uses the preview libfido2 development files. Supplying both
builds the library first. A supplied client adds a `custom` profile to its
suite. The shell and custom scripts find these programs first on PATH.
Arbitrary forks can require different build flags or dependencies.

The preview pins come from [libfido2 PR 1004](https://github.com/Yubico/libfido2/pull/1004)
and [OpenSSH portable WIP PR 15](https://github.com/djmdjm/openssh-portable-wip/pull/15).
Run `version` to identify the exact revisions. They are experimental clients.
The composite tests use python-fido2 and separate verifiers.

## Supply a firmware image or test

```sh
rs-key-lab --backend picoem --image ./combined.elf test fido2
rs-key-lab --script ./tools/lab/examples/check.py test custom
```

Use a combined TrustZone ELF with the RS-Key USB identity, matching flash
layout and automatic presence for unattended tests. A UF2 file cannot
be executed directly. The image stays on the controller. No board is flashed.
A Python script runs inside the guest after enumeration and gets the
selected HID path as `RSK_LAB_HID`. Exit zero for success.

For Docker, mount each input read-only and use its container path.

```sh
docker run --rm --pull=never --network none --cap-drop=ALL \
  -v "$PWD/tools/lab/examples/check.py:/case.py:ro" \
  rs-key-lab:local --script /case.py test custom
```

## Share repeatable public examples

```sh
rs-key-lab --backend both vectors --out samples
rs-key-lab vectors --replay samples/vectors.json
```

`vectors.json` uses schema `rs-key-lab/vectors/1`. Its `assertions` array
stores three standard Base64 strings per signature. `cose` encodes a CBOR
public COSE key. `signed` is the concatenation of authenticator data and
the client data hash. `signature` is the assertion signature. Each backend
generates a fresh set. Replay verifies the supplied bytes and the negative
controls. Fresh signatures and credentials vary between runs.

For a draft interoperability report, record the draft revision, COSE
identifier, backend and version manifest. Attach the public assertions
and list which component checks passed. Include a separate stack run
when relevant. Keep device stores, client source trees, PINs and guest
logs private. Review artifacts before sharing anything externally.
