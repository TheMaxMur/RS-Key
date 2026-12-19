<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Keep a registration across runs

Suppose one test enrolls a key and another signs in. Your application
keeps the public registration. Lab keeps the key's flash and OTP. Give
the second test both halves.

Start in the [my-fido project](project.md) with the Nix launcher and
Docker. Use new paths in a private working directory. Build the image
before creating any key state.

## Enroll

```sh
rs-key-lab --store key --out exported run my-fido -- enroll
ls exported/native
```

Look for `registration`. This file contains public credential data.
`key/` contains private emulator state. Treat a copy of that directory
as a copy of the key.

## Sign in with the same key

```sh
rs-key-lab --store key --input exported/native run my-fido -- verify
```

Expect `Verified assertion`. Now leave out the store.

```sh
rs-key-lab --input exported/native run my-fido -- verify
```

Expect a client failure. The fresh key does not own the registered
credential, even though the public file is present.

## Take a snapshot

Stop any owner first. Lab locks a store while it is in use.

```sh
rs-key-lab --store key snapshot backup
rs-key-lab --restore backup --input exported/native run my-fido -- verify
```

The last command starts from a copy. Changes disappear on exit. To
keep a second independent working copy, add `--store working-copy`
to the restore command and use that store alone on subsequent runs.

```mermaid
flowchart LR
    A["Working store"] -->|snapshot while stopped| B["Backup"]
    B -->|restore| C["Temporary copy"]
    B -->|restore with store| D["Persistent copy"]
    C -->|exit| E["Discard"]
    D -->|next run| D
```

## Choose the right starting point

| Need | Use |
|---|---|
| New identity on every run | Neither store nor restore |
| Same key, including changes made by the last test | `--store` |
| Same initial credentials and counters, disposable changes | `--restore` |
| Apply a declared configuration once for many tests | [Prepare a profile](prepare.md) |
| Repeat an image with a fresh writable layer and key per round | [Repeat a test](results.md#repeat-a-test) |

A snapshot has no live CPU or RAM state. A restored key may still need
unlocking. Native and picoem have separate identities even when prepared
from the same TOML. For the other backend, enroll it and keep its own
`exported/picoem/registration`.
