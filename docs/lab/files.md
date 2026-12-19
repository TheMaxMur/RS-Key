<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Files, interfaces and output

A Linux path printed by the client belongs to the OS that owns the USB
device. The same spelling on your host can refer to an unrelated device.
Pass files explicitly.

| Host option | OCI test process | Plain guest command |
|---|---|---|
| `--input fixtures` | Read-only `/input` | Use `run` for an input directory |
| `--out exported` | Writable `/artifacts` | Write under `/out/files` |
| `--results runs` | Launcher captures stdout, stderr and metadata | Same |
| `--store key` | No mount | No mount |
| `--control sockets/key` | No mount | No mount |

## Export a file

This example needs just the Nix launcher. Use new directories.

```sh
rs-key-lab --out exported --results runs exec -- sh -c 'echo "$RSK_LAB_HID" | tee /out/files/device'
cat exported/native/device
cat runs/native/1/stdout
```

Both files should contain the same HID path. The client chose the file
`device`. The launcher captured `stdout`. If a program prints a result
without creating a file, look in `--results`.

For an image, put the files to import in a separate directory and ask
the program to save its output under `/artifacts`.

```sh
rs-key-lab --input fixtures --out exported run my-tests
```

Choose a fresh `exported` if you ran the previous example. Lab skips
symlinks, special files, `.git`, `.env`, `build` and `target` when copying
input. Export rejects links and special files. Keep secrets, caches,
snapshots and the working store outside the input tree.

## Which interface should I open?

Use `RSK_LAB_HID` for FIDO and `RSK_LAB_READER` for cards. A composite
key can appear through both libraries. Select one protocol for a test
instead of counting every entry as a different device. See [environment
variables](environment.md) for all paths and [reading results](results.md)
for layout with more than one backend or round.
