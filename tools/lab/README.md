<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# RS-Key Lab

Run your own tests with a virtual USB security key. Try the Linux guest
without a board or any USB setup.

```sh
docker run --rm -it ghcr.io/themaxmur/rs-key-lab
```

Inside the shell, run `echo "$RSK_LAB_HID"` to find the key. Type `exit`
to stop the VM. For a test image already on your machine, use Nix.

```sh
nix run github:TheMaxMur/RS-Key#rs-key-lab -- run my-project-tests
```

Use a [profile](../../docs/lab/profiles.md) to choose a board, select
Cargo features or set up a disposable key before your tests start.
Use the [SDK and pytest](../../docs/lab/sdk.md) to manage sessions or
the [Control API](../../docs/lab/control.md) from another language.
See the [quick start](../../docs/lab/quickstart.md),
[command reference](../../docs/lab/backends.md) and [CI examples](examples/).
The [RS-Key tests](../compat/README.md) are a separate consumer of this CLI.
