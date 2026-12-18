<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# RS-Key Lab

Run your client against a virtual USB security key. The lab opens a Linux
shell with the key attached and the client tools installed.

```sh
docker run --rm -it ghcr.io/themaxmur/rs-key-lab
```

Or use Nix.

```sh
nix run github:TheMaxMur/RS-Key#rs-key-lab
```

Try `fido2-token -L` in the shell. Type `exit` to shut it down.
The key starts fresh each time and approves touches automatically.
Use test accounts only.

[First session](../../docs/lab/quickstart.md) ·
[Choose an emulator](../../docs/lab/backends.md) ·
[Test your code](../../docs/lab/development.md) ·
[CI and reports](../../docs/lab/ci.md)
