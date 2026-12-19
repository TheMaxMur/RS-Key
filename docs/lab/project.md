<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Package a test client

This two-file project is the common starting point for the [display
walkthrough](sign-in.md), [storage exercise](storage.md) and [CI](ci.md).
Create an empty directory on the host. You need Docker for the image
steps. For the guest-only path, the [launcher](install.md) is enough.
On Windows, save both files below, then follow the
[PowerShell steps to build and run the image](docker.md#run-your-own-test-image).

## Save the application

Save this as `check.py`. Like [login.py](first-login.md), it registers a
credential and verifies a fresh challenge. It can also save the public
registration or request built-in user verification. You can compare the
[standalone source](https://github.com/TheMaxMur/RS-Key/blob/develop/tools/lab/examples/python-fido/check.py)
with your copy.

```python
{{#include ../../tools/lab/examples/python-fido/check.py}}
```

Optionally, try the file in the guest with the launcher before packaging
it. The guest already has Python and python-fido2.

```sh
rs-key-lab exec -- python3 -c "$(cat check.py)"
```

Expect `Available algorithms` followed by `Verified assertion`. To deploy
your own dependencies, continue below.

## Save the Dockerfile

Place this [Dockerfile](https://github.com/TheMaxMur/RS-Key/blob/develop/tools/lab/examples/python-fido/Dockerfile)
beside `check.py`. The image provides its own Python environment. Keep
stores, tokens and test secrets out of the build directory.

```dockerfile
{{#include ../../tools/lab/examples/python-fido/Dockerfile}}
```

Build on the same architecture as the guest. From a terminal with the
Nix launcher and Docker, run

```sh
docker build -t my-fido .
rs-key-lab run my-fido
rs-key-lab --backend both run my-fido
```

With [Docker alone](docker.md), use the archive instructions after the
build. A successful `both` run prints `Verified assertion` twice, once
for each independent key. Guest output normally appears after shutdown.

## Check the test actually needs the key

```sh
docker run --rm --network none my-fido
```

Expect `No virtual HID` and a nonzero exit. The image deliberately refuses
to guess a device. A test that also passes here deserves a closer look.

| Argument after `--` | Application behavior |
|---|---|
| Omitted | Register and verify in one command |
| `enroll` | Write public registration data under `/artifacts` |
| `verify` | Read that registration from `/input` and verify a new challenge |
| `uv` | Require built-in verification for registration and assertion |
| `reset` | Pause for ten seconds after registering so a controller can reset the device |

You can now [replace the client with your own test suite](development.md).
The launcher treats these arguments as opaque application input.
