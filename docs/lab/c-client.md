<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Test a C client with libfido2

Use this route if your application already uses a native library. The
only Lab-specific part of this client is the device path. Both device
operations and signature verification use libfido2. The example runs
without the Python SDK.

Create a new directory containing two files. The [example directory](https://github.com/TheMaxMur/RS-Key/tree/develop/tools/lab/examples/c-fido)
contains the same sources.

## Open the advertised device

Save this as `main.c`. The process refuses to run when the launcher
did not supply a virtual HID path. It creates an ES256 credential for
`lab.example`, keeps the registered public key and verifies the response
to a second random challenge.

```c
{{#include ../../tools/lab/examples/c-fido/main.c}}
```

## Build and run

Save this as `Dockerfile`. The image compiles the program on Linux and
runs it as an ordinary user. Your local compiler and libfido2 installation
are independent of this build.

```dockerfile
{{#include ../../tools/lab/examples/c-fido/Dockerfile}}
```

In the same directory, with Docker and the Nix launcher, run

```sh
docker build -t c-fido .
rs-key-lab run c-fido
rs-key-lab --backend picoem run c-fido
```

Expect `Verified assertion` and exit zero on each backend. For
[Docker alone](docker.md), use `c-fido` in the archive step. To test
that the program really requires a device, start it on its own.

```sh
docker run --rm --network none c-fido
```

Expect `No virtual HID` and exit 2. If the managed test fails at
`fido_dev_open`, check the [interface and permissions](usb-help.md)
inside the guest. If your application normally discovers devices itself,
check that it selects the FIDO HID interface when a reader is present too.

This example covers an ordinary button key and a verified signature.
A test of [user verification](verification.md) must request and check
the corresponding flags as well.

## Use the same source on a Mac

Install libfido2 and pkg-config. In the directory containing `main.c`,
build the executable and run it with [MacUSBIP](macos.md) configured.

```sh
cc main.c -o check-key $(pkg-config --cflags --libs libfido2)
rs-key-lab --backend both with-key -- ./check-key
```

The example converts the decimal IORegistry ID from Lab to the
`ioreg://` path that libfido2 expects. Each run registers a disposable
credential and verifies an assertion.
