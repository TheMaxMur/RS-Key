<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# RS-Key Lab

RS-Key Lab gives your application a virtual USB security key. You can run
your own commands and test images without a board or a change to RS-Key.

## Try the key

```sh
docker run --rm -it ghcr.io/themaxmur/rs-key-lab
```

In the Linux shell, check the device path and the smart card service.

```sh
ls -l "$RSK_LAB_HID"
ls /run/pcscd
exit
```

With Nix you can start the same shell or put the launcher on your path.

```sh
nix run github:TheMaxMur/RS-Key#rs-key-lab
nix shell github:TheMaxMur/RS-Key#rs-key-lab
```

## Run your project

Build a Linux image with your client, dependencies and test command.
Use the architecture of the Lab guest, either arm64 or amd64.

```sh
docker build -t my-project-tests .
rs-key-lab run my-project-tests
rs-key-lab --backend both run my-project-tests
```

Lab saves the local image and runs it inside a disposable VM. The test
can open the FIDO HID device and the guest's PC/SC socket. No host USB
access or Docker socket in the VM is needed.

## Use Docker alone

With an existing OCI archive, mount just the file. The outer image
supplies Lab and the archive supplies the project.

```sh
docker run --rm --network none --cap-drop=ALL \
  -v "$PWD/tests.tar:/tests.tar:ro" \
  ghcr.io/themaxmur/rs-key-lab run --oci /tests.tar
```

For an archive from `docker save`, use `--docker-archive` in place of
`--oci`. On macOS, the Nix launcher uses Docker too. On Linux you can
also [attach the key directly](development.md) to an existing test runner.
