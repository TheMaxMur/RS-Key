<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# RS-Key Lab

RS-Key Lab gives your application a virtual USB security key. You can run
your own commands and test images without a board or a change to RS-Key.

For PIN setup and interactive use, see [device profiles and the window](profiles.md).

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

With Docker alone the first command pulls the image and opens the guest.
To use the moving development build, add `:develop`. For repeatable
runs use the registry digest from your selected build.

With Nix you can start the same shell or put the launcher on your path.

```sh
nix run github:TheMaxMur/RS-Key#rs-key-lab
nix shell github:TheMaxMur/RS-Key#rs-key-lab
```

## Run your project

Start with the [smallest client](https://github.com/TheMaxMur/RS-Key/tree/develop/tools/lab/examples/hello).
Copy its Dockerfile and test.sh into an empty directory.
Build a Linux image with your client, dependencies and test command.
Use the architecture of the Lab guest, either arm64 or amd64.

```sh
docker build -t my-project-tests .
rs-key-lab --out output run my-project-tests
cat output/native/device
docker run --rm my-project-tests
```

Expect a path like `/dev/hidraw1` from Lab. The last command deliberately
runs without a key and must fail with `No virtual HID`.

Lab saves the local image and runs it inside a disposable VM. The test
can open the FIDO HID device and the guest's PC/SC socket. No host USB
access or Docker socket in the VM is needed.

## Use Docker alone

From the same directory you can run without Nix. The outer container
uses your user ID to write the exported file.

```sh
docker build -t my-project-tests .
docker save -o tests.tar my-project-tests
mkdir results
docker run --rm --network none --cap-drop=ALL --user "$(id -u):$(id -g)" \
  -v "$PWD/tests.tar:/tests.tar:ro" -v "$PWD/results:/out" \
  ghcr.io/themaxmur/rs-key-lab --out /out run --docker-archive /tests.tar
cat results/native/device
```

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


## Pin the build

Use a tested Git revision in `github:TheMaxMur/RS-Key/REV#rs-key-lab`.
On macOS this resolves the corresponding `sha-REV` Docker tag. To select a
registry digest or a local build, set `RSK_LAB_IMAGE` explicitly. Local
tags must already exist. Check `rs-key-lab version` before recording a run.
The macOS wrapper checks architecture, release and API before it starts a
test. A local Git revision can have no matching published image.

Next try [FIDO in C](https://github.com/TheMaxMur/RS-Key/tree/develop/tools/lab/examples/c-fido),
[Python](https://github.com/TheMaxMur/RS-Key/tree/develop/tools/lab/examples/python-fido)
or [PC/SC](https://github.com/TheMaxMur/RS-Key/tree/develop/tools/lab/examples/pcsc).
