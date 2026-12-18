<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Develop with RS-Key Lab

Run these commands in your project directory on the host. With Nix,
open a shell that puts `rs-key-lab` on your path.

```sh
nix shell github:TheMaxMur/RS-Key#rs-key-lab
```

## Test a client checkout

Point the lab at your source directory. For example, from a libfido2 checkout
run

```sh
rs-key-lab --libfido2 . test libfido2
```

For OpenSSH, run this from your portable OpenSSH checkout.

```sh
rs-key-lab --openssh . test openssh
```

The lab copies the source into the guest and builds it there. Look for
`custom` in the results alongside the bundled clients. To try the tools
by hand, leave off `test libfido2` or `test openssh`. Your build comes
first on the guest's `PATH`.

To test two changes together, pass both directories. The lab builds
libfido2 first and links OpenSSH against it.

```sh
rs-key-lab --libfido2 ./libfido2 --openssh ./openssh-portable test openssh
```

With Docker, mount the checkout read-only. From the libfido2 directory run

```sh
docker run --rm -v "$PWD:/src:ro" ghcr.io/themaxmur/rs-key-lab --libfido2 /src test libfido2
```

Use a clean checkout. The guest has no internet access. The lab skips
symbolic links and directories named `.git`, `build` or `target`.

## Use your own firmware

```sh
rs-key-lab --backend picoem --image ./combined.elf test fido2
```

Use a combined TrustZone ELF with the RS-Key USB identity and flash layout.
For unattended tests, build it with automatic touch approval. The lab runs
the ELF in picoem. It never flashes a board.

## Run a Python test

From the RS-Key repository, try the example first.

```sh
rs-key-lab --script tools/lab/examples/check.py test custom
```

The script runs in the guest with `RSK_LAB_HID` set to the virtual key's
device path. Exit with status 0 to pass. Use only source trees, scripts
and images you trust.

## Share a test case

```sh
rs-key-lab vectors --out samples
rs-key-lab vectors --replay samples/vectors.json
```

The first command saves public assertions. The second verifies them again.
Share `vectors.json` and the output of `rs-key-lab version`. Keep the
device store private.

The `rs-key-lab/vectors/1` format uses three Base64 fields per assertion.
`cose` holds the CBOR public key, `signed` holds the authenticator data
followed by the client data hash and `signature` holds the signature.
