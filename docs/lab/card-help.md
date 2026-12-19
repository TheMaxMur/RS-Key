<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# When a smart card operation fails

Separate discovery, connection, selection and verification. Each one can
succeed while the next fails. Record the first failing operation and
numeric status before changing the test.

## No reader

Start with a standard key and the [PIV selection program](cards.md).

```sh
rs-key-lab --wait-pcsc exec -- python3 -c "$(cat select_card.py)"
```

A missing `RSK_LAB_READER` can mean that readiness was never requested.
An ambiguous reader means the OS could not establish a unique match.
Use a dedicated guest and remove other virtual sessions from that test.
On a Linux host check pcscd, the CCID driver and support for USB
`1209:f1d2`. An OCI image needs the client library. Use the mounted
guest socket rather than starting a competing daemon.

## Connection fails

`--wait-pcsc` waits for a matching reader and card status. Only your
program calls `SCardConnect`. A visible reader can still report
`0x80100017` at connection time. This occurred under load on translated
amd64 with picoem and USB/IP. The underlying cause is unresolved.
Record the first failure and compare an isolated run on the same stack.

## Transaction failed before the PIN prompt

If `SCardConnect` succeeded, identify the first card command. A failure
on SELECT precedes VERIFY. Changing the PIN cannot resolve a failed
SELECT. Distinguish a PC/SC error such as `0x80100016` from an applet
status word such as `9000`.

In a local Lab 2.2 series the first PIV SELECT after FIDO GetInfo failed
with `0x80100016` on a display picoem key in four initial combinations
of USB/IP or usbredir and arm64 or translated amd64. Native completed
selection on both transports. A single arm64 VM also reproduced the
picoem failure. Omitting GetInfo and delaying connection did not clear it.

In those traces, the host cancelled the read after 1.57–1.58 seconds.
The chip had advanced 75–87 ms, short of its 200 ms CCID time extension
interval. This explains why the host could time out before seeing an
extension. The cause of the slow SELECT is still open. A longer launcher
timeout cannot extend an independent library timeout.

## The application answers but no keypad appears

Check whether the client requests reader-side verification and the
driver exposes the required feature. See [CCID Secure](secure.md).
Compare the same application, board and backend before changing
transport. Keep raw APDUs, test inputs and reader identifiers private.
