<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Read the bytes for each applet

Choose an interface in [Events](events.md). The inspector reconstructs
commands across packets. It omits transport padding and masks sensitive
fields. A command label alone does not establish support. Check the reply.

## CTAPHID and FIDO

| Operation | Inspect the request | Inspect the reply |
| --- | --- | --- |
| INIT, PING and keepalive | Channel and command | Channel initialization, echoed length or progress |
| GetInfo (`04`) | No site parameters | Versions, transports, algorithms, options, extensions and message limits |
| MakeCredential (`01`) | RP ID, algorithm list, verification and extensions | CTAP status, attestation format and authenticator flags where decoded |
| GetAssertion (`02`), GetNextAssertion (`08`) | RP, allow list count, UP and UV | Status, signature size, counter and UP/UV. Verify in the application |
| ClientPIN (`06`) | Operation and length. Protected fields are hidden | `31` indicates wrong PIN. Read the retry budget before continuing |
| Reset, BioEnrollment, CredentialManagement, Selection, LargeBlobs, Config | Command name or numeric CBOR operation | Check success or unsupported status before relying on the feature |
| U2F via MSG | APDU header, instruction and length | Read the status word and let the U2F client validate the result |

`00` means CTAP success. Examine an error code before interpreting any
payload. A generic CBOR label or byte count means detailed field decoding
is unavailable. Never paste a masked message into a replay tool.

## CCID and card applications

Start with SELECT (`00 A4 04 00`, AID length, AID). A unique AID prefix
can identify an applet. An unknown or ambiguous AID clears the selection.
Check SW1 and SW2 on SELECT before attributing the next command to it.

[![PIV SELECT and subsequent Read version, showing the command header and 9000](../../images/emulator/piv.png)](../../images/emulator/piv.png)

These exchanges used a fresh Native key and an isolated USB/IP client.
Both SELECT and the final reply returned `9000`. APDUs below omit spaces.
Use [PC/SC](../integrations.md) for a system-level check.

| Selected applet | AID sent | Next APDU | What to check |
| --- | --- | --- | --- |
| OpenPGP | `D27600012401` | `00CA004F00` | GET DATA for the AID |
| PIV | `A00000030800001000` | `00FD000000` | Read version |
| Management | `A000000527471117` | `001D000000` | Read configuration |
| OTP | `A000000527200101` | `0003000000` | OTP status |
| OATH | `A000000527210101` | `00A400010A74080000000000000000` | CALCULATE ALL on an empty test store |
| Vendor | `F000000001` | `0011000000` | Read LED settings |
| Rescue | `A0583FC19B7E4F21` | `801E010000` | Read device configuration |
| FIDO | `A0000006472F0001` | `801000000104` | GetInfo over a card connection |

[![CCID GetInfo followed by two GET RESPONSE exchanges and the decoded result](../../images/emulator/continuation.png)](../../images/emulator/continuation.png)

`61xx` asks the client to issue GET RESPONSE (`00 C0 00 00 xx`). Follow
`origin_seq` back to the first APDU. The final part can show the assembled
result. If SELECT fails, check the AID and [enabled applications](../reference/profile.md)
before retrying. Unknown bodies and private outputs stay masked.

## OTP HID

[![OTP HID response 42 for configuration request 41 on an external USB connection](../../images/emulator/otp.png)](../../images/emulator/otp.png)

A complete frame with a valid CRC lets the inspector identify the
command. The consumer must fetch the feature reports to complete the
response. Here **#42** answers **#41**. The decoded 29-byte configuration
reports firmware 5.8.0. If only the command appears, check whether the
consumer has finished reading the reports. Programming data,
challenges, codes and keyboard output are omitted. See
[isolated keyboard tests](../integrations.md).
