<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Read the bytes for each applet

Check **Type** in [Events](events.md) before reading a status code.
FIDO can speak over HID or a card connection. OTP has both a card
applet and a separate HID interface. Each route frames its replies
differently.

| Type | Where to look | Example |
| --- | --- | --- |
| CTAPHID | For CBOR, read the status after the command byte | `90 00` at the start means CBOR and CTAP success |
| CCID | For an APDU, read the last two bytes, SW1 and SW2 | `90 00` at the end means the card command succeeded |
| OTP HID | Check the report status and whether the client finished reading | `OTP 40` marks the completed configuration reply below |

Select a row to compare the decoded operation with **Raw · hex** and
**Response · hex**. The inspector joins packets and drops transport
padding. Some fields are masked. If all you see is a command number
and a length, check the status before assuming the key supports it.

## CTAPHID and FIDO

Search for `GetInfo`. You can usually find it near the start of a
[registration](../first-key.md). You can also [read the capabilities
directly](../integrations.md#read-fido-capabilities).

[![GetInfo replies with versions, algorithm IDs, extensions and separate enabled and disabled options](../../images/emulator/info.png)](../../images/emulator/info.png)

Expand **Limits, PIN policy and other capabilities**. If an algorithm
is missing from a registration, compare this reply with the algorithms
in the site's `MakeCredential` request. The key advertises its
capabilities in one exchange and the client offers its choices in the
other.

| Operation | Read the request | Check the reply |
| --- | --- | --- |
| INIT, PING | Channel and command | Channel initialization or echoed length. A keepalive only reports progress |
| GetInfo (`04`) | No site parameters | Versions, transports, algorithms, options, extensions and message limits |
| MakeCredential (`01`) | RP ID, algorithms, verification and extensions | CTAP status, attestation format and authenticator flags where decoded |
| GetAssertion (`02`) | RP ID, allowed credential count, UP and UV | [Status, signature size, counter and flags](events.md#after-confirm) |
| GetNextAssertion (`08`) | Find the preceding GetAssertion for the site and options | Check the next assertion against the same sign-in |
| ClientPIN (`06`) | Operation and length. Protected fields stay hidden | [`31` means incorrect PIN](../../images/emulator/invalid-pin.png). Check remaining retries before another attempt |
| Reset, BioEnrollment, CredentialManagement, Selection, LargeBlobs, Config | Command name or numeric CBOR operation | Check for success or an unsupported command |
| U2F via MSG | APDU header, instruction and length | Check the status word and let the U2F client validate the result |

## CCID and card applications

Filter by **CCID** and type `PIV`. A card client first chooses an
applet with SELECT. Check that exchange before interpreting the next
instruction. In this example **#9** selects PIV, **#10** returns
`9000`, **#11** asks for the version and **#12** returns it.

[![PIV SELECT and Read version exchanges. Reply 12 contains three version bytes and two status bytes](../../images/emulator/piv.png)](../../images/emulator/piv.png)

Read **CLA INS P1 P2** from left to right.

- **#9** begins with `00 A4 04 00`. The next byte, `09`, gives the
  length of the application identifier (AID). The nine bytes
  `A0 00 00 03 08 00 00 10 00` select PIV.
- **#11** is `00 FD 00 00 00`. Here `FD` is the instruction. The last
  `00` requests up to 256 bytes in this short APDU. The key returned
  five bytes, three for firmware **5.8.0** and two for `9000`.

### Compare the applets

The captures use a blank Native key and an isolated USB/IP client.
Open an applet name to see its request and reply. The middle column
shows two commands in order. The first selects the applet. The
second reads from it.

| Applet | SELECT, then command (hex) | Decoded reply |
| --- | --- | --- |
| [OpenPGP](../../images/emulator/openpgp-aid.png) | `00A4040006D2760001240100`<br>`00CA004F00` | GET DATA for `004F` reports OpenPGP 3.4 |
| [PIV](../../images/emulator/piv.png) | `00A4040009A0000003080000100000`<br>`00FD000000` | Firmware 5.8.0 |
| [Management](../../images/emulator/management-config.png) | `00A4040008A00000052747111700`<br>`001D000000` | Supported and enabled USB applications both read `0x023B` |
| [OTP](../../images/emulator/otp-status.png) | `00A4040008A00000052720010100`<br>`0003000000` | Both slots are empty |
| [OATH](../../images/emulator/oath-empty.png) | `00A4040008A00000052721010100`<br>`00A400010A74080000000000000000` | CALCULATE ALL returns zero codes |
| [Vendor](../../images/emulator/vendor-led.png) | `00A4040005F00000000100`<br>`0011000000` | LED settings for boot, idle, processing and touch |
| [Rescue](../../images/emulator/rescue-config.png) | `00A4040008A0583FC19B7E4F2100`<br>`801E010000` | Options `0x0000`, USB interfaces `0x1F` |
| [FIDO](../../images/emulator/continuation.png) | `00A4040008A0000006472F000100`<br>`801000000104` | GetInfo continues across three replies |

If SELECT failed, check the AID and [enabled applications](../reference/profile.md).
A unique prefix can identify an applet. An unknown or ambiguous AID
clears the selection. For a check through the system reader, use
[PC/SC](../integrations.md).

[![OATH CALCULATE ALL returns only the two status bytes 9000. Codes returned is zero](../../images/emulator/oath-empty.png)](../../images/emulator/oath-empty.png)

Here **#24** is a complete reply. The OATH store is empty, so the two
status bytes are all the client gets. A reply with `61xx` means
something different.

### Follow a split GetInfo reply

[![GetInfo request 35 and two GET RESPONSE commands contribute 256, 256 and 62 bytes to one CTAP reply](../../images/emulator/card-chain.svg)](../../images/emulator/card-chain.svg)

1. **#36** ends in `61 00`. The client asks for another block with
   GET RESPONSE and a short length of `00`.
2. **#38** ends in `61 3E`. The client asks for the remaining `0x3E`
   bytes (62 decimal).
3. **#40** ends in `90 00`. Remove the two status bytes from **each**
   reply and you have 574 bytes. The first is the CTAP status, `00`.
   The rest is the GetInfo map.

[![Searching for number 35 leaves four matching rows. The inspector expands the six events through response 40 and shows Assembled CTAP](../../images/emulator/card-origin.png)](../../images/emulator/card-origin.png)

Search for `#35` and select **#40**. Its `request_seq` is **39**, the
last GET RESPONSE. Its `origin_seq` is **35**, the GetInfo command.
That explains why the filter keeps **#36**, **#38** and **#40**.
Expand **Assembled CTAP · hex** for the joined reply. To also see the
two intermediate requests on the left, [filter by FIDO](../../images/emulator/continuation.png).

## OTP HID

[![OTP HID configuration command 13 in request 41 and the completed 29-byte response 42](../../images/emulator/otp.png)](../../images/emulator/otp.png)

Compare **#41** with [OTP over CCID](../../images/emulator/otp-status.png).
Here the host sent HID command `13` to read configuration. **#42**
reports firmware **5.8.0** and the same application masks as
[Management](../../images/emulator/management-config.png). The 29 bytes
describe configuration.

If the command is missing, check that the host sent a complete frame
with a valid CRC. If the reply is missing, check that it fetched the
feature reports through the final packet. The inspector omits programming
data, challenges, codes and keyboard output. See
[isolated keyboard tests](../integrations.md) for the keystroke path.
