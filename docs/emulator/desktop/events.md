<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Follow a request through Events

When a sign-in fails, find the request that asked for your touch and
check what the key sent back. One sign-in can produce several
`GetAssertion` calls. The last successful reply you saw might belong
to an earlier check.

## Follow a refusal and a retry

Register a passkey on the [local site](../first-key.md) with a
Native button key and manual confirmation. Open **Events** for that
key. Start a sign-in and leave the prompt open.

1. Choose **CTAPHID** in **All events** and search for `GetAssertion`.
   Look for the request just before the key started waiting. If the
   client first checked for a credential without asking for presence,
   you may see a complete exchange before this one.
2. Check the relying party. Here it is `localhost`. Read the number
   beside the outgoing arrow and search for that number with a `#`.
   The screenshots follow **#51**. Use the number from your session.
3. Choose **Deny**. Keep the filter in place until the reply appears.
   Then start a fresh sign-in and **Confirm** it. Clear the old filter
   to find the new request.

[![Denied request 51 and successful retry 66, each linked to its own USB response and the outcome at the site](../../images/emulator/event-outcomes.svg)](../../images/emulator/event-outcomes.svg)

The captures below come from one run of the local test site with a
Python FIDO client. Browsers can send different preliminary requests.
Read down each column. The dashed arrows point back to the original
request. The diagram skips unrelated events.

### While the key waits

[![Live banner for Request 2 above USB event 51. The inspector shows localhost and No response captured](../../images/emulator/request-wait.png)](../../images/emulator/request-wait.png)

Three numbers tell you where you are.

| On screen | What it identifies |
| --- | --- |
| **Attachment 1** | This USB connection to the key |
| **Request 2** | The current prompt for a person to answer |
| **#51** | The USB request in this session's event history |

**No response captured** is expected here. The inspector shows the
state at **#51**, when `waiting` was still false. The key started
waiting at **#52** and issued the prompt at **#53**. The banner at
the top shows the live state, even when you select an older row.

### After Deny

[![Search for number 51 now returns two rows. Response 57 points to request 51 and contains one byte, 27 Operation denied](../../images/emulator/request-denied.png)](../../images/emulator/request-denied.png)

**#57 → request #51** tells you which request failed. The only byte
in the CTAP reply was `27` (**Operation denied**). The site stayed
signed out. A card reader also sent **Power off** at **#54**. Its
reply at **#58** belongs to a different interface.

To see the human action, choose **Clear** and jump back with **‹ !**
(**Previous error**). The CTAPHID filter would hide this row.

[![Event 56 shows denied, waiting changing from true to false and the prompt being cleared](../../images/emulator/previous-error.png)](../../images/emulator/previous-error.png)

**#56** shows the prompt disappearing. The **pause** and **resume**
nearby came from a [second client inspecting the same key](handoff.md#when-a-person-answers-a-live-prompt).
You can reproduce the refusal without that client.

### After Confirm

[![Response 70 points to request 66 and reports success, 232 bytes, user present true and user verified false](../../images/emulator/request-retry.png)](../../images/emulator/request-retry.png)

This time the key received **#66**, recorded **confirmed** at **#69**
and returned **#70**. The 232-byte response includes a 70-byte
signature. **User present** is true. **User verified** is false.
The site verified the signature and accepted this sign-in. If your
site requires UV, [check the signed flags at the server](../verification.md).

## Read the two panes

**Event stream** on the left shows the filtered history. **Event
inspector** on the right can still show a paired request or response
outside that filter if the window has retained it.

| To find | What to do |
| --- | --- |
| One operation | Search for a domain, applet, operation or status such as `localhost`, `PIV`, `GetInfo` or `6A82`. Text search ignores case |
| A reply separated from its request | Type `#` and the request's sequence number. The search also checks `request_seq` and `origin_seq` |
| A change in device state | Select a row to stop following live events. Compare **Before** with **After**. Step through matches with the slider, **Previous** or **Next** |
| A refusal or loss of USB | Clear both filters and use **‹ !** or **! ›**. They find `denied`, `cancelled`, `timeout`, `usb-lost` and names ending in `failed`. Search for protocol errors by status code |
| The current exchange | Choose **Latest** to follow the newest match. Use **Clear** to remove the search text and category |

## Read a response in hex

Open [**Raw · hex** on a request](../../images/emulator/assertion.png)
to see the reassembled command. Expand **Response · hex** for the reply.

[![A separate display session shows response 22 for request 13 with masked bytes, a signature counter of 1 and UP set](../../images/emulator/pair-response.png)](../../images/emulator/pair-response.png)

In this [display run](input.md#touchscreen) the first two bytes
are `90 00`. Here `90` identifies CTAPHID CBOR and `00` means CTAP
success. A [card reply](exchanges.md#ccid-and-card-applications)
can **end** in the same two bytes with a different meaning.

**Copy hex** copies the displayed text, including `**` where the
inspector masked bytes. You cannot reconstruct the original message
from that text. **Copy JSON** copies the selected event. Check both
for domains and other identifying details before sharing them.

## When the answer is missing

1. Clear the filters. Check the key, session and attachment. A
   keepalive indicates progress. The final reply can arrive later.
2. Look for a cancellation, unplug, worker failure or gap in the
   [event sequence](../reference/events.md). The live window retains
   up to 512 rows. For a long run, [start a recording](../recordings.md)
   before trying again.
3. Compare the client log with **Time (ms)** since the owner started.
   A reply's `elapsed_us` includes time until the host reads it. That
   interval can include a person deciding whether to approve.

If the key replied successfully but the page still rejected the
sign-in, look at the browser and server logs. The key cannot see the
server's final decision.
