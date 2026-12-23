<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Follow a request through Events

Start the [local site](../first-key.md), open **Events** and sign in.
Select **CTAPHID** and type `GetAssertion` in the search box. Press
**Latest** to return to the newest match. Turn off **Follow live** to
read a previous exchange. **Clear** removes the filter.

[![GetAssertion request 75 for localhost with its masked payload and response 79](../../images/emulator/assertion.png)](../../images/emulator/assertion.png)

In this Native run response **#79** points back to request **#75**.
The intervening rows record user input. This assertion has UP set and
UV clear. An earlier check with UP disabled may be the browser testing
whether a credential exists. Select the exchange that actually prompted.

```mermaid
sequenceDiagram
    participant App as Site and browser
    participant OS as OS HID
    participant Key as Virtual key
    participant User as Window or SDK
    App->>OS: Sign in with a server challenge
    OS->>Key: GetAssertion 75
    Key-->>User: Presence request
    alt Confirm
        User-->>Key: Touch this request
        Key->>OS: Response 79, signed assertion
        OS->>App: Server checks signature and flags
    else Decline
        User-->>Key: Deny
        Key->>OS: Error response
        OS->>App: Retry or cancel
    end
```

## Read the two panes

Click a request or its response. Read the operation, decoded fields,
byte counts and result first. Expand **Raw · hex** and **Response · hex**
to compare the reassembled messages. **Copy hex** copies the displayed
representation. Masked bytes cannot be reconstructed from it. Treat
local details and clipboard contents as private. Even a domain can
identify a test account. **Copy JSON** copies the selected event or
the metadata on **Device & build**.

[![GetInfo filter shows supported versions, algorithms, extensions and a successful response](../../images/emulator/info.png)](../../images/emulator/info.png)

For `GetInfo` expand the limit and PIN policy section. This describes
the current build. It says nothing about which algorithms a site offered.
Use [the exchange guide](exchanges.md) for individual fields.

## Read a response in hex

[![Response 22 on the display key points to request 13, with masked response bytes and decoded flags](../../images/emulator/pair-response.png)](../../images/emulator/pair-response.png)

In this separate [display run](input.md#touchscreen), open
**Response · hex**. The first bytes `90 00` identify a CTAPHID CBOR
reply with a success status. The `**` marker replaces private content.
The inspector reports 203 bytes, a signature counter of 1, UP true and
UV false. The host still needs to verify the signature.

## When the answer is missing

The timeline shows elapsed milliseconds and sequence numbers. Before
and After show changes to the observed device state. `elapsed_us` on
a response includes time waiting for the host to read it. A keepalive
is intermediate. A cancellation, unplug, worker failure or gap in the
retained history can leave one side missing. Check the [event
cursor](../reference/events.md) and application log. The key cannot
observe browser policy or the server's final decision.
