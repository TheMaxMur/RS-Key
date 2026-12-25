<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Owner actions

Every example in the tables shows fields to put **at the top level**
of a [Control API v1 request](../api.md). Supply `v` and a fresh integer
`id`. For writes, include the `session` and `attachment` you observed.
For example, the complete selection request looks like this.

```json
{"v":1,"id":18,"session":"S","attachment":1,"action":"select","choice":"skip","request":"R"}
```

Replace `S`, `1` and `R` with live values. In the tables, `L` stands
for the lease returned by `claim`. Add `"lease":"L"` to writes while
you hold it. Omit unused fields. In particular, `request:null` can
have a different meaning from an omitted `request`.

1. Read `status.actions` for the configuration. For example, a button
   key has no `panel` and an export has no local `connect`.
2. Check the current state. An advertised operation can still fail if
   a different client owns input, a series is active or no request is pending.
3. For a semantic answer, also check `prompt.actions` and copy that
   prompt's `request`. After `stale`, discard the answer and inspect again.

**Status** below means the [status object](events.md) in `result`.
**Delivered** means `{"delivered":true}`. Verify the effect in the
next prompt, USB response or application. Sending `attachment` requires
a matching `session`. Send both to guard against a reconnect as well as
a replacement owner.

## Inspect without a lease

| Request fields | Result |
| --- | --- |
| `{"action":"status"}` | Current status. Compare the returned session with the one you selected |
| `{"action":"capabilities"}` | Same full status, including `actions`. Like `status`, ignores session guards |
| `{"action":"events","session":"S","after":42,"timeout":3}` | Array of rows after 42. Session and cursor required. Optional timeout 0–30 seconds, fractions allowed, default 0. For a private live view, `local_details:true` includes extra fields |
| `{"action":"prompt"}` | A recognized prompt or `null`. A screen can be redrawing |
| `{"action":"panel"}` | Display readiness and panel fields. Check `input_ready` before sending a contact |
| `{"action":"frame","offset":0,"safe":true}` | First chunk of a stable onboarding screen. See [frame reads](#read-a-frame) |

## Reserve or release input

| Request fields | Result |
| --- | --- |
| `{"action":"claim","client":"python"}` | `{"lease":"L","seconds":15}`. Optional client label `python`, `node` or `gui`, otherwise `client` |
| `{"action":"claim","lease":"L"}` | Renew the same token before it expires. A different claimant gets `busy`, an expired token gets `stale` |
| `{"action":"yield","lease":"L"}` | Status. Cancel held input and release this lease |
| `{"action":"take-control","session":"S","attachment":1,"control_epoch":3}` | Status. Session and attachment required. Echo the observed epoch to detect a changed controller. Revokes input and cancels pending automatic confirmation. Claim separately to reserve input |

A lease protects markers, recording and device changes as well as
user input. Reads, `resume`, `stop` and explicit `take-control` can
proceed without the token. The owner releases input on expiry or when
a button has been held for more than ten seconds.

## Mark a step or pause a test

| Request fields | Result |
| --- | --- |
| `{"action":"step","attempt":1}` | The marker sequence, e.g. `{"step":2}`. Optional integer `attempt` from 1 to 4294967295. Once set, it stays fixed for the session |
| `{"action":"pause","request":null}` | Status with `paused:true` and a `pause_id`. Here the owner must have no pending prompt. Omit `request` to pause regardless or pass an exact token |
| `{"action":"resume","pause_id":6}` | Status with `paused:false`. Echo the current ID to avoid resuming a different breakpoint |

By default the pause ID is the pause event's sequence. A client can
supply its own unique integer from 2⁵² through 2⁵³−1. A second pause
returns `busy`. The test must wait for resume itself. USB, the lease
timer and the device keep running. [Hand control to a person](../desktop/handoff.md)
by yielding before you pause.

## Answer a request or send physical input

| Request fields | Result and prerequisites |
| --- | --- |
| `{"action":"touch","request":"R"}` | Status. Manual button prompt |
| `{"action":"deny","request":"R"}` | Status for a manual Native button. Delivered for a display prompt that offers denial |
| `{"action":"button","gesture":"click","count":2,"interval":160}` | Status. Connected manual key launched with `--free-button` |
| `{"action":"button","gesture":"hold","duration":800}` | Status. One held pulse |
| `{"action":"button","gesture":"down","lease":"L"}` | Status. Pair with `{"action":"button","gesture":"up","lease":"L"}`. Both edges need the same claim |
| `{"action":"wake"}` | Delivered. Wake the display |
| `{"action":"press","x":120,"y":160,"duration":80}` | Delivered. Integer pixel coordinates x 0–239 and y 0–319, duration 1–60000 ms |
| `{"action":"release"}` | Delivered. Lift the screen contact |
| `{"action":"select","request":"R","choice":"skip"}` | Delivered. Choose from `choices`, e.g. `set` or `skip` during onboarding |
| `{"action":"approve","request":"R"}` | Delivered. Confirm the current screen prompt |
| `{"action":"enter-pin","request":"R","pin":"123456"}` | Delivered. Supply the test screen PIN as a string to preserve leading zeroes. The input driver accepts 1–63 ASCII digits. The device applies its own PIN policy |

Use `touch` to answer a particular request. Use `button` to exercise
physical timing. A click lasts 120 ms by default, a hold 1000 ms and
the default gap is 160 ms. Only clicks repeat, up to ten. Duration is
20–10000 ms and interval 20–5000 ms. Pulses and gaps together must fit
10000 ms. Release any held button first.

For `button` and `press`, omitting `request` sends an unbound gesture.
Use `"request":null` to require an idle key, or send the exact current
token. Supplying a token cannot turn a physical gesture into a semantic
confirmation. Check the resulting [exchange](events.md#read-a-sign-in).

### Read a frame

1. Request offset 0 with `safe:true`. This requires two identical reads
   of a recognized onboarding screen. A different screen returns `forbidden`.
2. Decode `data` from base64. Advance `offset` by the **decoded byte
   count**, at most 32768 bytes. For example, the next request can use
   `{"action":"frame","offset":32768,"frame":"F","safe":true}` with the
   returned frame ID in place of `F`.
3. Check each offset and append until `size` bytes. The 240 × 320
   display returns 153600 bytes of `rgb565be` in five chunks.
   Never combine chunks from different captures.
4. A new offset-zero read replaces the capture. Input can invalidate it.
   On `stale`, discard partial data and start over at zero. A viewer can
   keep a separate capture with `preview:true` on every read.

Keep unrestricted screen pixels private. Do not fall back to an
unrestricted capture when a safe read fails.

## Manage USB and device state

| Request fields | Result and prerequisites |
| --- | --- |
| `{"action":"disconnect"}` | Status. Unplug the local key while leaving its owner running |
| `{"action":"connect"}` | Status. Reopen local interfaces using the returned paths |
| `{"action":"power-cycle"}` | Status. Reboot the worker and refresh USB. The CLI calls this `restart` |
| `{"action":"cycle","count":2,"interval":500,"timeout":90}` | Final status after reconnects. Requires a connected local key. Count 1–1000, interval 0–60000 ms, total timeout 1–86400 seconds. Defaults 1, 0 and 3600 |
| `{"action":"cancel-cycle"}` | Status. Request cancellation on a second connection. The original call can end with `cancelled` |
| `{"action":"snapshot","name":"registered"}` | Named snapshot information. Requires a saved key, unused name, no external importer, pending input or held button. Restarts the worker |
| `{"action":"restore"}` | Status. Reset a disposable key to its launch baseline. For a stopped library key, use [snapshot restore](../snapshots.md) |
| `{"action":"record","directory":"/absolute/path/reports"}` | Status. Use an absolute directory on the owner's OS. Keep the new subdirectory returned in `record` |
| `{"action":"stop-recording","record":"PATH"}` | `{"record":"PATH"}`. Echo the original subdirectory to reject a different recording |
| `{"action":"stop"}` | Status with `process:false`. Ends the owner and finalizes recording |

During `cycle`, the owner accepts the six reads above, `cancel-cycle`
and `stop`. Query `status.series` for progress. After a successful
snapshot copy a failed restart returns `saved`. Look up the existing
snapshot before doing anything else. On worker failure use the reduced
action list from `status` and follow [recovery](../recovery.md).
