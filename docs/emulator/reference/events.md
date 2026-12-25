<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Status, events and failures

Run `cfbk-emu status alice` to see what the key is doing now. To
explain how it got there, follow one `session` through the event log.
For example, a `confirmed` event tells you the user answered. The
corresponding `usb-response` tells you how the key answered the host.
Only the application can tell you whether the login succeeded.

## Read status

| Question | Check |
| --- | --- |
| Can my local application open the key? | `ready` means a local USB connection is up. Read the required `hid`, `reader` or `otp_hid` path. For a card reader, launch with `--wait-pcsc` |
| Why does a working export show `ready:false`? | `host:false` means an external consumer owns import. Check `listening` and `usb` here, then enumerate the key inside that consumer |
| Why is `interfaces` empty? | It lists interfaces the owner monitors on its host. Check `build.interfaces` for the configured USB functions even on an export |
| Can I reuse an open handle? | Compare `session` **and** `attachment`. Reopen after a generation change even if the path looks identical |
| Can I answer now? | Read `prompt`. Check its `actions` and `request`, then check `controller`. A visible prompt can belong to a test that holds input |

### Field index

| Field group | Meaning |
| --- | --- |
| `device_id`, `name`, `control` | Saved identity, human selection and private endpoint |
| `session`, `attachment` | One owner lifetime and the current USB generation |
| `process`, `listening`, `host`, `usb`, `ready`, `state`, `fault`, `interrupted` | Process, transport and recovery state |
| `backend`, `transport`, `build`, `interfaces`, `actions` | Selected implementation, USB connection and current capabilities |
| `hid`, `otp_hid`, `reader`, `export_port` | Current host paths or loopback port. Values can be null |
| `waiting`, `request`, `button`, `keyboard`, `panel`, `touch_pending` | Active input, physical button and panel state |
| `controller`, `control_epoch`, `paused`, `pause_id` | Input ownership and breakpoint |
| `seq`, `record`, `series` | Last event, recording directory and reconnect progress |

A [prompt](actions.md#answer-a-request-or-send-physical-input)
contains `kind`, `purpose`, opaque `request`, `session`,
`attachment` and allowed `actions`. A selection can include `choices`.
Onboarding offers `set` and `skip`. A null prompt means no recognized
action yet.

## Subscribe before triggering the application

Save `session` and `seq` from the same status before the application
acts. To include a marker, issue `step` **after** saving the cursor.
The [Node watcher](../api.md#watch-mjs) does the polling for you.
Open a terminal in the directory containing the file.

```sh
node watch.mjs alice
```

Wait for `Watching alice after …`. In another terminal, run
`cfbk-emu step alice` and trigger a login. Leave the watcher running
while you answer. Press **Ctrl+C** to close the observer. The owner
and the application keep running.

### Read a sign-in

We used a Python FIDO client with the [sample site](../first-key.md)
and a Native button key on macOS. We refused one login and approved
the next.

[![Event 57 answers 53 with status 27. After marker 58, event 69 answers 65 with status 00.](../../images/emulator/watch-login.png)](../../images/emulator/watch-login.png)

| Rows | Interpretation |
| --- | --- |
| 53–57 | `GetAssertion` led to a prompt. We denied it. Reply 57 points to request 53 and reports `27`, operation denied |
| 58–62 | We marked the retry. Two `GetInfo` exchanges succeeded without asking for input |
| 63–64 | The client's first assertion had `up:false`. Its `00` reply came before a touch |
| 65–69 | The next assertion prompted for presence. After confirmation, reply 69 points to 65. The site accepted the signed result |

The first `00` after the marker would give this test a false success.
Match the operation and its request number. For example, these selected
fields from event 57 identify the failed exchange.

```json
{"event":"usb-response","seq":57,"request_seq":53,"operation":"GetAssertion","status_code":"27","result":"Operation denied","elapsed_us":46359}
```

Keep the identifiers separate.

| Identifier | Scope and use |
| --- | --- |
| `id` | Your API request and its immediate reply |
| `seq` | One event in one session. Also the cursor for the next page |
| `request_seq` | On a USB reply, the sequence of its USB request in that session. Follow `origin_seq` for [chained transfers](../desktop/events.md) |
| `request` | Opaque input token. Copy it from the active prompt when sending an answer |
| `step` | Sequence of the marker you inserted before the application operation |

### Advance a cursor without skipping rows

For a single poll on Linux or macOS, save status **before** the next
operation. This example writes a marker so you can see the first page
even without an application.

```sh
before=$(cfbk-emu status alice)
session=$(printf '%s' "$before" | python3 -c 'import json,sys; print(json.load(sys.stdin)["session"])')
after=$(printf '%s' "$before" | python3 -c 'import json,sys; print(json.load(sys.stdin)["seq"])')
cfbk-emu step alice --session "$session"
cfbk-emu events alice --session "$session" --after "$after" --timeout 3
```

In PowerShell, keep the parsed object.

```powershell
$before = cfbk-emu status alice | ConvertFrom-Json
cfbk-emu step alice --session $before.session
cfbk-emu events alice --session $before.session --after $before.seq --timeout 3
```

For the same poll on the wire, replace `S` with the session and `52`
with your cursor. In the example above, a cursor of 52 includes event 53.

```json
{"v":1,"id":7,"action":"events","session":"S","after":52,"timeout":3}
```

1. Read one page. The owner waits up to `timeout` seconds (0–30,
   default 0) when caught up. An empty page leaves the cursor unchanged.
2. Expect each row to have the original session and the next sequence.
   Process the row before advancing to **its** `seq`. Substituting
   a newer status cursor can skip unread events.
3. Poll again on a fresh connection. Each page holds up to 32 rows
   within a 60,000-byte budget. A short page can have a successor.
   Keep an overall deadline as well as a per-call timeout.
4. On `gap`, mark the interval incomplete. Read status to start a new
   observation. If the test needed the missing events, fail that check.

[![At sequence 142, after 13 loses event 14. After 14 reads four pages ending at 46, 78, 110 and 142.](../../images/emulator/event-pages.svg)](../../images/emulator/event-pages.svg)

The owner retains 128 rows. At sequence 142, `after:14` still works
because the first needed event is 15. `after:13` fails. A cursor ahead
of the owner or from a different session also returns `gap`. For a
longer history, [start a recording](../recordings.md) before the test.

## Event index

Rows carry `event`, `seq`, `session`, `attachment` and elapsed `ms`.
Allow additional fields and unfamiliar events. A `step` or `attempt`
can identify a test interval. `controller`, `control_epoch` and `fault`
describe the state after the transition.

| Events | Follow |
| --- | --- |
| `listening`, `connected`, `disconnected`, `usb-lost` | Refresh the generation and interface paths |
| `usb-request`, `usb-response` | Match response `request_seq` to request `seq` in the same session. `origin_seq` links continuations. Inspect `status_code`, `result` and `elapsed_us` |
| `waiting`, `prompt`, `input`, `button`, `confirmed`, `denied`, `timeout` | Pair the opaque input token separately from the numeric USB exchange |
| `pause`, `resume`, `pause-interrupted`, `control-released`, `control-revoked` | Recheck control before continuing |
| `cycle-started`, `cycle`, `cycle-finished`, `cycle-timeout` | Compare iteration to requested count |
| `recording`, `step`, `previous-session-interrupted` | Check the recorded interval and completeness |
| `prompt-closed` | Read the current prompt again before answering |
| `start`, `stopped`, `lost` | Recording boundaries. Check completeness in the saved report |
| `panel-starting`, `ready` | Wait for the next prompt or the required host interface |
| `control-claimed` | Recheck the lease before sending input |
| `cancelled` | The outstanding request ended. Obtain a fresh prompt |
| `power-cycle`, `restore`, `snapshot-saved` | Refresh session state and list saved copies |
| `cycle-ready`, `cycle-interrupted`, `cycle-failed` | Check the iteration and completed count before continuing |
| `connect-failed`, `disconnect-failed` | Inspect the host import and device paths |
| `backend-failed`, `creator-lost` | Inspect the fault or supervisor and follow [recovery](../recovery.md) |
| `snapshot-failed`, `restore-failed` | Preserve the original and inspect the destination |

By default the owner omits live request details from the event page.
For a private viewer you can ask for `"local_details":true` on an
`events` request. This may include decoded fields, raw bytes and
assembled messages. Keep them out of CI logs and bug reports. The
[desktop inspector](../desktop/events.md) shows the live exchange
without adding those extra fields to a recording.

## Error codes

Branch on `error.code`. `message` is diagnostic text. If a call times
out after sending input, the key may already have acted. Check the
timeline and the application before another attempt.

| Codes | Response |
| --- | --- |
| `version`, `invalid`, `unsupported` | Fix the envelope, parameters or configuration |
| `busy` | Check the current controller, recording, pause or reconnect series. Wait for the owner to release the resource |
| `state` | Check whether the required state still holds, for example a connected button or a paused test |
| `stale` | Drop the previous token or selection. Read the session, attachment and prompt again |
| `gap` | Record missing history and restart observation from fresh status |
| `timeout`, `cancelled` | Inspect progress before another attempt |
| `forbidden` | Respect the capture restriction |
| `saved` | The snapshot exists but restart failed. Look it up before proceeding |
| `uncertain`, `lost` | Treat the outcome as unknown. Inspect [recovery state](../recovery.md) |

For a closed connection or unknown code, stop the attempted action.
An observer can disconnect without issuing `stop`.
