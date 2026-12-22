<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Control API v1

Use this interface to drive one running key from any language. Start with
[the socket example](control.md#use-the-local-api-without-a-library).
For saved devices and stopped snapshots use the CLI or the SDK library.
The worker's panel, inspection and host channels are private.

## Connect

Use the `control` path returned by start or status. On Unix connect to
that Unix domain socket in a directory owned by your user with mode 0700.
On Windows read the file as ASCII and open the local named pipe it names
for duplex byte I/O. Accept only the prefix `\\.\pipe\rsk-emu-` followed
by 32 lowercase hex digits. The pipe allows the launching user's SID.
There is no TCP control port. Treat other processes running as your user
as trusted. The input lease coordinates clients, it grants no OS privileges.

Open a fresh connection per request. Write one UTF-8 JSON object and LF,
read one object through LF, then close. Each line including LF fits in
65,536 bytes. Send an integer `id` and check both it and `v` in the reply.
Use a fresh ID for correlation. Repeating an ID does not deduplicate input.

```json
{"v":1,"id":1,"action":"capabilities"}
```

A successful reply has a `result`, which can be null. An error has an
`error` object instead. Invalid framing or an invalid ID can yield a null ID.

```json
{"v":1,"id":2,"error":{"code":"stale","message":"prompt changed"}}
```

Both `capabilities` and `status` return the current status. Check
`actions` before using an operation and recheck after a fault or reconnect.
Allow additional response fields and unknown event types. The JSON Schema
in `tools/rs-key-sdk/contracts/v1.schema.json` describes the wire types.

## Follow one key

1. Save `session`, `attachment` and `seq` from status. A saved key also
   has a stable `device_id`. The session changes when the owner restarts.
2. Send `events` with that session, `after` equal to your last sequence
   number and optional `timeout` in seconds from 0 to 30. You receive
   up to 32 entries in sequence order. Advance to the last received
   `seq`, keep the cursor on an empty page and fetch again. Clients
   read independently. For live inspection only, `local_details: true`
   includes masked [USB exchanges](control.md#inspect-requests-and-responses).
3. On `gap`, mark the missing interval and fetch status. Check identity
   before continuing from the new cursor. Never infer confirmation from
   a missing event.
4. To cancel a read, close the connection and discard any late result.
   Keep polls short so the server worker also returns promptly. For an
   active reconnect series send `cancel-cycle` on a second connection.
   Closing a stream cannot undo an operation. If a reply is lost after
   sending input, the outcome is uncertain. Re-read status, prompt and
   events before deciding what to do. Never replay the action automatically.

### Match a test attempt to its events

A recording fixture sends `step` with the one-based attempt number.
From the first marked step, events carry the same `attempt`. Match steps to
requests by session, attachment and request ID. `controller`, `control_epoch`
and `fault` describe the state after the event. A disconnect or backend failure
can refer back to the request that was pending before it. Older owners can
omit these fields.

To inspect another client's recording, follow events. Only the client
that started a recording should stop it. Save the returned directory and
pass that exact value as `record` so a stale stop cannot end a newer capture.
If you attach after the first event, preserve that gap in your own log.

## Operate

Pass the observed `session` and `attachment` on mutations. The latter
requires the former. Use `prompt` for the allowed actions and opaque
`request` token. A null result means no recognized prompt.

| Actions | Request fields and result |
| --- | --- |
| `touch`, `approve`, `deny`, `select`, `enter-pin` | Echo the prompt's `request`. Supply `choice` from `choices` or a string `pin` where applicable. Treat input and frame data as private. |
| `button` | `gesture` is `click`, `hold`, `down` or `up`. Claim before down or up. Duration and interval use milliseconds. |
| `panel`, `wake`, `press`, `release` | Inspect the display, wake it, start a contact at `x`, `y` for `duration` milliseconds, or lift it. For press and button send `request: null` to require an idle key. Omitting it leaves the gesture unbound. |
| `frame` | Start at byte `offset` 0. Append decoded base64 `data`, then pass the returned `frame` ID and next offset until `size` bytes. Check `format`, `width` and `height`. Restart on stale. `safe: true` requires a recognized onboarding screen. |
| `claim`, `yield`, `take-control` | Claim returns a private `lease` and lifetime in seconds. Include it on mutations, renew with claim and release with yield. Explicit takeover requires session and attachment, revokes the old lease and cancels held input. Echo `control_epoch` from status to avoid revoking a newer controller. |
| `step`, `pause`, `resume` | `step` accepts an optional one-based `attempt` (1 to 4294967295). Once set, it stays fixed for that owner session. Add an event marker or set and clear a breakpoint. Firmware and USB keep running. On resume echo `pause_id` to select this breakpoint. For cancellation before acknowledgement, send a fresh random `pause_id` in the range 2⁵² through 2⁵³ − 1 with `pause`. Use that ID, session and attachment for cleanup even if the reply is lost. If omitted, the owner assigns the ID. Check session, attachment and request afterwards. |
| `connect`, `disconnect`, `cycle`, `cancel-cycle` | Manage a host attachment. Cycle takes `count` (1–1000), `interval` (0–60000 ms) and `timeout` (1–86400 s). Refresh host paths afterwards. |
| `power-cycle`, `restore`, `snapshot` | Reboot, reload a temporary key's initial state or save a named snapshot of a saved key with `name`. USB can disconnect briefly. |
| `record`, `stop-recording` | Start in an absolute `directory`. Pass the original `record` path when stopping your recording. |
| `stop` | Stop the whole owner. Use only for your own session or after user confirmation. Disconnecting an observer needs no stop. |

## Handle errors

Branch on `code`. Messages are for people and can change.

| Code | Response |
| --- | --- |
| `version`, `invalid`, `unsupported` | Check the envelope, operation fields and advertised capabilities. |
| `stale`, `gap` | Refresh the key, prompt, frame or event cursor. Discard old tokens. |
| `busy`, `state` | Inspect the controller, operation and connection before continuing. |
| `forbidden` | Respect the capture restriction. |
| `timeout`, `cancelled` | Inspect progress before starting another operation. |
| `saved` | The snapshot was published but the worker failed to restart. Inspect the snapshot by name and check `status.fault`. |
| `lost` | Check owner and backend status. An explicit power cycle may be available. |

For any unfamiliar error, stop the attempted operation and report the code.
