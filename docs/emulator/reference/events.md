<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Status, events and failures

Use [status](../connections.md) for present state and events for changes.
In a recording or log identify the owner before comparing numbers.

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

A prompt contains `kind`, `purpose`, opaque `request`, `session`,
`attachment` and allowed `actions`. A selection can include `choices`.
Onboarding offers `set` and `skip`. A null prompt means no recognized
action yet.

## Subscribe before triggering the application

1. Save `session` and `seq`. Mark the application action with `step`.
2. Trigger the client. Read `events` with `after` set to the saved
   sequence. Wait 0–30 seconds per call. Advance only through observed
   events. An empty page means no change within that poll.
3. Read again until caught up. The owner retains 128 recent events and
   returns up to 32 per page within its byte budget. On `gap` record a
   discontinuity and obtain fresh status. Never infer a missing success.
4. To cancel, stop polling and close the stream. Discard a late response.
   After a lost write check status and events without resending the input.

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

Live `local_details: true` can include decoded, raw and assembled data
omitted from ordinary events and traces. Keep these details local.

## Error codes

Branch on `error.code`. `message` is diagnostic text.

| Codes | Response |
| --- | --- |
| `version`, `invalid`, `unsupported` | Fix the envelope, parameters or configuration |
| `busy`, `state` | Check controller, connection and active series |
| `stale`, `gap` | Refresh the prompt, attachment or cursor |
| `timeout`, `cancelled` | Inspect progress before another attempt |
| `forbidden` | Respect the capture restriction |
| `saved` | The snapshot exists but restart failed. Look it up before proceeding |
| `uncertain`, `lost` | Treat the outcome as unknown. Inspect [recovery state](../recovery.md) |

For a closed connection or unknown code, stop the attempted action.
An observer can disconnect without issuing `stop`.
