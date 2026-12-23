<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Owner actions

Every row uses the [v1 envelope](../api.md). Set `action` to the exact
name in the first column and add the listed fields to the same object.
Check the corresponding name in `status.actions`. A missing capability
usually means `unsupported`. While a series is active many writes return
`busy`. Unless a row specifies a different result, read the updated
status and verify the effect.

For mutations echo `session` and `attachment` from status. Supplying
attachment requires session. Add the current `lease` when reserved and
the exact `request` token for a prompt. Recheck after any `stale` reply.

| Action | Fields and result | Common rejection |
| --- | --- | --- |
| `status`, `capabilities` | No fields. Both return current status including actions | Owner unavailable |
| `events` | `session`, `after`, optional `timeout` seconds and `local_details` boolean. Returns an array | `gap` for a lost cursor |
| `prompt` | No fields. Returns current prompt or null | `lost` if backend offline |
| `claim` | Optional controller identity and existing `lease` to renew. Returns `lease` and `seconds` (15) | `busy` or expired token |
| `yield` | Pass `lease` to release held input | `stale` when already released |
| `take-control` | Session and attachment required. Echo `control_epoch`. Revokes the previous lease and cancels held input | `stale` on change |
| `step` | Optional `attempt`, integer 1–4294967295. Returns `step` sequence | Attempt cannot change in the session |
| `pause` | Optional unique `pause_id` from 2⁵² through 2⁵³−1. Adds a breakpoint | Already paused |
| `resume` | Echo `pause_id` from the paused status | Changed pause or unpaused owner |
| `touch`, `deny` | Echo the prompt request. Watch for completion in the client | Changed prompt, unavailable denial |
| `button` | `gesture` is `click`, `hold`, `down` or `up`. Edges require a claim | Disconnected or held button |
| `panel`, `wake` | Read the panel or wake the display | Button-only device |
| `press`, `release` | Press with integer pixel `x`, `y` and `duration` 1–60000 ms. Release lifts the contact | Coordinates outside frame |
| `frame` | Start at `offset` 0. Request subsequent chunks with the same `frame` ID | `forbidden` for unsafe capture or stale frame |
| `approve`, `select`, `enter-pin` | Echo request. For selection add `choice` from `choices`. For PIN add string `pin` | Wrong prompt or action |
| `connect`, `disconnect` | Local USB attachment. Read fresh paths | External consumer manages its own connection |
| `cycle` | `count` 1–1000, `interval` 0–60000 ms, `timeout` 1–86400 s. Wait for final state | Invalid parameters or disconnected key |
| `cancel-cycle` | Another connection requests cancellation | No active series |
| `power-cycle` | Restart worker and reconnect | Boot or import failure |
| `snapshot` | Saved device, new `name`. Returns snapshot information | Name conflict, active external importer or `saved` |
| `restore` | Reload a disposable device's initial state | Persistent device |
| `record` | Absolute `directory`. Retain the returned recording path | Already recording |
| `stop-recording` | Echo the original `record` path. Returns `record` | Recording changed |
| `stop` | End the owner and recording | Stale session |

For example, after saving a cursor, send the following with your
actual session and sequence.

```json
{"v":1,"id":2,"action":"events","session":"SESSION","after":42,"timeout":5}
```

`button` defaults to one 120 ms click, a 1000 ms hold and a 160 ms
gap. Only clicks repeat, up to ten. Duration is 20–10000 ms, interval
20–5000 ms and the complete sequence must fit 10000 ms. For `button`
and `press`, `request: null` requires no pending prompt. Omitting it
leaves the gesture unbound.

For `frame` concatenate decoded base64 `data` until `size` bytes. Use
the returned width, height and `rgb565be` format. Restart at zero on a
changed frame. `safe: true` restricts capture to recognized onboarding.
Treat other frames as private. [How to hand off input](../desktop/handoff.md).
