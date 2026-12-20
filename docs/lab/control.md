<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Control API v1

Standalone [Emulator](../emulator/control.md) and Lab speak the same
protocol. In the example below Lab owns the emulator. Your command can run in a VM while
a second terminal controls the key. Start with an automatic key.

```sh
mkdir -m 700 sockets
rs-key-lab --control sockets/key --transport usbredir exec -- sleep 300
```

In another terminal, try a bus reset, then a replug.

```sh
rs-key-lab --control sockets/key device status
rs-key-lab --control sockets/key device reset
rs-key-lab --control sockets/key device disconnect
rs-key-lab --control sockets/key device connect
```

For manual presence add `--manual`. Pass `--touch-control sockets/presence`
to create a second endpoint limited to status, events and presence.
Only share that endpoint with a touch agent. All sockets require a
private parent directory owned by the launcher user. Keep other endpoints
and stores out of that agent's filesystem. Socket permissions do not
isolate processes running with the same account.

## Which operations can I use?

| Owner or endpoint | Operations to discover |
|---|---|
| Owner | `step` records a numbered test marker and returns its number. |
| Any controller | `status`, `capabilities`, `events` |
| Free button on a full endpoint | `button` with the requested `gesture` |
| Manual button | `touch`, also `deny` on native |
| Full endpoint with manual input or screen | `prompt`, `claim`, `yield` |
| Known display layout | Semantic input plus panel operations listed below |
| Managed host or guest | Replug, power cycle, `reset` on usbredir or `host-reset` on USB/IP |
| Persistent owner | `stop` ends the export or host attachment |
| Temporary owner | `cancel` interrupts the command |

Use the returned `actions` list for this socket. The touch-only socket
cannot operate the display, change USB attachment or cancel a session.
`wait-for-prompt` is a CLI polling helper. A wire client polls `prompt`.

## Free button input

Check for `button` in `actions`. Start a button key with `--free-button`.
Send the current `session` and `attachment` with each gesture.

```json
{"v":1,"id":2,"action":"button","session":"abc","attachment":1,"gesture":"click","count":2,"duration":120,"interval":160}
```

`click` accepts 1–10 presses. Durations range from 20 to 10000 ms and
intervals from 20 to 5000 ms, with a 10000 ms total budget. `hold` defaults
to 1000 ms. For `down` and `up` first `claim` input and supply the returned
`lease` on both edges. Renew with `claim` before expiry and `yield` when
finished. Losing the lease releases the button. Read `button` events
and the current `button` level in `status`. Keep using `touch` with the
active request ID for a single presence response.

## Frames

Use one local stream connection per request. Unix owners use a Unix
socket. Standalone Windows owners use a private named pipe. Send one UTF-8 JSON object
terminated by LF and read one line. The limit in both directions is
65,536 bytes including LF. Use an integer `id`, API version `v` and an
`action`. Check the echoed version and ID. Ignore unknown fields in v1.
Tools using the original unversioned socket must update their framing.

```json
{"v":1,"id":1,"action":"status"}
{"v":1,"id":1,"result":{"session":"abc","seq":2,"backend":"native","transport":"usbredir","attachment":1,"ready":true,"waiting":false,"request":null,"process":true,"listening":true,"usb":true,"hid":"/dev/hidraw1","reader":null,"actions":["status","capabilities","events","touch","deny","cancel","claim","yield","prompt","connect","disconnect","power-cycle","reset"]}}
```

`capabilities` returns the same snapshot. Discover actions on the actual
socket. `process` means the emulator is running, `listening` means export
startup succeeded and `usb` indicates an attachment. The guest supplies
`hid` after enumeration and `reader` after `--wait-pcsc`. These paths belong
to the attached OS. For external QEMU only USB attachment is observable.
A null reader can mean the check was never requested.

## Events and presence

Start with the session and sequence from a snapshot. Long-poll with
`after` set to the last sequence processed and a timeout of 0 to 30 seconds.

```json
{"v":1,"id":2,"action":"events","session":"abc","after":2,"timeout":5}
{"v":1,"id":2,"result":[{"seq":3,"attachment":1,"event":"waiting","request":"abc/1/7"}]}
{"v":1,"id":3,"action":"touch","request":"abc/1/6"}
{"v":1,"id":3,"error":{"code":"stale","message":"no matching pending presence request"}}
{"v":1,"id":4,"action":"touch","request":"abc/1/7"}
{"v":1,"id":4,"result":{"session":"abc","seq":4,"backend":"native","transport":"usbredir","attachment":1,"ready":true,"waiting":false,"request":null,"process":true,"listening":true,"usb":true,"hid":"/dev/hidraw1","reader":null,"actions":["status","capabilities","events","touch","deny","cancel","claim","yield","prompt","connect","disconnect","power-cycle","reset"]}}
```

Treat presence IDs as opaque. Pass the exact ID to `touch` or to native
`deny`. Confirmation means the launcher forwarded the answer. Check
the operation result separately. Use `--request ID device touch` on
the CLI. Without an ID the interactive command reads the current one.

Batches contain up to 32 ordered events. An empty batch means the poll
expired. Resume with the last sequence even after reconnecting the socket.
The last 128 events are retained. On `gap` or a different session take a
fresh snapshot and discard outstanding confirmations. Each backend in
`both` starts a new session. Events include `connected`, `ready`,
`disconnected`, `reset`, `host-reset`, `power-cycle`, `waiting`,
`confirmed`, `denied`, `cancelled` and `timeout`. The latter distinguishes
a native presence timeout. On picoem the end of an unanswered request
is observed as cancellation. A lost connection can leave the outcome
unknown. Read status before issuing another command.

## Recover from an error

| Code | Next action |
|---|---|
| `invalid`, `version`, `size` | Check framing, version, fields and byte count before sending again. |
| `unsupported`, `forbidden` | Read capabilities on this endpoint and check who owns the session. |
| `busy`, `state` | Check outstanding input leases and USB attachment. |
| `stale`, `gap` | Take a fresh snapshot and discard earlier request IDs. |
| `timeout`, `runtime` | Check client and session status before deciding whether another operation is appropriate. |

Match codes, never message text. To watch without sending device input,
save this as [monitor.py](https://github.com/TheMaxMur/RS-Key/blob/develop/tools/lab/examples/control/monitor.py) and run `python3 monitor.py sockets/key` during
the first example. The script prints a snapshot and one event batch.
An empty list is normal when the key stays idle for five seconds.

```python
{{#include ../../tools/lab/examples/control/monitor.py}}
```

## Operate the panel from a terminal

Start the same client and [display profile](profiles.md#use-the-screen)
without a window. Linux and macOS use a private Unix socket. For guest
commands on macOS, the launcher relays requests through Docker. The guest has no access to the controller.

```sh
mkdir -m 700 sockets
rs-key-lab --control sockets/key --profile display.toml --secrets ~/.lab/secrets.toml run my-tests
```

In a second terminal, ask what the key is showing.

```sh
rs-key-lab --control sockets/key device prompt
```

Use the returned `request` in place of `ID`. On a fresh display, the
onboarding choice `skip` continues without setting a local lock. A
registration with built-in UV may ask for consent, then a PIN and a
final confirmation. Read each new prompt before replying.

```sh
rs-key-lab --control sockets/key --request ID --choice skip device select
rs-key-lab --control sockets/key --kind confirmation device wait-for-prompt
rs-key-lab --control sockets/key --request ID device approve
rs-key-lab --control sockets/key --kind pin device wait-for-prompt
rs-key-lab --control sockets/key --request ID device enter-pin
```

Use `device deny` with the current ID to reject a prompt. In CI supply a
private single-line file with `--pin-file PATH` before `device enter-pin`.
It holds just the test PIN. The TOML secrets file serves preparation only.
Choose the file based on the expected prompt purpose. Never approve
unknown requests or send every PIN prompt the same value.

A CLI query prints JSON. `prompt` returns `null` when the screen cannot be
classified. `wait-for-prompt` polls until the selected kind or `--timeout`.
A delivered response returns `{"delivered":true}`. Control commands return
0 on delivery or 125 on a controller error, including a stale request.
The client has its own exit code and decides whether verification passed.

| Action | Fields and result |
|---|---|
| `prompt` | `session`, `attachment`, `request`, `kind`, `purpose`, permitted `actions` and optional `choices`. Button keys report `presence`. Display keys can report `pin`, `selection` or `confirmation`. |
| `enter-pin`, `select` | Send `request` plus `pin` or `choice` on the owner socket. |
| `approve`, `deny` | Send `request`. Hold duration is measured on the device. |
| `panel`, `frame` | Panel status and a frozen portrait RGB565 big-endian image. `sleeping` includes a blanked backlight on picoem. Request offset zero, then pass the returned `frame` ID and successive byte offsets. Decode base64 `data` until `size` bytes. A new capture invalidates the previous ID. |
| `press`, `release`, `wake` | A press takes integer `x` from 0 to 239, `y` from 0 to 319 and `duration` in milliseconds from 1 to 60000. Release ends it early. `wake` presses and releases the power button. An awake display can go to sleep and lock. |
| `claim`, `yield` | Claim returns a private `lease` and its lifetime in `seconds` (currently two). Send it with input and renew with `claim` using the same lease before expiry. The window renews automatically. Yield or expiry releases the contact. |

On picoem, attaching a USB host starts a new boot. For a managed guest
the window can show the initial screen while `panel.input_ready` is false.
Holds use device time. Lab reports a stalled clock after 30 seconds
without progress. The client and session keep their own deadlines.
Use `wait-for-prompt` before entering a PIN. On picoem the controller
waits for the same screen across two sensor polls and discards pending
input across boots. With `device export` the
external host controls when it attaches.

For a custom display build, check `panel.input_ready` before using raw
touch input. Lab waits for display writes and touch sensor activity.
USB enumeration alone cannot show whether the ELF drives the screen.

The controller recognizes visible controls on known builds. It supports
the first-run choice and a subset of keypad titles. For another screen
use the window. An unchanged prompt after a response can be ambiguous.
Lab refuses to repeat it without a visible transition. Use a fresh
request after a replug. Keep screen data and socket access private.
The limited presence socket cannot read frames or enter a PIN.

Cancelling the session or disconnecting the key interrupts a PIN
entry in progress. Lab releases the contact and reports a stale request
to the input controller. Digits already sampled by the device can still
have an effect. Check the client result before starting another operation.

## Owner operations

Most applications launch the CLI directly and wait for its exit. An
existing session accepts device actions only. To control the launch of
commands over JSON, run `rs-key-lab --control sockets/owner service`.
This socket grants command execution and file access as the owner.
Keep it private. All paths are local to the service.

```json
{"v":1,"id":5,"action":"start","argv":["--control","sockets/key","--results","runs","exec","--","ls","/dev"]}
{"v":1,"id":5,"result":{"actions":["status","capabilities","start","wait","cancel","snapshot","restore","stop"],"job":"job1","results":"/work/runs","status":null}}
{"v":1,"id":6,"action":"wait","job":"job1","timeout":30}
{"v":1,"id":6,"result":{"actions":["status","capabilities","start","wait","cancel","snapshot","restore","stop"],"job":"job1","results":"/work/runs","status":0}}
```

Use a new empty results directory per job. The service runs one job at a
time. Use `wait` again after a timeout, or `cancel` with that job ID.
The process exit status and [per-round results](results.md) have distinct
meanings. Use `snapshot` or `restore` with string fields `source` and
`destination` while idle. Both copy a stopped store into a fresh directory.
`stop` closes the service and terminates any current job. On the separate
device socket, `stop` ends a persistent export and `cancel` ends a command.

## Subscribe before the first event

Start a single backend with `--control PATH --await-observer` and a
`with-key`, `run` or `exec` command. The controller opens its journal
before USB import. Read `status`, retain that session and cursor, then
send `observe` with `session`. The owner waits at most 60 seconds, bounded
by the launch timeout. A delegated socket cannot release the barrier.
Older owners lack the action. The optional `interfaces` list names observable
HID and reader endpoints. An external VM manages its own interfaces.

## Write a client in another language

Use the [JSON Schema](https://github.com/TheMaxMur/RS-Key/blob/develop/tools/lab/contracts/v1.schema.json)
and [sample messages](https://github.com/TheMaxMur/RS-Key/blob/develop/tools/lab/contracts/examples.json)
from the same revision as the launcher. Each named definition covers one
payload. A reply wraps `result` or `error` with the original integer
`id` and `v: 1`. Accept new fields. Reject mismatched versions, IDs,
truncated frames and unrecognized outcomes.

1. Open a private control socket. Ask for `status` and check its actions.
   Older owners can lack `observe`. Only opt into the startup barrier
   when both endpoints implement it.
2. Keep the session ID and last sequence number. Read `events` from that
   cursor. After a gap fetch status again. Fail any assertion that needs
   the missing history.
3. Before sending input check the attachment, prompt ID and supported
   action. Send input once. Discard IDs after a reconnect. Never log
   requests with a PIN or include them in a test report.
4. To cancel an owned run, interrupt its launcher and wait for cleanup.
   An observer closing its socket leaves that run intact. Verify every
   requested round, the session summary and process exit together. A
   client exit of 125 alone does not establish infrastructure failure.
