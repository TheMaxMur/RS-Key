<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Control API v1

The Linux launcher owns the emulator. Your command can run in a VM while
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

## Frames

Use one Unix stream connection per request. Send one UTF-8 JSON object
terminated by LF and read one line. The limit in both directions is
65,536 bytes including LF. Use an integer `id`, API version `v` and an
`action`. Check the echoed version and ID. Ignore unknown fields in v1.
Tools using the original unversioned socket must update their framing.

```json
{"v":1,"id":1,"action":"status"}
{"v":1,"id":1,"result":{"session":"abc","seq":2,"backend":"native","transport":"usbredir","attachment":1,"ready":true,"waiting":false,"request":null,"process":true,"listening":true,"usb":true,"hid":"/dev/hidraw1","reader":null,"actions":["status","capabilities","events","touch","deny","cancel","connect","disconnect","power-cycle","reset"]}}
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
{"v":1,"id":4,"result":{"session":"abc","seq":4,"backend":"native","transport":"usbredir","attachment":1,"ready":true,"waiting":false,"request":null,"process":true,"listening":true,"usb":true,"hid":"/dev/hidraw1","reader":null,"actions":["status","capabilities","events","touch","deny","cancel","connect","disconnect","power-cycle","reset"]}}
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

Other error codes include `invalid`, `version`, `unsupported`, `forbidden`,
`state`, `busy`, `size`, `timeout` and `runtime`. Never use the message as
a programmatic discriminator. See the [standalone monitor](https://github.com/TheMaxMur/RS-Key/tree/develop/tools/lab/examples/control).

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
The process exit status and [per-round results](ci.md) have distinct
meanings. Use `snapshot` or `restore` with string fields `source` and
`destination` while idle. Both copy a stopped store into a fresh directory.
`stop` closes the service and terminates any current job. On the separate
device socket, `stop` ends a persistent export and `cancel` ends a command.
