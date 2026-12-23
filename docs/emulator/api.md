<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Control API v1

Use the local API to drive a running key from your own language or
test harness. Your application still talks to the key over USB. Your
harness can watch the exchange, answer a prompt and correlate the reply
with the application step that triggered it.

If you already use [Python or TypeScript](sdk.md), the SDK handles
discovery, deadlines and lease renewal. The two examples here use only
the language runtimes and `rsk-emu` on `PATH`.

## Connect

Save [control_v1.py](examples/control_v1.py) and [watch.mjs](examples/watch.mjs)
with **Save link as**, or open `docs/emulator/examples` in a checkout.
Start a temporary key in the same user account. This example works
without a USB driver.

```sh
rsk-emu start --name demo --export-only
rsk-emu status demo
```

Read `control` and `session` from the JSON. Both examples call the CLI
once for discovery, then talk directly to the owner.

| OS | What `control` points to | How to connect |
| --- | --- | --- |
| Linux and macOS | Unix domain socket in a private directory | Open an `AF_UNIX` stream to this path |
| Windows | File containing the ASCII name of a local named pipe | Read the file, validate the pipe name and open that pipe for reading and writing |

Use only an endpoint you trust. On Unix keep its directory private
to the launching user. On Windows the pipe name starts with
`\\.\pipe\rsk-emu-` followed by 32 lowercase hexadecimal digits. Access
is restricted to the launching user. A process running as that user
can control the key. `export_port` serves USB/IP. Control has no TCP
listener.

## Read the current session on Unix

```sh
python3 control_v1.py demo
python3 control_v1.py demo --mark
```

The first command reads status. The second saves the cursor, adds a
marker and reads back the matching event. On an idle, fresh Native key
the second command prints

```text
native exported attachment 0
Verified step 2
```

The client sets a socket timeout and opens a new connection for each
request. The marker may be higher if the key already has a history.

## Read the current session on Windows

Run the same client in PowerShell. A synchronous named pipe read can
block, so this example gives the child process a 12-second deadline.

```powershell
python -c "import subprocess,sys; subprocess.run([sys.executable,'control_v1.py','demo','--mark'],check=True,timeout=12)"
```

Expect the same output on a fresh key. On a busy pipe, check `status`
and the timeline before deciding whether another operation is needed.
If you also launch the key from a Python script on Windows, capturing
both output pipes of `start` can leave the script waiting for EOF even
when the key is ready. Run `serve` in a separate terminal or let
`start` inherit the terminal streams and capture only `status`.

<a id="operate"></a>

## Send one request

Open a connection, write one UTF-8 JSON object followed by a line feed
and read one reply line. Close the connection even on failure. Limit each
line to **65,536 bytes including the line feed**. A socket read can
return part of a line. Keep reading until LF, a deadline or the size
limit. There can be up to 32 simultaneous connections per owner.

Each example below shows a single wire line. Send `prompt` on an idle
button key.

```json
{"v":1,"id":1,"action":"prompt"}
```

```json
{"v":1,"id":1,"result":null}
```

`null` is a successful result. Require version 1, the same integer `id`
and exactly one of `result` or `error`. A malformed frame can produce a
null ID. Generate a new ID per request. Repeating an ID can execute the
action again.

### Mark one application step

Get `status` first. Compare its session with the discovery result.
`status` and `capabilities` return the current status even if you
send an old session. Before writing, look up the operation in
`actions` and echo both `session` and `attachment`. For example, replace
`S` with the live session and `0` with the attachment you just read.

```json
{"v":1,"id":20,"action":"step","session":"S","attachment":0}
```

```json
{"v":1,"id":20,"result":{"step":2}}
```

Here `20` identifies the API call. The marker is event **2**.
If the previous `status.seq` was 1, read **after 1** to include it.

```json
{"v":1,"id":21,"action":"events","session":"S","after":1,"timeout":0.5}
```

Find the row with `event` equal to `step` and `seq` equal to the returned
marker. [control_v1.py](examples/control_v1.py) checks for intervening
events and follows additional pages. Save the marker before starting
the application action you want to observe.

## Follow one key

In a second terminal with Node.js, run the observer. Wait for
`Watching demo after …` before continuing.

```sh
node watch.mjs demo
```

In the first terminal, add a marker.

```sh
rsk-emu step demo
```

The watcher should print `#N step` with the number from the CLI.
It polls for three seconds per call, allows eight seconds for each
round trip and never claims input. Press **Ctrl+C** in the watcher's
terminal. `rsk-emu status demo` should still work.

To see real USB operations, run `node watch.mjs alice` during the
[local sign-in](control.md#answer-a-browser-request). See
[how to pair a request and its response](reference/events.md#read-a-sign-in)
for a captured session.

### Answer only the request you saw

For the locally attached key, use `prompt` to read `kind`, `actions`
and the opaque `request` token. Decide whether to approve the specific
request in your application. Only if the prompt offers `touch`, send
the values from that prompt together, replacing `S`, `1` and `R`.

```json
{"v":1,"id":4,"action":"touch","session":"S","attachment":1,"request":"R"}
```

If you hold a lease, include it in the same object. Read the resulting
USB response and check the login in the application. A successful
control reply alone cannot tell you whether the site accepted the login.

## Handle errors

Try `connect` on the original `demo` export to see a configuration error.

```json
{"v":1,"id":5,"action":"connect"}
```

```json
{"v":1,"id":5,"error":{"code":"unsupported","message":"unavailable for this configuration"}}
```

Branch on `error.code`. Check [the action table](reference/actions.md)
for required fields and [the error table](reference/events.md#error-codes)
for recovery. If a timeout or broken connection leaves the outcome
unknown, inspect status and events. Never automatically repeat a touch,
PIN entry or other write.

The repository's `tools/rs-key-sdk/contracts/v1.schema.json` also covers
older report formats. For live calls follow the owner's `actions`.
For example, `observe` is absent here. Use `events`.

Finish the example with `rsk-emu stop demo`. To repeat with Picoem,
add `--backend picoem` to the initial `start` and use the new session.

## Related tasks

- <a id="match-a-test-attempt-to-its-events"></a>[Match a test attempt to its events](ci/reports.md)
