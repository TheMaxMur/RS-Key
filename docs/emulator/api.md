<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Control API v1

Use the local API to drive a running key from your own language or
test harness. Your application still talks to the key over USB. Your
harness can watch the exchange, answer a prompt and correlate the reply
with the application step that triggered it.

If you already use [Python or TypeScript](sdk.md), the SDK handles
discovery, deadlines and lease renewal. The two examples here use only
the language runtimes and `cfbk-emu` on `PATH`.

## Connect

Start a temporary key under your own account. The
[Python client](#control-v1-py) reads status and can send a marker.
Use the [Node.js observer](#watch-mjs) to follow events from
another terminal. Both work without a USB driver.

```sh
cfbk-emu start --name demo --export-only
cfbk-emu status demo
```

Read `control` and `session` from the JSON. Both examples call the CLI
once for discovery, then talk directly to the owner.

| OS | What `control` points to | How to connect |
| --- | --- | --- |
| Linux and macOS | Unix domain socket in a private directory | Open an `AF_UNIX` stream to this path |
| Windows | File containing the ASCII name of a local named pipe | Read the file, validate the pipe name and open that pipe for reading and writing |

Use only an endpoint you trust. On Unix keep its directory private
to the launching user. On Windows the pipe name starts with
`\\.\pipe\cfbk-emu-` followed by 32 lowercase hexadecimal digits. Access
is restricted to the launching user. A process running as that user
can control the key. `export_port` serves USB/IP. Control has no TCP
listener.

Save the following client as `control_v1.py`. Use the same file on
Unix and Windows.

<details id="control-v1-py">
<summary><code>control_v1.py</code> — discover the endpoint, read status and verify a marker</summary>

```python
"""Read a running key directly. With --mark, add one step and find its event."""

import argparse
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys


LIMIT = 65536


def exchange(path, wire):
    if os.name == "nt":
        pipe = Path(path).read_text(encoding="ascii")
        if not re.fullmatch(r"\\\\\.\\pipe\\cfbk-emu-[a-f0-9]{32}", pipe):
            raise ValueError("Unexpected local endpoint")
        with open(pipe, "r+b", buffering=0) as channel:
            if channel.write(wire) != len(wire):
                raise OSError("Incomplete request")
            return channel.readline(LIMIT + 1)

    with socket.socket(socket.AF_UNIX) as channel:
        channel.settimeout(5)
        channel.connect(path)
        channel.sendall(wire)
        with channel.makefile("rb") as stream:
            return stream.readline(LIMIT + 1)


def call(path, number, action, **fields):
    request = dict(v=1, id=number, action=action, **fields)
    wire = json.dumps(request).encode() + b"\n"
    if len(wire) > LIMIT:
        raise ValueError("Request too large")
    line = exchange(path, wire)
    if len(line) > LIMIT or not line.endswith(b"\n"):
        raise ValueError("Incomplete or oversized reply")
    reply = json.loads(line.decode("utf-8"))
    if (reply["v"], reply["id"]) != (1, number) or ("result" in reply) == ("error" in reply):
        raise ValueError("Unexpected reply")
    if "error" in reply:
        error = reply["error"]
        raise RuntimeError(f"{error['code']}: {error['message']}")
    return reply["result"]


def main(name, mark):
    initial = json.loads(subprocess.check_output(["cfbk-emu", "status", name], timeout=5))
    path = initial["control"]
    state = call(path, 1, "status")
    session = state["session"]
    if session != initial["session"]:
        raise RuntimeError("Owner changed during discovery")
    print(state["backend"], state["state"], "attachment", state["attachment"])
    if not mark:
        return
    if not {"step", "events"}.issubset(state["actions"]):
        raise RuntimeError("This key cannot mark and read events")
    cursor = state["seq"]
    marker = call(path, 2, "step", session=session, attachment=state["attachment"])["step"]
    number = 3
    while cursor < marker:
        page = call(path, number, "events", session=session, after=cursor)
        number += 1
        if not page:
            raise RuntimeError("No progress towards the marker")
        for row in page:
            if row["session"] != session or row["seq"] != cursor + 1:
                raise RuntimeError("Incomplete history")
            cursor = row["seq"]
            if cursor == marker:
                if row["event"] != "step" or row["step"] != marker:
                    raise RuntimeError("Unexpected event at marker")
                print("Verified step", marker)
                return


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name")
    parser.add_argument("--mark", action="store_true")
    args = parser.parse_args()
    try:
        main(args.name, args.mark)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f"{error}. Check status before trying again.")
```

</details>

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
marker. [control_v1.py](#control-v1-py) checks for intervening
events and follows additional pages. Save the marker before starting
the application action you want to observe.

## Follow one key

Save the observer as `watch.mjs`. It starts at the current sequence
number and reports gaps instead of skipping missing events.

<details id="watch-mjs">
<summary><code>watch.mjs</code> — watch one session from Node.js</summary>

```js
// Follow one session without claiming input or requesting raw device traffic.
import {execFileSync} from "node:child_process"
import {readFileSync} from "node:fs"
import {createConnection} from "node:net"

const limit = 65536

function endpoint(control) {
  if (process.platform !== "win32") return control
  const pipe = readFileSync(control, "utf8")
  if (!/^\\\\\.\\pipe\\cfbk-emu-[a-f0-9]{32}$/.test(pipe)) {
    throw new Error("Unexpected local endpoint")
  }
  return pipe
}

async function poll(path, session, after, id) {
  const socket = createConnection(path)
  const timer = setTimeout(() => socket.destroy(new Error("Reply timed out")), 8000)
  try {
    const request = {v: 1, id, action: "events", session, after, timeout: 3}
    socket.write(JSON.stringify(request) + "\n")
    let data = Buffer.alloc(0)
    for await (const part of socket) {
      if (data.length + part.length > limit) throw new Error("Oversized reply")
      data = Buffer.concat([data, part])
      if (!data.includes(10)) continue
      if (data.indexOf(10) !== data.length - 1) throw new Error("Extra response data")
      const reply = JSON.parse(new TextDecoder("utf-8", {fatal: true}).decode(data))
      if (reply.v !== 1 || reply.id !== id || ("result" in reply) === ("error" in reply)) {
        throw new Error("Unexpected reply")
      }
      if ("error" in reply) throw new Error(reply.error.code + ": " + reply.error.message)
      if (!Array.isArray(reply.result)) throw new Error("Expected an event page")
      return reply.result
    }
    throw new Error("Incomplete reply")
  } finally {
    clearTimeout(timer)
    socket.destroy()
  }
}

async function watch(name) {
  if (!name) throw new Error("Usage: node watch.mjs NAME")
  const state = JSON.parse(execFileSync("cfbk-emu", ["status", name], {timeout: 5000}))
  if (!state.actions.includes("events")) throw new Error("Events unavailable")
  const path = endpoint(state.control)
  let cursor = state.seq
  console.log("Watching", state.name, "after", cursor)
  for (let id = 1; ; id++) {
    const page = await poll(path, state.session, cursor, id)
    for (const row of page) {
      if (row.session !== state.session || row.seq !== cursor + 1) {
        throw new Error("Incomplete history")
      }
      const parts = ["#" + row.seq, row.event]
      if (row.operation) parts.push(row.operation)
      if (row.request_seq != null) parts.push("reply to #" + row.request_seq)
      if (row.status_code != null) parts.push("status", row.status_code)
      console.log(parts.join(" "))
      cursor = row.seq
    }
  }
}

watch(process.argv[2]).catch(error => {
  console.error(error.message)
  process.exitCode = 1
})
```

</details>

Run it in a second terminal with Node.js. Wait for
`Watching demo after …` before continuing.

```sh
node watch.mjs demo
```

In the first terminal, add a marker.

```sh
cfbk-emu step demo
```

The watcher should print `#N step` with the number from the CLI.
It polls for three seconds per call, allows eight seconds for each
round trip and never claims input. Press **Ctrl+C** in the watcher's
terminal. `cfbk-emu status demo` should still work.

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

The repository's `tools/cfb-key-sdk/contracts/v1.schema.json` also covers
older report formats. For live calls follow the owner's `actions`.
For example, `observe` is absent here. Use `events`.

Finish the example with `cfbk-emu stop demo`. To repeat with Picoem,
add `--backend picoem` to the initial `start` and use the new session.

## Related tasks

- <a id="match-a-test-attempt-to-its-events"></a>[Match a test attempt to its events](ci/reports.md)
