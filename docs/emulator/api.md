<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Control API v1

Use this API from a language without an SDK. It controls one running
device. Your application still opens its regular USB interface.

## Connect

Start `rsk-emu start --name alice --export-only`. Read `control` from
`rsk-emu status alice`. On Unix this is a domain socket under a private
directory. On Windows the file contains the ASCII name of a local pipe
restricted to the launching user. Reject untrusted paths and pipe names.
There is no TCP control server. Treat processes running as your user
as trusted.

For each operation open one connection. Write one UTF-8 JSON object
terminated with LF and read one line, up to 65,536 bytes including LF.
Close even on error. Use an integer ID per request. A repeated ID has
no deduplication semantics. The owner accepts up to 32 simultaneous
connections. Keep long polls short and bound client waits.

```json
{"v":1,"id":1,"action":"capabilities"}
```

A response echoes `v` and `id` and contains exactly one of `result`
(possibly null) and `error`. A malformed envelope may return a null ID.
Check `result.actions` each time the configuration changes.

## Read the current session on Unix

Save the following as `status.py` and run `python status.py` beside the
running key. This prints the session and supported actions.

```python
import json, socket, subprocess

status = json.loads(subprocess.check_output(["rsk-emu", "status", "alice"]))
with socket.socket(socket.AF_UNIX) as channel:
    channel.settimeout(5)
    channel.connect(status["control"])
    channel.sendall(b'{"v":1,"id":1,"action":"status"}\n')
    with channel.makefile("rb") as stream:
        line = stream.readline(65537)
if len(line) > 65536 or not line.endswith(b"\n"):
    raise ValueError("Invalid response frame")
reply = json.loads(line)
if (reply["v"], reply["id"]) != (1, 1) or "error" in reply:
    raise RuntimeError(reply.get("error", "Unexpected reply"))
s = reply["result"]
if s["session"] != status["session"]:
    raise RuntimeError("Owner changed")
print(s["session"], s["actions"])
```

## Read the current session on Windows

Start the same export-only key in PowerShell. Save this alternative as
`status.py`. Use a separate process with a deadline for this synchronous
read. The example uses only the Python standard library.

```python
import json, re, subprocess
from pathlib import Path

s = json.loads(subprocess.check_output(["rsk-emu", "status", "alice"]))
pipe = Path(s["control"]).read_text(encoding="ascii")
if not re.fullmatch(r"\\\\\.\\pipe\\rsk-emu-[a-f0-9]{32}", pipe):
    raise ValueError("Unexpected local endpoint")
with open(pipe, "r+b", buffering=0) as channel:
    message = b'{"v":1,"id":1,"action":"status"}\n'
    if channel.write(message) != len(message):
        raise OSError("Incomplete request")
    data = channel.readline(65537)
if len(data) > 65536 or not data.endswith(b"\n"):
    raise ValueError("Invalid response frame")
reply = json.loads(data)
if (reply["v"], reply["id"]) != (1, 1) or "error" in reply:
    raise RuntimeError(reply.get("error", "Unexpected reply"))
if reply["result"]["session"] != s["session"]:
    raise RuntimeError("Owner changed")
print(reply["result"]["backend"], reply["result"]["listening"])
```

```powershell
python -c "import subprocess, sys; subprocess.run([sys.executable, 'status.py'], check=True, timeout=8)"
```

This single-read example assumes an idle pipe. Use the [SDK](sdk.md) for
concurrent clients and operations with deadlines.

In the Windows x64 check this printed `native True`, then `picoem True`
when repeated with `--backend picoem`. Stop with `rsk-emu stop alice`
between runs and after the last check. On a busy pipe or timeout,
recheck the endpoint and session.

The repository's `tools/rs-key-sdk/contracts/v1.schema.json` includes
older report formats. Use the <a id="operate"></a>[action table](reference/actions.md)
and the running owner's capabilities for live calls. <a id="follow-one-key"></a><a id="handle-errors"></a>[Status, cursors
and error codes](reference/events.md) describe recovery.

## Related tasks

- <a id="match-a-test-attempt-to-its-events"></a>[Match a test attempt to its events](ci/reports.md)
