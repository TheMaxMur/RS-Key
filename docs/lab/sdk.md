<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Python SDK and pytest

Put the [launcher](quickstart.md) on PATH. The SDK uses Python
3.10 or later and the standard library. Use SDK 2.1 with launcher 2.1
and Control API v1. A different API major version is rejected.

On macOS the Docker launcher supports `exec` and `run`, including reports
and snapshots. Use automatic presence and the `rskey_session` fixture.
Manual presence, `session.device` and the `rskey` fixture require the
Linux launcher to expose a control socket.

From the repository, build a wheel and install it into your project.
The SDK needs no firmware sources or physical-key CLI at runtime.

```sh
python -m build tools/lab-sdk
python -m pip install tools/lab-sdk/dist/*.whl
```

Alternatively use `uv pip install tools/lab-sdk/dist/*.whl` or build the
Nix package with `nix build .#rs-key-lab-sdk`. Install `tools/lab-sdk[pytest]`
as a quoted local path for the pytest extra.

## Own a session

```python
from pathlib import Path
from rs_key_lab import Session

with Session(backend="both", artifacts=Path("reports")) as lab:
    for result in lab.exec(["ls", "/dev"]).wait():
        print(result.backend, result.stdout.decode())
        result.check()
```

A session owns a temporary store shared by its successive commands.
The two backends have independent files. Each command starts a new
emulator and VM. The context manager cancels a running command on
exception and removes its temporary files. Set `artifacts` to keep logs
and output, and `store` to reuse flash. Use disposable data.

`wait()` checks each requested backend and round against the session
summaries and the launcher exit code. Missing reports or a failure after
the client finished raise `RunError`. Its `results` retain the completed
rounds, `returncode` is the launcher exit code and `code` describes the
failure. A client exit of 125 remains a client result. Call `check()`
on every returned result to catch client errors.

## Control a test image

This image must request exactly one confirmation. Wait for the operation
to finish after answering it.

```python
from rs_key_lab import Session

with Session(manual=True, transport="usbredir") as lab:
    run = lab.run("my-registration-test")
    request = lab.device.wait_for_touch()
    lab.device.touch(request)
    run.wait()[0].check()
```

To control an existing session, use `with Session.attach(path) as lab:`.
Closing it leaves the owner running. The endpoint controls which actions
are available. An attached session cannot launch commands or copy stores.

## Reference

| Object | Methods and fields |
|---|---|
| `Session` | `backend`, `transport`, `manual`, `pcsc`, `store`, `restore`, `artifacts`, `launcher`. Use `snapshot(destination)` while idle and `restore(source)` before using a new store. |
| `Session.exec(argv)` | Start a guest command. Pass `timeout` in seconds or additional CLI flags in `options`. |
| `Session.run(image, argv)` | A string names a Docker image. A `Path` names an OCI archive. Accepts `repeat`, `timeout` and `options`. |
| `Run` | `wait(timeout)` returns a list in backend and round order. A wait timeout leaves the command running. `cancel()` terminates the launcher. `directory` holds artifacts, results and the launcher log. |
| `Result` | `backend`, `transport`, `round`, `kind`, `code`, `seconds`, `stdout` and `stderr` bytes, `message`. `check()` raises `LabError` on failure. |
| `Device` | `status()`, `capabilities()`, `wait("hid")`, `wait("reader")`, `wait_for_touch()`, `touch(id)`, `deny(id)`, `reset()`, `host_reset()`, `connect()`, `disconnect()`, `power_cycle()`. |
| `Status`, `Capabilities` | Session, sequence, attachment, request, readiness fields and supported actions. See the [wire contract](control.md). |
| `Device.events(session, after, timeout)` | Returns ordered `Event` objects with `seq`, `event`, `attachment` and optional `request`. |
| Errors | `LabError.code` carries a control or result code. `StaleRequest` and `ProtocolError` specialize it. Socket and launcher errors can also surface as OS or subprocess exceptions. |

## pytest

```python
def test_key(rskey_session):
    result, = rskey_session.exec(["ls", "/dev"]).wait()
    result.check()
    assert b"hidraw" in result.stdout
```

Run `pytest --rskey-backend=both --rskey-transport=usbredir` for two
independent test cases. The plugin also provides `rskey` for device
control. Use `--rskey-manual` for controlled presence and `--rskey-pcsc`
for reader readiness. Tests start fresh unless you supply
`--rskey-store DIR` to reuse state per worker and backend or
`--rskey-restore DIR` to copy one snapshot for each test.
`--rskey-artifacts DIR` retains per-worker output. Use `--rskey-socket PATH`
to attach to one matching owner. Unsupported requests fail the test.
See the [reconnect example](https://github.com/TheMaxMur/RS-Key/tree/develop/tools/lab/examples/sdk).
