<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Python SDK and pytest

Put the [launcher](quickstart.md) on PATH. The SDK uses Python
3.10 or later and the standard library. Pair SDK 2.2 with launcher 2.2.
The Control API remains at v1. Older clients can query capabilities
and use the existing touch operations. Profile and panel commands
require the new launcher.

The macOS launcher uses a separate Docker process for control.
Plain SDK runs with the older macOS launcher still produce results.
Interactive control on macOS and device profiles require launcher 2.2.
The client still runs in a Linux guest. Host attachment requires Linux.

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
| `Session` | `backend`, `transport`, `profile`, `features`, `secrets`, `offline`, `cache`, `ui`, `manual`, `pcsc`, `store`, `restore`, `artifacts`, `launcher`. Use `snapshot(destination)` while idle and `restore(source)` before using a new store. |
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

## Start with a profile

Use [display.toml](profiles.md#use-the-screen) and your own client image.
This example expects a fresh key with a FIDO PIN. Its first screen asks
about setting a separate device lock. Further prompts depend on the
operation your client requests.

```python
def test_open_key(rskey_session):
    run = rskey_session.run("my-tests")
    key = rskey_session.device
    offer = key.wait_for_prompt("selection")
    assert offer.purpose == "onboarding"
    key.select(offer.request, "skip")
    for result in run.wait():
        result.check()
```

```sh
pytest --rskey-backend both --rskey-profile display.toml --rskey-secrets ~/.lab/secrets.toml
```

Use a client that waits for you to finish onboarding before it exits.
If the client can replace onboarding with a host access request, call
`key.wait_for_prompt()` without a kind. Inspect both `kind` and `purpose`
before responding, as in the [sign-in example](sign-in-cli.md).
For a test of built-in verification, wait for the exact expected prompts before
`run.wait()`. Inspect `key.frame()` if needed. Use `key.approve(p.request)`,
`key.deny(p.request)` or `key.enter_pin(p.request, test_pin)`. The ID is
single-use. A stale ID raises `StaleRequest`. Validate the client result
and signature separately. Keep test inputs out of assertion logs.

Repeat `--rskey-profile` to parameterize the test. Each profile/backend
pair gets fresh state. For cached builds use `--rskey-cache`,
`--rskey-offline` and optionally `--rskey-features strong-pin,strict-up`.
A session attached with `--rskey-socket` inherits its owner's configuration.
For a standalone controller use `Session(profile=Path("pin.toml"),
secrets=Path("secrets.toml"))` and call `build()` or `prepare(destination)`
before the first run.
