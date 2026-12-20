<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Drive Lab from Python

Put the [launcher](quickstart.md) on PATH. The SDK uses Python
3.10 or later and the standard library. Build SDK 3.0.0rc2 and the launcher
from the same revision. Run `rs-key-lab version` to inspect the guest
runtime and `rs-key-lab --host version` to check the local launcher.
Look for `await-observer`, `trace-v1` and `require-action` in `capabilities`.
The Mac launcher checks the selected image before starting a client.
Older 2.2 images can run ordinary commands. They cannot provide these
options without advertising them.
The Control API remains at v1. Older clients can query capabilities
and use the existing touch operations. Profile and panel commands
require the new launcher.

On macOS only guest control goes through a separate Docker process.
For two keys or multiple processes see [shared environments](environments.md).
Plain SDK runs with the older macOS launcher still produce results.
Interactive control on macOS and device profiles require launcher 2.2.
Guest commands run in Linux. Use `with_key` for direct [Linux](linux.md) or
[macOS](macos.md) attachment with a matching launcher.

## Install into your test environment

The SDK starts `rs-key-lab` as a subprocess. It needs a launcher
executable on PATH. A shell function cannot provide it. On Windows
the [Docker Desktop workflow](docker.md#windows-and-docker-desktop)
runs guest commands directly. For interactive tests on Windows, install
both the launcher and Python in the same WSL2 distribution. The device
socket must be reachable from the Python process.

Native Windows Python uses its own temporary directory. If your Python
build lacks `AF_UNIX`, a compatible launcher can still return reports
from `run` and `exec` without a live device socket. Manual input,
subscriptions, the window and host attachment require live control. The
SDK reports `LabError` with code `unsupported` for these operations.
The wheel does not install a native Windows launcher or USB driver.

Put the [Nix launcher](install.md#nix-launcher) on PATH first. Choose
a revision that contains the matching SDK. Replace `REV` in the URL
with that Git commit.

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install \
  'rs-key-lab[pytest] @ git+https://github.com/TheMaxMur/RS-Key.git@REV#subdirectory=tools/lab-sdk'
python -c 'from rs_key_lab import Session; print(Session)'
```

Omit `[pytest]` if you only need the library. If you already have a
checkout and the Python build frontend, you can build a wheel locally.
The SDK needs no firmware sources or physical-key CLI at runtime.

```sh
python -m build tools/lab-sdk
python -m pip install tools/lab-sdk/dist/*.whl
```

Alternatively use `uv pip install tools/lab-sdk/dist/*.whl` or build the
[wheel with Nix](checkout.md#install-the-matching-python-package). For
a direct installation from the checkout use `python -m pip install 'tools/lab-sdk[pytest]'`.

## Own a session

Save this as `probe.py` and run `python probe.py` on the host. Expect
one list of device nodes per backend and a `reports/run-*` directory.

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

Use a local Docker image that requests exactly one button confirmation.
Replace `my-registration-test` with its name. For an image that performs
both registration and sign-in you need to handle both requests.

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

## Start with a profile

For repeated tests, [prepare](prepare.md) a disposable snapshot first.
The profile and its input file live on the host. In a new directory,
use the files from [the display tutorial](sign-in.md#set-up-the-display-key).

```python
from pathlib import Path
from rs_key_lab import Session

with Session(backend="both", profile=Path("display.toml"),
             secrets=Path.home() / ".lab" / "test.toml") as lab:
    lab.prepare(Path("prepared"))

with Session(restore=Path("prepared"), offline=True) as lab:
    lab.exec(["ls", "/dev"]).wait()[0].check()
```

The second session selects the native copy. This command checks device
discovery. To exercise verification, [handle the prompts and check the
signed assertion](sign-in-cli.md#run-the-same-screen-flow-in-pytest).

## pytest

The [pytest plugin](pytest.md) manages one session per test and supplies
the controller as a fixture. The [SDK reference](sdk-reference.md) lists
arguments, timeouts and exceptions. For other languages use the
[Control API](control.md).

## Wait before launching a host client

Use the launcher and SDK from the same checkout for the observer handshake.
[Linux](linux.md) or [macOS](macos.md) must be ready for local attachment.
`with_key` inherits the current directory and runs on the host. A client
can open the exact device named by `RSK_LAB_HID`.

```python
from rs_key_lab import Session, expect

with Session(manual=True) as lab:
    key = lab.device
    with key.expect_event("ready", timeout=90):
        run = lab.with_key(["./check-registration"])
    key.presence().touch()
    result, = expect(run).to_succeed()
    expect(result).to_have_exit_code(0)
```

A subscription captures future events. Use `key.on("waiting", callback)`
or `key.once("waiting", callback)` and call `unsubscribe()` when finished.
Callbacks run on the reader thread. Choose one backend per live controller.
An expired cursor raises `LabError` with code `gap`. The journal cannot
prove what happened while you were away.

Locators act on a visible request. For example, when a client asks for
verification on a display key, read the disposable fixture privately and use

```python
expect(key.pin("fido")).to_be_visible()
with key.expect_prompt("confirmation", purpose="save"):
    key.pin("fido").enter(test_pin)
key.confirmation("save").approve()
```

Use `confirmation("hold").hold()`, `selection("onboarding").choose("skip")`
or `deny()` when offered. Each action claims input, checks the request and
sends it once. After a lost reply check the application outcome. Never
repeat a PIN on an unknown request.

`expect(key).to_be_connected()` checks USB. `to_be_ready()` waits for HID,
and `to_have_reader()` needs `pcsc=True`. A successful transport operation
does not verify a signature. Keep the protocol assertions in your client.

## Async controllers

```python
from rs_key_lab.async_api import Session, expect

async def check():
    async with Session(manual=True) as lab:
        async with lab.device.expect_event("ready"):
            run = await lab.with_key(["./check-registration"])
        await lab.device.presence().touch()
        await expect(run).to_succeed()
```

The blocking imports also live in `rs_key_lab.sync_api`. With asyncio,
use `async with await Session.attach(path)` to observe a separate owner.
Closing an observer leaves the owner's application running.
