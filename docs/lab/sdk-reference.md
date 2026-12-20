<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Python SDK reference

All public types are imported from `rs_key_lab`. Python runs on the host.
Pass filesystem locations as `pathlib.Path` objects and command arguments
as lists, with one element per argument. See [installation and a first
script](sdk.md) for a complete example.

## Session

```text
Session(backend="native", transport="usbip", *, manual=False, pcsc=False, free_button=False,
        store=None, restore=None, artifacts=None, profile=None, secrets=None,
        features=None, cache=None, offline=False, ui=False,
        trace="off", require=(), timeout=5400,
        launcher="rs-key-lab", socket=None)
```

| Argument | Meaning |
|---|---|
| `backend`, `transport` | `native`, `picoem` or `both`. `usbip` or `usbredir`. Use a single backend to drive a particular key. |
| `manual`, `pcsc`, `ui` | Wait for button input, wait for a reader, open the window. See [combinations](compatibility.md). |
| `free_button` | Enable [button gestures](../emulator/control.md#answer-a-request-or-press-the-button) on a manual button key. |
| `store`, `artifacts` | Persistent directory for key state, parent for per-command reports. Omitted paths are temporary. |
| `profile`, `secrets` | Device TOML and a private input file for that profile. Use a fresh store. |
| `features`, `cache`, `offline` | Sequence of feature names, build cache directory and cached builds only. Use `["strong-pin"]` for one feature. |
| `restore` | Start with a copy. A prepared snapshot selects its build. Omit profile and features. |
| `trace` | `off`, `on` or `retain-on-failure`. Recording needs an artifacts directory. |
| `require`, `timeout` | Requested actions and launcher deadline in seconds. |
| `launcher`, `socket` | Executable name or path. Prefer `Session.attach(socket)` to control an existing owner. |

A context manager calls `close()` on exit, cancelling any live command it
owns and removing temporary data. Only one command can run per owner.
An attached session inherits backend and transport and exposes `device`.
Closing the attachment leaves the original command alone. On a connected
host key, `Session.attach(path).with_key(argv)` borrows the current USB
attachment. The new command inherits its configuration.

| Method | Effect |
|---|---|
| `with_key(argv, *, timeout=None, options=())` | Start a host command with the selected USB/IP key. |
| `guest(*, timeout=None, options=())` | Open a [managed Linux guest](environments.md#decide-what-to-run-next-in-the-same-vm) for commands selected at runtime. |
| `exec_many(commands, *, timeout=None, options=())` | Run a sequence of argument lists in one guest per backend. Return one combined result per backend. |
| `exec(argv, *, timeout=None, options=())` | Start a guest command and return a `Run`. |
| `run(image, argv=(), *, repeat=1, timeout=None, options=())` | Start a Docker image name (`str`) or OCI archive (`Path`). Pass client arguments in `argv`. Repetition uses USB/IP. |
| `build(host=False)` | Build or select the configured artifacts and return the decoded JSON. |
| `prepare(destination, host=False)` | Write a prepared snapshot to a new directory. |
| `snapshot(destination)` | Copy the idle store. |
| `restore(source)` | Copy a plain snapshot or select a prepared seed for first use with a fresh store. |

Omitting a command timeout uses the session default. The `host=True`
option selects native artifacts on macOS. To keep several keys attached,
see [Lab and Environment](environments.md).

Pass extra launcher flags as individual strings in `options`, for example
`options=["--otp-hid"]`. The command deadline is in seconds per backend.
Build, preparation and state operations run synchronously on an idle owner.

## Run and Result

`Run.directory` contains `launcher.log`, `results/` and client `artifacts/`
when produced. `wait(timeout=None)` waits for the launcher, checks the
[session summaries and rounds](results.md) and returns a list in backend,
then round order. A shorter Python deadline raises `subprocess.TimeoutExpired`
and leaves the process running. `cancel()` terminates it and waits.

`Result` has `backend`, `transport`, `round` (one-based), `kind`, `code`,
`seconds`, `message` and two byte strings, `stdout` and `stderr`.
`check()` accepts only `kind == "client"` with code zero.

```python
from rs_key_lab import RunError

def verify(run):
    try:
        results = run.wait()
    except RunError as error:
        print(error.code, error.returncode, len(error.results), "reports")
        raise
    for result in results:
        result.check()
```

`RunError.results` can contain successful rounds before loss of a VM.
A complete run can also contain a failed round. Always perform both checks.

## Device

Get `session.device` or construct `Device(path)` for a Unix socket.
Read [capabilities](control.md#frames) before requesting an optional action.

| Call | Return value or effect |
|---|---|
| `status()`, `capabilities()` | `Status` and `Capabilities` respectively. |
| `events(session, after, timeout=0)` | List of `Event` objects after a sequence number. Maximum poll is 30 seconds. |
| `wait(interface="hid", timeout=180)` | `Status` when `process`, `listening`, `usb`, `hid`, `reader` or `request` becomes truthy. |
| `on(event, callback)`, `once(event, callback)` | Subscribe until `unsubscribe()` or just the first matching event. |
| `expect_event(event)`, `expect_prompt(kind, purpose=...)` | Register a wait before the action in a `with` block. The subscription exposes `value` on completion. |
| `pin(purpose)`, `selection(purpose)`, `confirmation(purpose)`, `presence()` | Locate one request. Use `enter(pin)`, `choose(choice)`, `approve()`, `hold()`, `deny()` or `touch()` as supported. |
| `compare_screen(path)`, `pause()` | Compare a safe onboarding screen or open the [inspector](traces.md). |
| `wait_for_touch(timeout=180)` | Current button request ID. |
| `prompt()`, `wait_for_prompt(kind=None, timeout=180)` | Current `Prompt` or `None` for an immediate read. The wait returns a prompt, optionally filtered by `presence`, `selection`, `confirmation` or `pin`. |
| `touch(request)`, `approve(request)`, `deny(request)` | Answer one current request where supported. |
| `select(request, choice)`, `enter_pin(request, pin)` | Respond to a selection or keypad prompt. Use the exact purpose to choose a disposable input. |
| `frame()` | 153,600 bytes of RGB565 big-endian pixels, 240 × 320. Keep this data private. |
| `connect()`, `disconnect()`, `power_cycle()` | Change attachment or restart the emulator. Reopen device handles afterwards. |
| `reset()`, `host_reset()` | usbredir device reset or USB/IP host reset. See [lifecycle](lifecycle.md). |
| `request(action, **fields)` | Low-level Control API request. Returns the decoded result. |

`Capabilities` lists `backend`, `transport` and `actions`. `Status` includes
`capabilities`, `session`, `seq`, `attachment`, `request`, `process`, `listening`,
`usb`, `hid`, `reader` and optional `interfaces`. Events carry `seq`,
`attachment` and `event`. Depending on the owner and event they can
also include `session`, `request`, `kind`, `purpose`, `hid` and `reader`. A `Prompt` carries `request`, `kind`, `purpose`, `choices`,
`session`, `attachment` and `actions`.

## Failures

`LabError.code` identifies the failure. `RunError`, `ProtocolError` and
`StaleRequest` specialize `LabError`. After a stale request, read current
state and reassess the operation before acting. A wait can raise
`TimeoutError` or report that the client already ended. Invalid arguments
can raise `ValueError`. OS and subprocess failures can propagate directly.
Review errors before sharing them, as a client can write private data to stderr.


## Deadlines and cancellation

A timeout in seconds covers the operation, including socket reads and
input ownership. For `expect_event` and `expect_prompt` the budget starts
at subscription and covers the body of the context manager. Python
cannot interrupt arbitrary user code inside `with`. A late exit raises
`TimeoutError` even if the event arrived early. Give your client its own
deadline and use a context manager to clean it up.

A busy input lease can be claimed again while the same prompt is active.
The SDK sends the input once. After a timeout, check the device and
application before starting another operation. The owner might have
received the input. Cleanup has its own short deadline.

### Async host applications

Import `Lab` and `after` from `rs_key_lab.async_api`. Use
`async with Lab().environment() as env`. Await `env.add_key(name)`,
`env.start(argv, key=name)` and `env.run(argv, key=name)`. A started
client exposes `await client.wait()` and `await client.cancel()`.
Look up an existing device with `env.key(name)`. Use
`async with after(key, "waiting", "disconnect", delay=0.15, timeout=5)`
around the triggering action. Delay and timeout are in seconds. Both
Python APIs check the deadline and attachment before acting.
