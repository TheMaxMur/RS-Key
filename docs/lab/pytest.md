<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Test with pytest

Install the [SDK with its pytest extra](sdk.md#install-into-your-test-environment)
in the Python environment that runs your tests. Check plugin discovery.

```sh
python -m pytest --help | grep rskey
```

Save this as `test_key.py`. It checks the exact device path that Lab
advertises to your guest. It needs no Docker client image.

```python
def test_key(rskey_session):
    run = rskey_session.exec(["sh", "-c", 'test -c "$RSK_LAB_HID"'])
    result, = run.wait()
    result.check()
```

```sh
python -m pytest -v test_key.py --rskey-backend both
```

Expect two cases, `native-usbip` and `picoem-usbip`. Test collection only
expands cases that use `rskey_session`, directly or through `rskey`. A
failed assertion in one case leaves a separate verdict for the other.
Use `--collect-only` to inspect the matrix before starting VMs.

## Who owns the key?

`rskey_session` is a function-scoped [Session](sdk-reference.md#session).
`rskey` is its [Device](sdk-reference.md#device). Start a client with the
session, answer known requests through the device and finish with
`run.wait()` and `result.check()`. The [screen test](sign-in-cli.md#run-the-same-screen-flow-in-pytest)
shows this with a real registration and assertion.

| Option | Meaning |
|---|---|
| `--rskey-backend` | `native` by default, `picoem` or `both`. |
| `--rskey-transport` | `usbip` by default or `usbredir`. Use a project matrix to cover both. |
| `--rskey-free-button` | Enable physical gestures with `rskey.button` on a button board. |
| `--rskey-manual`, `--rskey-pcsc` | Ask for manual button control or reader readiness. |
| `--rskey-profile FILE` | Repeat for one test per profile and backend pair. Each profile starts fresh. |
| `--rskey-secrets FILE` | Private preparation inputs for the selected profile. |
| `--rskey-features LIST` | Comma-separated feature names. |
| `--rskey-cache DIR`, `--rskey-offline` | Select a build cache or require a cache hit. |
| `--rskey-store DIR` | Reuse mutable state under `DIR/worker/case`. Incompatible with profiles and restore. |
| `--rskey-restore DIR` | Copy a snapshot for each test. |
| `--rskey-artifacts DIR` | Keep per-run reports under `DIR/worker/case`. Defaults to pytest's temporary directory. |
| `--rskey-socket PATH` | Attach to an existing matching backend and transport. Use `rskey` for observation or control. |

Attached tests cannot choose profiles, builds or state. The plugin
checks requested manual presence and reader availability. An unsupported
request fails the test. Only the owner can start another client.

To exercise device loss, [disconnect during a pending
registration](reconnect.md). That test drives the guest entirely from the
host and checks that old touch requests expire.

## Parallel jobs

With pytest-xdist a worker such as `gw0` has its own subdirectory.
Without it the name is `main`. Case names include the transport and,
when present, the profile filename stem. Give profiles distinct stems.
Keep tests independent with fresh keys or restored snapshots. A reused
store makes results depend on test order within that worker. Check
[guest resource use](performance.md) before increasing concurrency.

## Select a matrix in your project

Add this table to the `pyproject.toml` at pytest's root. The device profile
still describes one key. Only tests that request a Lab fixture expand.

```toml
[tool.rs-key-lab]
backends = ["native", "picoem"]
transports = ["usbip", "usbredir"]
profiles = ["profiles/button.toml", "profiles/display.toml"]
require = ["status"]
timeout = 600
workers = 2
```

This gives eight cases per guest test. Remove `profiles` for standard keys.
For `with_key`, keep only `usbip`. Profile paths in TOML are relative to
the project. CLI flags replace the corresponding dimension. Use
`--rskey-manual` only with button profiles. Display requests use the panel.
For mixed profiles you can run `pytest -k display` and
`pytest -k button --rskey-manual` separately. To run both in one job,
choose the input mode before launching your client. This example uses
the two profile filenames above and waits for USB readiness.

```python
def test_usb(rskey_session, rskey):
    session = rskey_session
    session.manual = session.profile.stem == "button"
    with rskey.expect_event("ready", timeout=session.timeout):
        run = session.exec(["sh", "-c", 'test -c "$RSK_LAB_HID"'])
    result, = run.wait()
    result.check()
```

The timeout is in seconds per launcher invocation. A fresh display key
can take several minutes to prepare under software emulation. Start
the shorter wait for a prompt after `ready`. See the [display
test](sign-in-cli.md#run-the-same-screen-flow-in-pytest) for a client
that requests input.

```sh
pytest --collect-only
pytest --rskey-backend native --rskey-transport usbip
pytest -n 2 --rskey-trace retain-on-failure --rskey-artifacts reports --junitxml=results.xml
```

Install pytest-xdist for the last command. The worker limit rejects
larger or automatic pools. It cannot limit other applications or VMs.
For parallel jobs use separate sockets and disposable stores. The JUnit
property `rs-key-lab-trace` points to the local HTML file. Keep its
directory with the report.

Use repeated `--rskey-require ACTION` to replace the required actions.
A missing action fails the run. Only when attaching to an existing owner
can a test declare an optional action and a specific reason to skip it,
for example `@pytest.mark.rskey_optional("reset", "requires a USB bus reset")`.
