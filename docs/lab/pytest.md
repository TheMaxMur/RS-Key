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
| `--rskey-transport` | `usbip` by default or `usbredir`. Run pytest twice to cover both. |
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
