<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# pytest

In a virtual environment at the checkout root install the optional extra
with `python -m pip install './tools/rs-key-sdk/python[pytest]'`.
From the consuming project run `python -m pytest --help` and look for
`--rskey-backend`. If plugin autoload is disabled, explicitly load
`-p rs_key.integrations.pytest` once.

Save this as `test_key.py`. The fixture starts the owner before the test
and closes it afterwards. A project fixture can depend on `rskey` and
pass its current HID path to your existing client.

```python
def test_virtual_key(rskey):
    with rskey.expect_event("step", timeout=5) as event:
        marker = rskey.step()
    assert event.value.seq == marker
    assert rskey.status().listening
```

```sh
python -m pytest -q test_key.py --rskey-backend both --rskey-export-only --rskey-trace on --rskey-artifacts artifacts
```

Expect two passes. This tests the SDK and the exporter. For a USB
application remove `--rskey-export-only` and wait for its interface.

## Fixture options

| Options | Effect |
| --- | --- |
| `--rskey-backend native\|picoem\|both` | Native by default. Both parametrizes each test twice |
| `--rskey-timeout N` | Startup budget in seconds, default 420 |
| `--rskey-profile FILE`, `--rskey-secrets FILE` | [Fresh device settings](../profiles.md) |
| `--rskey-snapshot NAME`, `--rskey-store DIR`, `--rskey-restore DIR` | Named fork, persistent storage under worker/backend or directory baseline. Choose one |
| `--rskey-features LIST`, `--rskey-revision REF`, `--rskey-build-id ID` | Select device code |
| `--rskey-cache DIR`, `--rskey-offline`, `--rskey-image ELF` | Select prepared artifacts, local resolution or a Picoem image |
| `--rskey-free-button`, `--rskey-auto` | Physical button gestures or auto confirmation |
| `--rskey-pcsc`, `--rskey-export-only` | Wait for a local reader or serve an external client |
| `--rskey-require ACTION` | Repeat for mandatory actions. For optional features use `@pytest.mark.rskey_optional("deny", "needs explicit refusal")` |
| `--rskey-socket PATH` | Borrow a running owner. Leave launch and recording options unset |
| `--rskey-trace MODE`, `--rskey-artifacts DIR` | [Retention policy and output root](../ci/reports.md) |

Use separate libraries and USB namespaces for parallel workers.
The fixture records failures across setup, test and teardown once a
recording exists. If startup itself fails, inspect the launcher error.
Use `pytest -vv` to identify the failing engine and preserve the original
output even if a rerun succeeds.

## Confirm failure retention

Copy the test to `test_failure.py`, invert the last assertion and run

```sh
python -m pytest -q test_failure.py --rskey-export-only --rskey-trace retain-on-failure --rskey-artifacts failure
find failure -name trace.zip
```

The deliberate failure in a serial run produced the following excerpt.
The last line is from `find`. Your session directory will differ.

```text
>       assert not rskey.status().listening
E       AssertionError: assert not True
test_failure.py:5: AssertionError
1 failed in 0.28s
failure/main/1/6e20fb208f465fbc0eee688fa02b1c51/trace.zip
```

Restore the assertion or remove the deliberate failure before running
your suite. Inspect the archive with [show-report](../recordings.md)
and compare [retention modes](../ci/reports.md).

## Keep one trace per failed attempt

Run this exercise in a scratch directory with the SDK, pytest and
`pytest-xdist` installed. The fixture fails at a different point in
each case. The fourth case passes. Export-only mode lets two workers
run at once without sharing a host reader.

Save this as `test_phases.py`.

```python
import pytest

@pytest.fixture
def client(rskey, request):
    if request.param == "setup":
        pytest.fail("fixture setup")
    yield rskey, request.param
    if request.param == "teardown":
        pytest.fail("fixture teardown")

@pytest.mark.parametrize("client", ["setup", "call", "teardown", "pass"], indirect=True)
def test_phases(client):
    key, phase = client
    assert key.status().listening
    if phase == "call":
        pytest.fail("test body")
```

```sh
python -m pytest -q -n 2 test_phases.py --rskey-backend both \
  --rskey-export-only --rskey-trace retain-on-failure \
  --rskey-artifacts artifacts --junitxml=phases.xml
```

Expect exit code 1. Run the next command separately after pytest exits.

```sh
find artifacts -name trace.zip
```

[![Two call failures, four fixture errors and six retained traces across two pytest workers](../../images/emulator/pytest-phases.png)](../../images/emulator/pytest-phases.png)

There are eight cases. The line `2 failed, 4 passed, 4 errors` counts
**phases**. In each teardown case the test body passed before cleanup
failed. The two clean cases leave no trace. The other six leave a
`trace.zip` beside `index.html` and `report.json`. The last line of the
capture counts those archives after pytest exits.

In `phases.xml` find the failed node, then its `rs-key` property.
The first three components identify the worker, attempt and session.
The last component gives the event interval. For example, a path
beginning `gw1/1/` belongs to worker 1 on its first attempt. Each
new session gets a new directory. A missing interval at startup
means the fixture may never have reached a running owner.

### Keep the JUnit file private

In this run `phases.xml` contained the machine name and **twelve
absolute paths**. Each retained session added an `rs-key-report` path
and an `rs-key-trace` path. Even with clean device reports, uploading
the entire output directory would have disclosed the local account
and checkout location.

If a reviewer only needs the outcome, save the following as
`phase_counts.py` beside `phases.xml`. Run `python phase_counts.py`
there. It emits four integers and fixed labels. It leaves out names,
paths, failure messages and captured output.

```python
from xml.etree import ElementTree
import json

suite, = ElementTree.parse("phases.xml").getroot().findall("testsuite")
fields = ("tests", "failures", "errors", "skipped")
print(json.dumps({field: int(suite.attrib[field]) for field in fields}))
```

For the sample, expect 8 tests, 2 failures, 4 errors and 0 skips.
Keep the original file locally to investigate which phase failed.
See also [how to check an interrupted archive](../ci/reports.md#did-the-recorder-see-the-end).

If cleanup itself fails, check `rs-key-export-error` and keep the
test failure too. Never infer success from an empty artifact directory.
Remove this deliberately failing file before running the rest of the suite.

## Use a key that someone else started

Start the owner once, then copy its `control` path from
`rsk-emu status alice`. Use the same backend as that owner. For a
Native key, return to the original `test_key.py` and run

```sh
python -m pytest -q test_key.py --rskey-socket CONTROL_PATH
rsk-emu status alice
```

Replace `CONTROL_PATH` with the absolute path. On Windows this is
the file that points to the named pipe. For Picoem also pass
`--rskey-backend picoem`. Leave profile, recording and startup
options with the owner. The step advances the event cursor. The
session ID stays the same after pytest releases the client.
Only the person or process that launched the key should stop it.
