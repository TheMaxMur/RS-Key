<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# pytest

Use the `cfbkey` fixture to give each test a [Device](python-api.md#device).
pytest starts a temporary key before the test and closes it afterwards.
A fixture in your project can request `cfbkey` and pass just the HID path
to an existing client. The client can be written in any language.

## Install the plugin

Activate your project's [virtual environment](python.md#install-in-your-project).
From the cfb-Key checkout root run the following command.

```sh
python -m pip install './tools/cfb-key-sdk/python[pytest]'
```

If you installed the wheel instead, install `pytest` in that environment.
Return to your project, run `python -m pytest --help` and look for
`--cfbkey-backend`. If plugin autoload is disabled, add
`-p cfb_key.integrations.pytest` once to your pytest invocation.
An unknown option means the plugin has not loaded. Check the Python
environment before debugging USB.

The multi-line commands below use Bash. In PowerShell, join the lines
and remove the trailing backslashes.

## Start with an event

Copy both tests into a single file named `key_checks.py` in a new
directory. Start with `test_marker`. It works without a USB driver
or the separate client needed for the second test. The `with` block
subscribes before the marker is sent. Comparing sequence numbers
rules out a different step on the same connection.

<a id="key-checks-py"></a>

**`key_checks.py`**

```python
"""Select one test by node ID. Only test_login needs local USB."""

from pathlib import Path
import subprocess
import sys

import pytest


def test_marker(cfbkey):
    with cfbkey.expect_event("step", timeout=5) as event:
        marker = cfbkey.step()
    assert event.value.seq == marker
    assert cfbkey.status().listening


@pytest.fixture
def hid_path(cfbkey):
    return cfbkey.wait("hid", timeout=30).hid


def test_login(hid_path):
    client = Path(__file__).with_name("check_key.py")
    subprocess.run([sys.executable, client, hid_path], check=True, timeout=90)
```

Select just the first test by its node ID.

```sh
python -m pytest -q key_checks.py::test_marker --cfbkey-export-only \
  --cfbkey-backend both --cfbkey-trace on \
  --cfbkey-artifacts markers --junitxml=markers.xml
```

Expect `2 passed`. Use `-v` to see `test_marker[native]` and
`test_marker[picoem]` separately. `markers.xml` contains the test results.
The two session directories under `markers/main/1/` contain the device
recordings. Use [the pair check](../ci/reports.md#find-the-matching-trace)
to match them.

## Test a USB client

Save [check_key.py](../existing-tests.md#check-key-py) beside `key_checks.py`.
On a dedicated host with local USB working, install the client's dependency
and run the second test. Automatic presence accepts requests from other
applications too. Keep this worker isolated.

```sh
python -m pip install 'fido2>=2,<3'
python -m pytest -q -s key_checks.py::test_login --cfbkey-auto \
  --cfbkey-backend both --cfbkey-trace on \
  --cfbkey-artifacts usb --junitxml=usb.xml
```

In `test_login`, replace the command passed to `subprocess.run` with
your own client when you are ready. Keep `check=True` so a nonzero
exit fails the test.

The dependency on `cfbkey` is indirect. The plugin still parametrizes the
test for both engines. The client registers a credential, checks the relying
party hash and user presence, then verifies an assertion with that credential's
public key. Expect `Signature verified` twice. `-s` lets the client print
those lines. Keep captured output private if your client prints input values.

A timeout in `hid_path` points to [local attachment](../integrations.md).
A `CalledProcessError` means the client ran and returned an error. Read
its output and the matching [USB exchange](../reference/events.md#read-a-sign-in)
before repeating the operation.

## Fixture options

| Options | Effect |
| --- | --- |
| `--cfbkey-backend native\|picoem\|both` | Native by default. `both` adds a backend parameter to every case that depends on `cfbkey` |
| `--cfbkey-timeout N` | Startup budget in seconds, default 420. The HID and subprocess timeouts above are separate |
| `--cfbkey-profile FILE`, `--cfbkey-secrets FILE` | Start with [profile settings](../profiles.md) and optional external inputs |
| `--cfbkey-store DIR` | Reuse mutable state under `DIR/WORKER/BACKEND` across cases and retries |
| `--cfbkey-restore DIR`, `--cfbkey-snapshot NAME` | Start from a directory baseline or a fork of a named snapshot. Choose one state source, including `store` |
| `--cfbkey-features LIST`, `--cfbkey-revision REF`, `--cfbkey-build-id ID` | Choose device code. Check [build options](fields.md) before combining selectors |
| `--cfbkey-cache DIR`, `--cfbkey-offline`, `--cfbkey-image ELF` | Select a cache, restrict resolution to local inputs or supply a Picoem image |
| `--cfbkey-free-button`, `--cfbkey-auto` | Enable physical button gestures or automatic presence |
| `--cfbkey-pcsc` | Wait for a reader and require it in the first status |
| `--cfbkey-export-only` | Start an exporter without local attachment. Leave this off for the HID test |
| `--cfbkey-require ACTION` | Fail setup if the key lacks this action. Repeat for multiple requirements |
| `--cfbkey-socket PATH` | [Borrow a running owner](#use-a-key-that-someone-else-started) |
| `--cfbkey-trace MODE`, `--cfbkey-artifacts DIR` | [Choose which attempts to record](../ci/reports.md) and a root. Defaults are `off` and pytest's temporary directory |

For a capability that is optional for your suite, let the marker explain a
skip. Save as `optional.py` and run `python -m pytest -q -rs optional.py --cfbkey-export-only --cfbkey-backend both`.

```python
import pytest

@pytest.mark.cfbkey_optional("deny", "needs explicit refusal")
def test_capability(cfbkey):
    assert "deny" in cfbkey.status().capabilities.actions
```

With the default button builds, Native passes and Picoem skips. If an
explicit refusal is a release requirement, use `--cfbkey-require deny`.
A missing action then fails setup before the test body runs.

## Confirm failure retention

Save the next example separately as `phases.py`. It deliberately
fails in three different places. Select just the test body first.

<a id="phases-py"></a>

**`phases.py`**

```python
import pytest


@pytest.fixture
def client(cfbkey, request):
    if request.param == "setup":
        pytest.fail("fixture setup")
    yield cfbkey, request.param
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
python -m pytest -q phases.py -k call --cfbkey-export-only \
  --cfbkey-trace retain-on-failure --cfbkey-artifacts failure --junitxml=failure.xml
```

Expect exit 1 and `Failed: test body`. In a shell with glob expansion,
run these commands afterwards in the same fresh directory.

```sh
cfbk-emu show-report failure/main/1/*
cfbk-emu show-trace failure/main/1/*
```

The key can stop cleanly even when a test fails. The failure text is in
`failure.xml`. The device report explains what happened on the key.
For an old directory containing several sessions, take the exact path
from JUnit instead of using the wildcard.

## Keep one trace per failed attempt

Install `pytest-xdist` with `python -m pip install pytest-xdist`.
Run all four cases in [phases.py](#phases-py) per backend
across two workers. This exercise uses
only loopback exporters. Give concurrent USB workers separate hosts or
isolated USB environments and separate key libraries.

```sh
python -m pytest -q -n 2 phases.py --cfbkey-backend both --cfbkey-export-only \
  --cfbkey-trace retain-on-failure --cfbkey-artifacts artifacts --junitxml=phases.xml
```

[![pytest reports two failed calls and four fixture errors. JUnit counts eight tests, two failures, four errors and zero skips.](../../images/emulator/pytest-phases.png)](../../images/emulator/pytest-phases.png)

| Case on each backend | What pytest counted | Archives across both |
| --- | --- | --- |
| `setup` | Fixture error before the body ran | 2 |
| `call` | Failed test body | 2 |
| `teardown` | Passed body followed by a fixture error | 2 |
| `pass` | Passed body and clean teardown | 0 |

That explains `2 failed, 4 passed, 4 errors` for eight cases. Run
`find artifacts -name trace.zip` after the expected exit 1. In a fresh
directory there should be six archives. Each has `index.html` and
`report.json` beside it. In this example the client depends on a running
key, so even its setup failure has a recording. A launcher failure can
happen earlier.

### Keep the JUnit file private

The bottom line of the screenshot comes from
[key_report.py](../ci/reports.md#key-report-py). Run
`python key_report.py counts phases.xml`. It reads a single pytest suite
and prints four integers under fixed labels. Our original XML included
the machine name and twelve absolute paths. Save it on the worker for
[matching a case to its trace](../ci/reports.md#find-the-matching-trace).
Share the counts alone when all you need is a summary.

## Use a key that someone else started

Ask the owner for the `control` path from `cfbk-emu status alice`.
To try both roles locally, start a temporary Native key yourself.

```sh
cfbk-emu start --name alice --export-only
cfbk-emu status alice
```

Use the absolute path in place of `CONTROL_PATH`. On Windows this is
the file pointing to a named pipe. For a Picoem owner add
`--cfbkey-backend picoem`.

```sh
python -m pytest -q key_checks.py::test_marker --cfbkey-socket CONTROL_PATH
cfbk-emu status alice
```

Check that the session is unchanged and the sequence has advanced.
The fixture releases its connection and leaves the owner running.
Leave launch and recording options with that owner. If you started
the example key yourself, finish with `cfbk-emu stop alice`.
