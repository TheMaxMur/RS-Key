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
