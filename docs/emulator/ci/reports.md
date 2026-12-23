<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Keep evidence across attempts

The test runner decides when to retry and whether the test passed.
A key recording explains device activity during one attempt.
Pick a policy with `--rskey-trace` or `keyOptions.trace`.

| Mode | pytest | Playwright |
| --- | --- | --- |
| `off` | Default, no fixture recording | Default, no automatic trace. Explicit owner recording is separate |
| `on` | Keep every recorded attempt | Attach every recorded attempt |
| `retain-on-failure` | Keep setup, test or teardown failures. Discard passed or skipped runs | Discard only after completion, successful close and an expected or skipped result |
| `on-first-retry` | Record when the runner sets `execution_count` to 2 | Record when `info.retry` is 1 |

Without a rerun plugin pytest has no second attempt. Playwright
`--retries=1` permits one repeat. Use `on` to compare both outcomes.
A retry-only policy cannot recover the first attempt's events.

## Compare a failure and retry

Save this as `retry.spec.mjs` in the [Playwright project](../sdk/playwright.md)
and run `npx playwright test retry.spec.mjs --retries=1 --reporter=html`.
This controlled failure requires no USB driver.

```js
import { test } from "@rs-key/sdk/playwright"

test.use({ keyOptions: { exportOnly: true, trace: "on" } })

test("two attempts", async ({ securityKey }, info) => {
  await securityKey.step()
  if (info.retry === 0) throw new Error("Deliberate retry fixture")
})
```

[![Playwright report with failed Run, successful Retry #1 and four distinct device attachments](../../images/emulator/pw-retries.png)](../../images/emulator/pw-retries.png)

The report marks this test **Flaky**. Switch between **Run** and
**Retry #1**. Open `rs-key-interval` on each attempt and compare the
session and attempt before opening its trace. The other test in this
local report is the successful browser exercise.

## Find the matching trace

* pytest uses `ARTIFACTS/WORKER/ATTEMPT/SESSION` or the test's temporary
  directory. Look for `rs-key-report` and `rs-key-trace` in teardown
  report sections or properties. Worker `main` denotes a serial run.
* Playwright writes under the attempt's output path in `rs-key`.
  Inspect **Attach virtual USB key** and **Detach virtual USB key**.
  Match `rs-key-usb` to `rs-key-interval` by session, attempt, worker
  and first and last sequence. The HTML and ZIP are separate attachments.

For a controlled failure, invert the final assertion in the
[pytest example](../sdk/pytest.md) once. Run with
`--rskey-trace retain-on-failure --rskey-artifacts failure`.
Confirm the failure mentions `listening` and the directory contains
`trace.zip`. Restore the assertion before running again.

Check for `rs-key-export-error` if an attachment is missing. A launch
failure can precede recording. An owner loss can leave the final event
unknown. Keep the original assertion and cleanup errors in the runner log.
A borrowed socket retains its owner's recording policy.
[Review before exporting](../limits.md).

## Did the recorder see the end?

An interrupted test can leave a perfectly readable ZIP. In a local
run we stopped the owner abruptly after a step. The archive opened
and its last event was `step`. After an orderly stop on both engines
the last event was `stopped`. The difference matters when a test
counts callbacks or measures the time to disconnect.

Save this as `inspect_trace.py`. From the directory containing a
trusted local recording, run `python inspect_trace.py trace.zip`.
The script reads metadata without unpacking the archive or printing
any request data.

```python
import json
import sys
from zipfile import ZipFile

with ZipFile(sys.argv[1]) as archive:
    report = json.loads(archive.read("report.json"))

events = report["events"]
print("last event", events[-1]["event"] if events else "none")
print("omitted", report["omitted"])
if not report["complete"]:
    sys.exit("Recording ended before the owner confirmed completion")
if report["truncated"]:
    sys.exit("Recording finished with a gap in its history")
```

Exit zero means the recorder finished and reported no omitted rows.
A client can still have failed. Keep its original exit code or assertion
alongside the result. If recording stopped early, its last event only
establishes what the recorder saw before its last save. Check the
[owner and stored state](../recovery.md) before attempting a retry.

Review the runner output separately. [JUnit properties](../sdk/pytest.md#keep-the-junit-file-private) can contain absolute report paths. A failure context, screenshot
or browser trace may contain the page, the test source or a local path.
Collect only the reviewed files from the matching attempt. Leave the
profile, input file, private library and exported key archives on the
test host.
