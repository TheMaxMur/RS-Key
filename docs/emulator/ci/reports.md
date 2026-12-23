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
