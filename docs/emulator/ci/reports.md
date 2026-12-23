<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Keep evidence across attempts

Start with the failed attempt in the test runner. Read its assertion
or fixture error, then open the recording for **that session**. A key
can shut down cleanly after a failed test. Two recordings can even have
identical sequence numbers while belonging to different attempts.

Save [key_report.py](../examples/key_report.py) in your project to
check the examples on this page. It uses the Python standard library.
Run it on trusted local results before moving the files. Both runners
can write absolute paths in their reports.

## Choose a recording policy

Set `--rskey-trace MODE` in pytest or `keyOptions.trace` in the
Playwright fixture. For a test that failed once and passed on retry,
these were the retained device archives in local runs with both plugins.

| Mode | First failure | Passing retry | When to use it |
| --- | --- | --- | --- |
| `off` | No | No | Default. Keep runner results alone |
| `on` | Yes | Yes | Compare why two attempts differed |
| `retain-on-failure` | Yes | No | Keep the failure when successful runs are routine |
| `on-first-retry` | No | Yes | Record the first rerun, if there is one |

pytest checks setup, the test body and teardown before discarding
a recording. A clean skip leaves no failure trace. Playwright discards
a failure-only recording when the fixture completed, closed cleanly
and saw the expected status or a skip. This includes an expected failure.
Playwright's browser tracing option `use.trace` is independent of
`keyOptions.trace`. An explicit owner recording can also exist with
automatic tracing off.

## Compare a failure and retry

### Playwright

Save [retry.spec.mjs](../examples/retry.spec.mjs) in the
[Node project](../sdk/playwright.md). This exercise starts a loopback
exporter, with no browser, USB driver or test server. Use a fresh project
without an automatic Playwright config for these commands.

```js
{{#include ../examples/retry.spec.mjs:4:}}
```

Run from Bash. Leave `key.config.mjs` out of this invocation because
that config selects only the browser login spec.

```sh
PLAYWRIGHT_HTML_OPEN=never \
PLAYWRIGHT_HTML_OUTPUT_DIR=runs/retry/html \
PLAYWRIGHT_JSON_OUTPUT_NAME=runs/retry/results.json \
npx playwright test retry.spec.mjs --retries=1 --workers=1 \
  --reporter=html,json --output=runs/retry/results
python key_report.py playwright runs/retry/results.json
npx playwright show-report runs/retry/html
```

[![One flaky Playwright test. Run failed and Retry #1 passed in another worker with its own attachments.](../../images/emulator/pw-retries.png)](../../images/emulator/pw-retries.png)

Open **Run** first. Its error should be `Deliberate retry fixture`.
Then select **Retry #1**. The report reader printed the following
lines for this run.

```text
failed worker=0 attempt=1 events=1-3
passed worker=1 attempt=2 events=1-3
```

The single worker setting limits concurrency. Playwright replaced the
worker after failure. Both event ranges start at 1 and end at 3. Swapping
the ZIPs produces `Wrong session for this attempt`. The fixture numbers
attempts from 1, so `info.retry === 1` selects attempt 2.

This test finished **Flaky** with exit 0. If that should fail your
job, add `--fail-on-flaky-tests` to the Playwright command. The same
deliberate failure and passing retry then produced exit 1. Keep the
original exit status when running report helpers afterwards.

### pytest

Install `pytest-rerunfailures` alongside [the pytest plugin](../sdk/pytest.md).
Save the following as `retry_check.py`. The rerun plugin supplies
`execution_count` and counts from 1.

```python
def test_retry(rskey, request):
    rskey.step()
    assert request.node.execution_count > 1
```

```sh
python -m pip install pytest-rerunfailures
python -m pytest -q retry_check.py --rskey-export-only --reruns 1 \
  --rskey-trace on --rskey-artifacts rerun/on --junitxml=rerun/on.xml
find rerun/on -name trace.zip
```

Expect `1 passed, 1 rerun`. Inspect both `main/1` and `main/2`.
Use a fresh output directory and XML file for each policy in the table.
Without a rerun plugin there is no second attempt for `on-first-retry`.
A persistent `--rskey-store` can carry changes into the retry. For the
same baseline each time, [fork a snapshot](../sdk/state.md).

## Find the matching trace

### From pytest JUnit

After [the two-backend exercise](../sdk/pytest.md#start-with-an-event),
run these commands for the results you collected.

```sh
python key_report.py pair markers.xml
python key_report.py pair usb.xml
```

`pair` is specific to one test on both backends with `--rskey-trace on`,
no retries and no skips. It verifies both archives against their JUnit
properties and checks that one belongs to Native and one to Picoem.
Use `python key_report.py counts phases.xml` for the deliberately failing
[fixture exercise](../sdk/pytest.md#keep-one-trace-per-failed-attempt).
That command prints totals only. It can succeed with failing tests.

For an arbitrary suite, open the relevant `testcase` in the private XML.
These properties identify its recording.

| Property | How to use it |
| --- | --- |
| `rs-key-test` | SHA-256 of the pytest node ID. The same parameterized case keeps this ID across retries |
| `rs-key-start` | Worker, attempt, session and initial sequence at fixture startup |
| `rs-key` | The same prefix and the final event interval. `main/1/SESSION/16-46` means a serial first attempt. Look for activity after 16 through 46 |
| `rs-key-report` and `rs-key-trace` | Full paths to `index.html` and `trace.zip` when retained |
| `rs-key-export-error` | An error while saving or removing artifacts. Keep the original assertion as well |

With `--rskey-artifacts DIR`, the directory is
`DIR/WORKER/ATTEMPT/SESSION`. Otherwise start from the reported temporary
path. A rerun can leave repeated properties in JUnit. Match the attempt
and session in the path before taking an interval. An end of `unknown`
means the fixture could not confirm the last event.

### From Playwright JSON

The [login example](../sdk/playwright.md) records every attempt.
Run the reader while the attachments are still in their original locations.

```sh
python key_report.py playwright runs/button/results.json
python key_report.py playwright runs/display/results.json
```

The reader expects every result in the file to have an owned, recorded
key. It decodes the JSON bodies of `rs-key-usb` and `rs-key-interval`,
checks the test ID, worker, attempt and event bounds, then reads the
`rs-key-trace` path. For a mixed suite or selective retention, use the
HTML report to inspect the individual result.

| Where in the HTML report | What to inspect |
| --- | --- |
| **Attach virtual USB key** | `rs-key-usb` gives the session, backend, transport, attachment and first event |
| **Detach virtual USB key** | `rs-key-interval` adds the last event. `null` means the final state is unknown |
| **Attachments** | Open `rs-key-report` for the timeline or save `rs-key-trace` to inspect it offline |

Here is how to read an actual sign-in refusal. The first `step` is the
fixture's marker. The next three mark the application steps in order.
These numbers are local to each example session.

| Run | Interval | Register | Decline | Evidence of refusal | New login |
| --- | --- | --- | --- | --- | --- |
| Native button | 9–68 | 19 | 45 | `denied` at 54 | 57 |
| Native display | 9–116 | 40 | 68 | `input` with `action=deny` at 85 | 89 |

Both refusals fall between the decline and login markers. At the same
point the test checked that there was no assertion POST and that Alice
was signed out. Match the later [GetAssertion response](../reference/events.md#read-a-sign-in)
to the server's signature verification. A device event on its own cannot
establish which account the server signed in.

## Did the recorder see the end?

Use the session directory that contains `report.json`. For example,
after [the single failure](../sdk/pytest.md#confirm-failure-retention),
run the following in a fresh directory with one matching archive.

```sh
python key_report.py trace failure/main/1/*/trace.zip
```

```text
native last event stopped
{"listening": 1, "start": 1, "step": 1, "stopped": 1}
```

The reader opens `report.json` inside the ZIP without extracting files.
These checks run before it prints counts or compares an interval.

```python
{{#include ../examples/key_report.py:14:20}}
```

`complete` describes the recording. A manual `stop-recording` can
finish a recording while the key keeps running. In an interrupted run
the ZIP still opened but the last saved event was `step`. Treat the
remaining activity as unknown. For a truncated recording, use the
surviving events to investigate the failure and avoid timing conclusions
across the gap.

If a trace is missing, check the retention policy and whether the fixture
borrowed its key. A borrowed key keeps the owner's recording policy.
Then check startup, teardown and `rs-key-export-error` in the pytest
properties or Playwright annotations. If the owner disappeared, check
[recovery](../recovery.md) before reusing its state.

Keep the runner log, JUnit, JSON and the matching recordings together
on the private worker. A browser screenshot, error context or HTML
report can include page contents, local paths and source code. Review
[what can leave the host](../limits.md) before sharing anything. The
[CI examples](../ci.md#job-fragments) collect only the four counters.
