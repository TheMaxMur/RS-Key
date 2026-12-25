<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Keep evidence across attempts

Start with the failed attempt in the test runner. Read its assertion
or fixture error, then open the recording for **that session**. A key
can shut down cleanly after a failed test. Two recordings can even have
identical sequence numbers while belonging to different attempts.

Save the following reader as `key_report.py` in your project. It uses
the Python standard library. Run it on trusted local results before
moving the files. Both runners can write absolute paths in their reports.

<details id="key-report-py">
<summary><code>key_report.py</code> — read JUnit totals, check the backend pair or inspect a Playwright run or ZIP</summary>

```python
"""Read trusted local runner files in place. Never extract a ZIP."""

import argparse
from base64 import b64decode
import json
from pathlib import Path
from xml.etree import ElementTree
from zipfile import ZipFile


def recording(path, session=None, first=None, last=None):
    with ZipFile(path) as archive:
        report = json.loads(archive.read("report.json"))
    if report["version"] != 2 or report["complete"] is not True:
        raise ValueError("Missing completion or unsupported recording")
    if report["truncated"] or report["omitted"] != 0:
        raise ValueError("Gaps in recording")
    if session is not None:
        if report["session"] != session:
            raise ValueError("Wrong session for this attempt")
        seq = {e["seq"] for e in report["events"] if "seq" in e}
        if last is None or first >= last or last not in seq:
            raise ValueError("Unconfirmed final event")
        if not any(e["event"] == "step" and first < e["seq"] <= last for e in report["events"]):
            raise ValueError("Missing fixture marker")
    return report


def suite_counts(suite):
    fields = ("tests", "failures", "errors", "skipped")
    return {field: int(suite.attrib[field]) for field in fields}


def verify_pair(suite):
    if suite_counts(suite) != dict(tests=2, failures=0, errors=0, skipped=0):
        raise ValueError("Expected two clean tests")
    backends = []
    for case in suite.findall("testcase"):
        props = {p.get("name"): p.attrib["value"] for p in case.findall("properties/property")}
        if "cfb-key-export-error" in props:
            raise ValueError("Fixture export failed")
        worker, attempt, session, interval = props["cfb-key"].split("/")
        first, last = map(int, interval.split("-"))
        trace = Path(props["cfb-key-trace"])
        if trace.parts[-4:] != (worker, attempt, session, "trace.zip"):
            raise ValueError("Trace path disagrees with JUnit")
        report = recording(trace, session, first, last)
        backends.append(report["backend"])
    if sorted(backends) != ["native", "picoem"]:
        raise ValueError("Expected one recording from each backend")


def specs(suite):
    yield from suite.get("specs", [])
    for child in suite.get("suites", []):
        yield from specs(child)


def playwright(data):
    found = False
    for spec in specs(data):
        for test in spec["tests"]:
            for result in test["results"]:
                files = {a["name"]: a for a in result["attachments"]}
                usb, interval = (json.loads(b64decode(files[name]["body"]))
                                 for name in ("cfb-key-usb", "cfb-key-interval"))
                worker, attempt = result["workerIndex"], result["retry"] + 1
                for item in (usb, interval):
                    if (item["worker"], item["attempt"], item["testId"]) != (worker, attempt, spec["id"]):
                        raise ValueError("Attachment belongs to another test or attempt")
                first, last = interval["firstEvent"], interval["lastEvent"]
                if usb["firstEvent"] != first or usb["session"] != interval["session"]:
                    raise ValueError("Attach and detach disagree")
                report = recording(files["cfb-key-trace"]["path"], usb["session"], first, last)
                if report["backend"] != usb["backend"]:
                    raise ValueError("Wrong backend")
                print(result["status"], f"worker={worker} attempt={attempt} events={first}-{last}")
                found = True
    if not found:
        raise ValueError("No test attempts")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["counts", "pair", "playwright", "trace"])
    parser.add_argument("file", type=Path)
    args = parser.parse_args()
    if args.mode == "playwright":
        playwright(json.loads(args.file.read_bytes()))
    elif args.mode == "trace":
        report = recording(args.file)
        print(report["backend"], "last event", report["events"][-1]["event"])
        print(json.dumps(report["stats"]["counts"], sort_keys=True))
    else:
        suite, = ElementTree.parse(args.file).getroot().findall("testsuite")
        if args.mode == "pair":
            verify_pair(suite)
        print(json.dumps(suite_counts(suite)))
```

</details>

## Choose a recording policy

Set `--cfbkey-trace MODE` in pytest or `keyOptions.trace` in the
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

Save the following as `retry.spec.mjs` in the
[Node project](../sdk/playwright.md). This exercise starts a loopback
exporter, with no browser, USB driver or test server. Use a fresh project
without an automatic Playwright config for these commands.

<a id="retry-spec-mjs"></a>

**`retry.spec.mjs`**

```js
import { test } from "@cfb-key/sdk/playwright"

test.use({ keyOptions: { exportOnly: true, trace: "on" } })

test("two attempts", async ({ securityKey }, info) => {
  await securityKey.step()
  if (info.retry === 0) throw new Error("Deliberate retry fixture")
})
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
def test_retry(cfbkey, request):
    cfbkey.step()
    assert request.node.execution_count > 1
```

```sh
python -m pip install pytest-rerunfailures
python -m pytest -q retry_check.py --cfbkey-export-only --reruns 1 \
  --cfbkey-trace on --cfbkey-artifacts rerun/on --junitxml=rerun/on.xml
find rerun/on -name trace.zip
```

Expect `1 passed, 1 rerun`. Inspect both `main/1` and `main/2`.
Use a fresh output directory and XML file for each policy in the table.
Without a rerun plugin there is no second attempt for `on-first-retry`.
A persistent `--cfbkey-store` can carry changes into the retry. For the
same baseline each time, [fork a snapshot](../sdk/state.md).

## Find the matching trace

### From pytest JUnit

After [the two-backend exercise](../sdk/pytest.md#start-with-an-event),
run these commands for the results you collected.

```sh
python key_report.py pair markers.xml
python key_report.py pair usb.xml
```

`pair` is specific to one test on both backends with `--cfbkey-trace on`,
no retries and no skips. It verifies both archives against their JUnit
properties and checks that one belongs to Native and one to Picoem.
Use `python key_report.py counts phases.xml` for the deliberately failing
[fixture exercise](../sdk/pytest.md#keep-one-trace-per-failed-attempt).
That command prints totals only. It can succeed with failing tests.

For an arbitrary suite, open the relevant `testcase` in the private XML.
These properties identify its recording.

| Property | How to use it |
| --- | --- |
| `cfb-key-test` | SHA-256 of the pytest node ID. The same parameterized case keeps this ID across retries |
| `cfb-key-start` | Worker, attempt, session and initial sequence at fixture startup |
| `cfb-key` | The same prefix and the final event interval. `main/1/SESSION/16-46` means a serial first attempt. Look for activity after 16 through 46 |
| `cfb-key-report` and `cfb-key-trace` | Full paths to `index.html` and `trace.zip` when retained |
| `cfb-key-export-error` | An error while saving or removing artifacts. Keep the original assertion as well |

With `--cfbkey-artifacts DIR`, the directory is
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
key. It decodes the JSON bodies of `cfb-key-usb` and `cfb-key-interval`,
checks the test ID, worker, attempt and event bounds, then reads the
`cfb-key-trace` path. For a mixed suite or selective retention, use the
HTML report to inspect the individual result.

| Where in the HTML report | What to inspect |
| --- | --- |
| **Attach virtual USB key** | `cfb-key-usb` gives the session, backend, transport, attachment and first event |
| **Detach virtual USB key** | `cfb-key-interval` adds the last event. `null` means the final state is unknown |
| **Attachments** | Open `cfb-key-report` for the timeline or save `cfb-key-trace` to inspect it offline |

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
Before printing counts or matching an interval, the `recording` function
requires version 2, `complete: true`, `truncated: false` and `omitted: 0`.

`complete` describes the recording. A manual `stop-recording` can
finish a recording while the key keeps running. In an interrupted run
the ZIP still opened but the last saved event was `step`. Treat the
remaining activity as unknown. For a truncated recording, use the
surviving events to investigate the failure and avoid timing conclusions
across the gap.

If a trace is missing, check the retention policy and whether the fixture
borrowed its key. A borrowed key keeps the owner's recording policy.
Then check startup, teardown and `cfb-key-export-error` in the pytest
properties or Playwright annotations. If the owner disappeared, check
[recovery](../recovery.md) before reusing its state.

Keep the runner log, JUnit, JSON and the matching recordings together
on the private worker. A browser screenshot, error context or HTML
report can include page contents, local paths and source code. Review
[what can leave the host](../limits.md) before sharing anything. The
[CI examples](../ci.md#job-fragments) collect only the four counters.
