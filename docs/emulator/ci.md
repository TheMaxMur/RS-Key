<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Run your own tests in CI

If your tests already work with a physical key, [wrap the command](#a-reusable-shell-step)
you run today. If you want one result for Native and another for Picoem,
[run the same pytest case twice](#run-both-backends). The examples below use
Bash on Linux or macOS. Your project can keep its own runner and build system.

[![A CI job starts a temporary key, runs the client, stops the key and keeps diagnostics for that attempt](../images/emulator/jobs.svg)](../images/emulator/jobs.svg)

## Choose a runner

| What the runner has | What you can check | First command |
| --- | --- | --- |
| `rsk-emu` and the Python SDK, no USB driver | Launch both engines and receive a device event from each | `bash run_keys.sh export` |
| A dedicated host with local USB attachment and `fido2` | Register a credential, sign in and verify the signature on each engine | `bash run_keys.sh usb` |
| A browser on that host | Decline a login, check the account and sign in again | [Playwright with a USB key](sdk/playwright.md) |
| A separate guest that owns the USB controller | Exercise the client's own OS and driver stack | [Attach from the guest](external-usb.md), wait for its HID path or reader and run the test there |

Install [the executable](overview.md#start-here) for the account that runs
the job. Run `rsk-emu --version` as that user. For local USB check attachment
from that account before scheduling the job. A successful export alone tells
you nothing about the host's HID permissions.

Give an automatic key a dedicated runner with no unrelated apps, personal
accounts or other authenticators. Run one USB job at a time there. A fresh
`RSK_EMU_HOME` separates libraries. Processes on the same host can still see
the attached USB device. Use trusted code and a fresh workspace for every
job. Exclude `runs/` from source control and workspace caches.

## A reusable shell step

Save [with_key.sh](examples/with_key.sh) in your project. It starts a
temporary Native key named `trial` with automatic presence, records the
session and stops the key when the command exits. Try the small
[GetInfo client](examples/get_info.py) first, then substitute your own
command. The wrapper itself needs only Bash and `rsk-emu`.

```sh
python -m pip install 'fido2>=2,<3'
bash with_key.sh python get_info.py trial
bash with_key.sh cargo test
```

The first client opens the HID path from `rsk-emu status trial`. Expect
a list of FIDO versions and the Client PIN setting. For a card test add
`--wait-pcsc` to the start line and use [the reported reader](integrations.md).

```bash
{{#include examples/with_key.sh:5:}}
```

Test the failure path once with `bash with_key.sh bash -c 'exit 37'`.
Check `echo $?` immediately in your interactive shell. It should print
`37`. Under the printed directory check `stop.json` and
`record/SESSION/trace.zip`. The exact recording directory is in
`start.json` under `record`. Cleanup failure turns a successful command
into a failure and preserves a failing command's exit code.

A forced shutdown can prevent the trap from running. Before recycling
that worker, use its original `RSK_EMU_HOME` (the `keys` subdirectory)
to [check for a surviving owner](recovery.md). Keep the directory
private until you have finished investigating.

## Run both backends

Install [the pytest plugin](sdk/pytest.md) and put the following files in
your project's root. The consuming project needs no RS-Key checkout once
the SDK and executable are installed.

| File | Purpose |
| --- | --- |
| [run_keys.sh](examples/run_keys.sh) | Select the case and collect a new run directory |
| [key_checks.py](examples/key_checks.py) | Define the event and login tests |
| [check_key.py](examples/check_key.py) | Speak CTAP through the selected HID path for `usb` |
| [key_report.py](examples/key_report.py) | Read JUnit and verify that both recordings belong to the run |

Run `bash run_keys.sh export` locally. On a provisioned USB runner
install `fido2` as above and run `bash run_keys.sh usb`. Each command
prints its own directory followed by the JUnit totals.

```text
Private output: runs/key.exo0Te
{"tests": 2, "failures": 0, "errors": 0, "skipped": 0}
```

```bash
{{#include examples/run_keys.sh:5:}}
```

Open `pytest.log` for test failures, `summary.log` for unreadable JUnit
and `pair.log` if pytest passed but the job failed. The final check expects
one clean case per backend with a complete matching recording. Try
`PYTEST_ADDOPTS="-k native" bash run_keys.sh export`. pytest passes one
case, then `pair.log` says `Expected two clean tests`. An empty selection
preserves pytest's exit code 5. Adjust this two-case check when you
change the matrix.

## Job fragments

The three examples run the same script on preconfigured workers. Use your
own labels and a clean checkout with an empty `runs/`. The examples keep
only `counts.json` in the CI artifact store, even on failure when JUnit
is available. A missing summary indicates a collection problem. Keep the
job exit code as the verdict. For private investigation, read the
[original reports](ci/reports.md) on the runner before workspace cleanup.

### GitHub Actions

Save as `.github/workflows/key.yml`. This manual workflow assumes a
dedicated Linux ARM64 runner with USB access.

```yaml
name: USB key
on: workflow_dispatch
permissions:
  contents: read
jobs:
  usb:
    runs-on: [self-hosted, linux, ARM64]
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - id: keys
        run: bash run_keys.sh usb
      - if: always() && steps.keys.outcome != 'skipped'
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: key-counts
          path: runs/key.*/counts.json
          if-no-files-found: error
          retention-days: 3
```

### GitLab CI

Add this job to `.gitlab-ci.yml`. Reserve the `usb` tag for compatible
runners. The resource group serializes this project's jobs using that group.

```yaml
usb:
  tags: [usb]
  resource_group: key-host
  script:
    - bash run_keys.sh usb
  artifacts:
    when: always
    expire_in: 3 days
    paths:
      - runs/key.*/counts.json
```

### Jenkins

Use a single-executor USB agent with a fresh workspace. This scripted
pipeline still reaches the archive step when the shell exits nonzero.

```groovy
node('usb') {
    checkout scm
    try {
        sh 'bash run_keys.sh usb'
    } finally {
        archiveArtifacts artifacts: 'runs/key.*/counts.json', allowEmptyArchive: true
    }
}
```

For an export-only worker, change the runner selection and the command
to `bash run_keys.sh export`. The same [report checks](ci/reports.md)
apply. For browser coverage, add the following step on the USB host after
the two pytest fixtures have closed.

## Collect a browser run in CI

Prepare the [Playwright project](sdk/playwright.md#set-up-the-project)
with the display profile and a Chromium executable on this runner. Save
[run_browser.sh](examples/run_browser.sh) and [key_report.py](examples/key_report.py)
in that project. Run `bash run_browser.sh` in a fresh workspace.
The same command fits a GitHub `run` step, a GitLab `script` entry or a
Jenkins `sh` step.

```bash
{{#include examples/run_browser.sh:4:}}
```

Read `runs/browser/playwright.log` for the test verdict and
`runs/browser/attempts.log` for the [session check](ci/reports.md#from-playwright-json).
The script preserves the runner's failure even if the browser could
not start and no key trace exists. A passing test with a missing or
mismatched recording also fails this step. The script creates
`runs/browser` once to avoid mixing logs across jobs.

Keep `runs/display/html` and `runs/display/results` private. The
`counts.json` in the earlier job describes pytest alone. A passing
pytest summary can accompany a failed browser step.
