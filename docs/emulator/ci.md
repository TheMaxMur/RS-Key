<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Run your own tests in CI

If your tests already work with a physical key, [wrap the command](#a-reusable-shell-step)
you run today. If you want one result for Native and another for Picoem,
[run the same pytest case twice](#run-both-backends). The examples below use
Bash on Linux or macOS. Your project can keep its own runner and build system.

[![A CI job starts a temporary key, runs the client, stops the key and keeps diagnostics for that attempt](../images/emulator/jobs.svg)](../images/emulator/jobs.svg)

## Choose a runner

| What the runner has | What you can check | First command |
| --- | --- | --- |
| `cfbk-emu` and the Python SDK, no USB driver | Launch both engines and receive a device event from each | `bash run_keys.sh export` |
| A dedicated host with local USB attachment and `fido2` | Register a credential, sign in and verify the signature on each engine | `bash run_keys.sh usb` |
| A browser on that host | Decline a login, check the account and sign in again | [Playwright with a USB key](sdk/playwright.md) |
| A separate guest that owns the USB controller | Exercise the client's own OS and driver stack | [Attach from the guest](external-usb.md), wait for its HID path or reader and run the test there |

Install [the executable](overview.md#start-here) for the account that runs
the job. Run `cfbk-emu --version` as that user. For local USB check attachment
from that account before scheduling the job. A successful export alone tells
you nothing about the host's HID permissions.

Give an automatic key a dedicated runner with no unrelated apps, personal
accounts or other authenticators. Run one USB job at a time there. A fresh
`CFBK_EMU_HOME` separates libraries. Processes on the same host can still see
the attached USB device. Use trusted code and a fresh workspace for every
job. Exclude `runs/` from source control and workspace caches.

## A reusable shell step

Save the following as `with_key.sh` in your project. It starts a
temporary Native key named `trial` with automatic presence, records the
session and stops the key when the command exits. Try the small
[GetInfo client](integrations.md#get-info-py) first, then substitute your own
command. The wrapper itself needs only Bash and `cfbk-emu`.

<a id="with-key-sh"></a>

**`with_key.sh`**

```bash
# Wrap one application command on a dedicated USB runner.
set -eu
umask 077
test "$#" -gt 0
mkdir -p runs
work=$(mktemp -d "$PWD/runs/client.XXXXXX")
export CFBK_EMU_HOME="$work/keys"
echo "Private output: runs/${work##*/}"
cleanup() {
  result=$?
  trap - EXIT INT TERM
  if ! cfbk-emu stop trial >"$work/stop.json"; then
    echo "Check key cleanup before reusing this host" >&2
    if [ "$result" = 0 ]; then result=1; fi
  fi
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cfbk-emu start --name trial --auto --record "$work/record" >"$work/start.json"
"$@"
```

```sh
python -m pip install 'fido2>=2,<3'
bash with_key.sh python get_info.py trial
bash with_key.sh cargo test
```

The first client opens the HID path from `cfbk-emu status trial`. Expect
a list of FIDO versions and the Client PIN setting. For a card test add
`--wait-pcsc` to the start line and use [the reported reader](integrations.md).

Test the failure path once with `bash with_key.sh bash -c 'exit 37'`.
Check `echo $?` immediately in your interactive shell. It should print
`37`. Under the printed directory check `stop.json` and
`record/SESSION/trace.zip`. The exact recording directory is in
`start.json` under `record`. Cleanup failure turns a successful command
into a failure and preserves a failing command's exit code.

A forced shutdown can prevent the trap from running. Before recycling
that worker, use its original `CFBK_EMU_HOME` (the `keys` subdirectory)
to [check for a surviving owner](recovery.md). Keep the directory
private until you have finished investigating.

## Run both backends

Install [the pytest plugin](sdk/pytest.md) and put the following files in
your project's root. Each filename links to the complete code block.
Once the SDK and executable are installed you can run these checks
without a checkout of cfb-Key.

| File | Purpose |
| --- | --- |
| [run_keys.sh](#run-keys-sh) | Select the case and collect a new run directory |
| [key_checks.py](sdk/pytest.md#key-checks-py) | Define the event and login tests |
| [check_key.py](existing-tests.md#check-key-py) | Speak CTAP through the selected HID path for `usb` |
| [key_report.py](ci/reports.md#key-report-py) | Read JUnit and verify that both recordings belong to the run |

<details id="run-keys-sh">
<summary><code>run_keys.sh</code> — run one pytest case on both backends and check the recordings</summary>

```bash
# Run from the project root in a fresh, private CI workspace.
set -eu
umask 077
case "${1:-}" in
  export) test_id=test_marker; mode=--cfbkey-export-only ;;
  usb)    test_id=test_login;  mode=--cfbkey-auto ;;
  *) echo "Usage: bash run_keys.sh export|usb" >&2; exit 2 ;;
esac
mkdir -p runs
work=$(mktemp -d "$PWD/runs/key.XXXXXX")
export CFBK_EMU_HOME="$work/keys"
echo "Private output: runs/${work##*/}"
rc=0
python -m pytest -q "key_checks.py::$test_id" "$mode" \
  --cfbkey-backend both --cfbkey-trace on --cfbkey-artifacts "$work/artifacts" \
  --junitxml="$work/result.xml" >"$work/pytest.log" 2>&1 || rc=$?

summary() {
  python key_report.py counts "$work/result.xml" >"$work/counts.tmp" &&
    mv "$work/counts.tmp" "$work/counts.json" &&
    cat "$work/counts.json"
}
if ! summary 2>"$work/summary.log" && [ "$rc" = 0 ]; then exit 1; fi
if [ "$rc" != 0 ]; then exit "$rc"; fi
python key_report.py pair "$work/result.xml" >/dev/null 2>"$work/pair.log"
```

</details>

Run `bash run_keys.sh export` locally. On a provisioned USB runner
install `fido2` as above and run `bash run_keys.sh usb`. Each command
prints its own directory followed by the JUnit totals.

```text
Private output: runs/key.exo0Te
{"tests": 2, "failures": 0, "errors": 0, "skipped": 0}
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
the block below as `run_browser.sh` beside [key_report.py](ci/reports.md#key-report-py).
Run `bash run_browser.sh` in a fresh workspace.
The same command fits a GitHub `run` step, a GitLab `script` entry or a
Jenkins `sh` step.

<a id="run-browser-sh"></a>

**`run_browser.sh`**

```bash
set -eu
umask 077
mkdir -p runs
mkdir runs/browser
export CFBK_EMU_HOME="$PWD/runs/browser/keys"
rc=0
CFBK_UV=1 npx playwright test --config=key.config.mjs \
  >runs/browser/playwright.log 2>&1 || rc=$?
python key_report.py playwright runs/display/results.json \
  >runs/browser/attempts.log 2>&1 || {
    if [ "$rc" = 0 ]; then exit 1; fi
  }
exit "$rc"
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
