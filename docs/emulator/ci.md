<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Run your own tests in CI

Use the same command locally and on the runner. Install `rsk-emu` on PATH
and keep your tests and their dependencies in your project. The job
below uses Bash on a dedicated Linux or macOS runner. Run one job per
USB namespace. No permanent credentials belong in the test account.

[![The runner starts an isolated key, executes the application and retains diagnostics](../images/emulator/jobs.svg)](../images/emulator/jobs.svg)

## A reusable shell step

Save as `ci/key.sh` in your project. Pass the application command and
arguments after the script name. This example uses a temporary automatic
button and accepts any test command. Automatic presence is appropriate
only on an isolated test host.

```bash
#!/usr/bin/env bash
set -eu
test "$#" -gt 0
work=$(mktemp -d)
export RSK_EMU_HOME="$work/keys"
cleanup() {
  result=$?
  trap - EXIT INT TERM
  if ! rsk-emu stop trial >/dev/null 2>&1; then
    echo "Check key cleanup in $work" >&2
    if [ "$result" = 0 ]; then result=1; fi
  else
    rm -rf -- "$work"
  fi
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
rsk-emu start --name trial --auto >/dev/null
rsk-emu status trial >/dev/null
"$@"
```

For example run `bash ci/key.sh cargo test`. For PC/SC add `--wait-pcsc`
on start. When the application needs a particular path, pass the
[matching status field](integrations.md). A failed test keeps its exit
code. A cleanup failure after success makes the step fail. A forced
runner shutdown may prevent traps. Inspect the worker before reuse.

## Choose a runner

| Environment | Recommended check |
| --- | --- |
| Dedicated host with USB/IP permission | Run the script above with the application on the same host |
| No driver or attach privilege | Run [pytest with export only](sdk/pytest.md). It checks ownership and events. A host browser still needs an importer |
| Existing VM | Use [external USB](external-usb.md). Wait for the guest's HID or reader, run your client inside it and return its exit code |

## Job fragments

The examples assume your project has been checked out and built, the
runner is already provisioned and the script is in the workspace.
Choose your own runner labels. These fragments have no publishing step.

### GitHub Actions

```yaml
jobs:
  usb:
    runs-on: [self-hosted, linux, usb]
    steps:
      - uses: actions/checkout@v4
      - run: bash ci/key.sh cargo test
```

### GitLab CI

```yaml
usb:
  tags: [usb]
  script:
    - bash ci/key.sh cargo test
```

### Jenkins

```groovy
node('usb') {
    checkout scm
    sh 'bash ci/key.sh cargo test'
}
```

Keep logs for each attempt. Preserve the runner verdict separately from
key timing. Review [recording policy](ci/reports.md) and
[privacy limits](limits.md) before uploading any artifacts.
