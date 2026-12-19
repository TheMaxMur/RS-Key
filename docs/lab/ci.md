<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Lab automation

Build the test image in your own pipeline. Save it on the runner before
starting Lab. Pin the launcher to a tested commit or Docker image digest
and record the test image digest separately.

```sh
docker build -t my-tests .
docker save -o tests.tar my-tests
rs-key-lab --backend both --out results run --docker-archive tests.tar
```

Use a new or empty output directory. Reports appear under
`results/native/` and `results/picoem/`. With `--repeat`, each backend
has numbered subdirectories starting at 1. Lab returns the first nonzero
exit status and prints each backend's status and elapsed time on stderr.
It does not interpret your reports. Guest output is forwarded after the
VM exits. Use `--timeout SECONDS` to limit a backend including guest startup.

## Read the result

Add `--results runs` to retain client stdout, stderr and metadata outside
the artifacts directory. Each backend gets a `session.json` with total
seconds, status, kind and message. A completed round writes
`runs/native/1/result.json` and sibling files `stdout`, `stderr`.
Round metadata includes backend, transport, round, kind, code, seconds,
message and the two stream filenames. For example, a test returning 125
is `kind=client`, while a startup failure is `kind=setup`.

| Kind | Launcher status |
|---|---|
| client | Test exit code |
| signal | 128 plus signal number when the OS reports a signal. The round records the negative signal number. |
| setup, lost | 125, including a guest that exits without a result |
| timeout | 124 |
| cancelled | 130 |

A container runtime can already have converted the signal to an exit
code. Invalid CLI syntax exits 2. A failure before a backend starts can
leave no round report. Capture launcher stderr too.

## Pipelines

See the [GitHub Actions](https://github.com/TheMaxMur/RS-Key/blob/develop/tools/lab/examples/github-actions.yml)
and [GitLab CI](https://github.com/TheMaxMur/RS-Key/blob/develop/tools/lab/examples/gitlab-ci.yml)
examples. Set `LAB_IMAGE` and `TEST_IMAGE` to digest references in the
project's CI variables. On a private Linux runner, install Docker and
allocate space for the archive, the VM and its writable layers. Run one
job per directory. The VM uses software CPU emulation.

The image workflow builds amd64 and arm64 for `develop`, `main` and
version tags. It checks both USB transports on each emulator with a separate consumer before
pushing each platform. The multi-platform tag requires both jobs to pass.
The workflow adds a `sha-COMMIT` tag for a full commit ID.
The newest stable release also gets `latest`. Verify availability in your registry.
