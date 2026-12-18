<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Lab automation

Preload a matching local Docker image on a trusted Linux runner. The
example jobs in `tools/lab/examples/github-actions.yml` and
`tools/lab/examples/gitlab-ci.yml` use a local Docker daemon. They have
no registry login or release step. The runner must have a writable,
empty output directory. With a Linux bind mount run as its owner.

```sh
mkdir lab-results
docker run --rm --pull=never --network none --cap-drop=ALL \
  --user "$(id -u):$(id -g)" -v "$PWD/lab-results:/out" \
  rs-key-lab:local --backend both --out /out test all
docker run --rm --pull=never --network none --cap-drop=ALL \
  -v "$PWD/lab-results:/out:ro" rs-key-lab:local report --out /out
```

On Docker Desktop, make the bind directory accessible to the Docker VM.
In PowerShell use an absolute Windows bind path. Use Linux containers on
both Windows and macOS. The Docker Desktop combinations still need separate
validation on each platform.

## Result contract

- Exit 0 means every requested test passed and the backends agreed.
  Exit 1 indicates a failed run, a comparison mismatch or an execution
  error. Invalid CLI arguments exit 2. Interruption exits 130.
- `--out DIR` creates `report.json` and `junit.xml`. Use a new directory
  for each run. Setup errors before a run may stop before export.
- JSON schema `rs-key-lab/report/1` contains `manifest`, `ok` and `runs`.
  Each run names its backend and success flag. A run can have an `error`
  or a `tests` map keyed by suite, with `error` on a failed suite.
  Multi-boot upgrade results contain the three credential visibility sets.
- `startup_seconds` measures wall time until HID attachment and GetInfo.
  `seconds` includes shutdown. `max_child_rss_kib` is the largest child RSS
  recorded by the Linux controller so far, cumulative across backends.
  It is neither the sum of all processes nor the container's memory limit.
- JUnit has one case per backend and suite. A mismatch after successful
  runs adds a failed comparison case. A failed boot has a guest case.
- `rs-key-lab report --out DIR` renders the saved results without booting a VM.
  Save the JSON report and the exact image identifier with CI results.

## Local image preparation

Build the two architectures on Linux builders with the matching Nix systems.
Keep archives separate. Verify `docker image inspect` architecture and
`org.opencontainers.image.version` for each one. Run `doctor` and a test
with networking disabled. For future GHCR distribution, retain both image
digests, source revision, licensing notices and per-platform test reports.
The planned repository name is `ghcr.io/themaxmur/rs-key-lab`. The local
build and test commands perform no publication.
