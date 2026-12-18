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
VM exits. A setup or runtime error includes a diagnostic on stderr and
returns 125 for that backend. Avoid using 125 for test failures.
Use `--timeout SECONDS` to limit the session.

See the [GitHub Actions](https://github.com/TheMaxMur/RS-Key/blob/develop/tools/lab/examples/github-actions.yml)
and [GitLab CI](https://github.com/TheMaxMur/RS-Key/blob/develop/tools/lab/examples/gitlab-ci.yml)
examples. They use a project-supplied image reference and no host USB access.

The image workflow builds amd64 and arm64 for `develop`, `main` and
version tags. It runs a separate consumer image on both emulators before
pushing each platform. The multi-platform tag requires both jobs to pass.
The newest stable release also gets `latest`. Verify availability in your registry.
