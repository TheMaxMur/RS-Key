<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# GitHub Actions and GitLab CI

These jobs consume two already built images. Neither needs a checkout
of RS-Key. Start on a Linux runner with Docker, a clean workspace and
enough space for a saved test archive, the VM and its writable layers.

## Configure the job

1. Set `LAB_IMAGE` to `ghcr.io/themaxmur/rs-key-lab@sha256:…`, replacing
   the ellipsis with the full 64-digit digest.
2. Set `TEST_IMAGE` to your client image with its own `@sha256:…` digest.
   Choose a platform available in both images. Arrange registry read
   access on the runner if needed.
3. Review what the test writes and set artifact visibility and retention
   before enabling uploads. The examples collect the client's streams
   even when the job fails.

Each job downloads both images first. It saves the test image in
`tests.tar` and mounts it read-only inside the runtime. The launcher
runs with networking disabled. No Docker socket enters the Lab container.
The two output directories share a parent so the CI system can retain
them together.

## GitHub Actions

Save [this workflow](https://github.com/TheMaxMur/RS-Key/blob/develop/tools/lab/examples/github-actions.yml) as `.github/workflows/lab.yml` in your project. Set repository
variables and run the workflow manually. The job deliberately has no
repository permissions. Use a separate build job when testing a new image.

```yaml
{{#include ../../tools/lab/examples/github-actions.yml}}
```

## GitLab CI

Add [the following job](https://github.com/TheMaxMur/RS-Key/blob/develop/tools/lab/examples/gitlab-ci.yml) to `.gitlab-ci.yml`. Configure the two variables
in CI/CD settings. Adjust the runner tag to match a Linux runner with
access to Docker.

```yaml
{{#include ../../tools/lab/examples/gitlab-ci.yml}}
```

## Verify the first job

Download `lab-results`. Under `runs` expect both `native/session.json`
and `picoem/session.json`, each with a corresponding `1/result.json`.
An empty `files` tree is normal if your client writes only stdout.
See [result interpretation](results.md) before adding retries.

The image workflow builds amd64 and arm64 for `develop`, `main` and
version tags. It checks both USB transports on each emulator with a separate consumer before
pushing each platform. The multi-platform tag requires both jobs to pass.
The workflow adds a `sha-COMMIT` tag for a full commit ID.
The newest stable release also gets `latest`. Verify availability in your registry.
