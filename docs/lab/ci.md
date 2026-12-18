<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Lab automation

## Image tags

Docker selects the Linux image for amd64 or arm64 automatically.

| Image | Built from |
| --- | --- |
| `ghcr.io/themaxmur/rs-key-lab` | Latest stable release tag (`latest`) |
| `ghcr.io/themaxmur/rs-key-lab:develop` | `develop` |
| `ghcr.io/themaxmur/rs-key-lab:main` | `main` |
| `ghcr.io/themaxmur/rs-key-lab:vX.Y.Z` | The corresponding Git tag |

Use a version tag for repeatable builds. To try changes on `develop`,
pull the current image before running it.

```sh
docker pull ghcr.io/themaxmur/rs-key-lab:develop
docker run --rm ghcr.io/themaxmur/rs-key-lab:develop test openssh
```

The image workflow builds each platform with `nix build .#rs-key-lab-image`
on a native Linux runner. It runs `demo` on both emulators before pushing
each platform image. The shared tag appears only after both jobs pass.
After the first push, the maintainer needs to [make the package public](https://docs.github.com/en/packages/learn-github-packages/configuring-a-packages-access-control-and-visibility)
so developers can pull it without signing in.

## Save results

With `rs-key-lab` [on your path](development.md), choose an empty directory.

```sh
rs-key-lab --backend both test all --out results
rs-key-lab report --out results
```

With Docker, mount the output directory so the reports survive the container.
On a Linux runner, run as the owner of the directory.

```sh
mkdir results
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD/results:/out" \
  ghcr.io/themaxmur/rs-key-lab --backend both test all --out /out
```

Collect `results/junit.xml` for your test dashboard and keep
`results/report.json` for the versions, timings and individual checks.
Use a fresh directory for each run. To read a saved report with Docker,
mount it read-only.

```sh
docker run --rm -v "$PWD/results:/out:ro" ghcr.io/themaxmur/rs-key-lab report --out /out
```

The GitHub Actions and GitLab CI examples in `tools/lab/examples/`
pull the image first, then run without network access. For an offline
runner, preload the image and omit the pull step. On macOS,
`RSK_LAB_IMAGE` selects an image already in Docker's local store.

## Result contract

- Exit status 0 means the tests passed and the selected backends agreed.
  Status 1 indicates a failure, 2 an invalid command and 130 an interruption.
  A setup error can stop the run before it writes reports.
- JSON schema `rs-key-lab/report/1` contains `manifest`, `ok` and `runs`.
  Each run records its backend, success flag and either an error or the
  results by test name. Upgrade results include the credentials visible
  after each boot.
- `startup_seconds` measures time until the key answers GetInfo.
  `seconds` includes shutdown. `max_child_rss_kib` is the largest child
  RSS seen by the controller so far across all backends.
- JUnit records one case per backend and test. A failed boot produces
  a guest case. If successful runs disagree, the comparison fails.
