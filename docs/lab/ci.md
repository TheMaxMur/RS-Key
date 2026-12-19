<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Run Lab in CI

Start with the same test you run on a laptop. The pipeline builds the
application, supplies the Lab launcher and saves the outcome. You can
keep the test, image and CI configuration in your own repository.

## Rehearse locally

Use the [sample project](project.md) or replace `my-fido` with your
image. These commands assume Docker and the Nix launcher. Use a fresh
working directory for the two output paths.

```sh
docker build -t my-fido .
docker save -o tests.tar my-fido
rs-key-lab --backend both --out files --results runs run --docker-archive tests.tar
```

You should see `Verified assertion` twice and a zero exit status.
`runs/native/1/stdout` contains the first client's output. This client
writes no separate files in its default mode. If Docker is your only
dependency, use the [outer container invocation](pipelines.md).

## Decide what should block a change

| Question | Job |
|---|---|
| Can my client register and sign in? | Run the standard native key on each change. |
| Does the same image work with the firmware? | Reuse the same archive with `--backend picoem`. |
| Does a reconnect work on both controllers? | Use a separate job per [transport](transports.md) and check the new attachment. |
| Does a profile give repeatable starting state? | Prepare once, restore a fresh copy for each test. Keep it private. |
| Did the interaction actually verify the user? | Drive known prompts with [pytest](pytest.md) and check the signed response. |

Start by running one VM at a time. When splitting jobs, preserve each
first attempt and label a retry separately. A job timeout should cover
image preparation, both backend budgets if sequential, and report export.
See [measured examples](performance.md) before choosing a deadline.

## Read the result

Require a successful launcher exit and every expected [session and
round](results.md). Capture launcher stderr separately. Keep full
artifacts private. Share only reviewed summaries. Never upload
a key store, prepared state, screen capture or test input file as part
of a wildcard workspace archive.

## Pipelines

Use the [GitHub Actions or GitLab CI job](pipelines.md) with two immutable
images. Save the launcher revision, client digest, architecture, backend,
transport, build hashes and exact command with each result. A tag can move
between the time a job fails and the time you investigate it.
