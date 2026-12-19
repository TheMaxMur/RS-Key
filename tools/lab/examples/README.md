<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Standalone Lab clients

Copy the directory for your test into a new project. Build images for the
Linux architecture reported by `rs-key-lab version`. Use disposable data.
The Lab runtime contains none of these clients.

| Goal | Files |
|---|---|
| Run a shell command or export a file | [hello](hello/) |
| Register and verify a credential | [Python](python-fido/) or [C](c-fido/) |
| Select the PIV application or read the other HID | [PC/SC](pcsc/) or [OTP](otp/) |
| Disconnect during a request and cancel another run | [SDK and pytest](sdk/) |
| Verify saved state with another build | [Upgrade](upgrade/) |
| Follow events with the standard library | [Control](control/) |
| Attach before boot | [QEMU](qemu/) |

Copy [GitHub Actions](github-actions.yml) to the workflows folder or
include [GitLab CI](gitlab-ci.yml) from your pipeline. Use a runner with
Docker and set `LAB_IMAGE` and `TEST_IMAGE` to complete references ending
in `@sha256:` and 64 hex digits. The jobs fail if either reference is
unpinned or a backend fails. The runner archives `lab-results/` even
after failure. Inspect logs for secrets before using these templates
with a new client.
