<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# When the guest fails to start

Run these checks individually from the same directory and working
environment as the failure. Use the [Docker commands](install.md#docker-alone)
if you start Lab directly from an image.

```sh
rs-key-lab version
rs-key-lab doctor
rs-key-lab --results probe exec -- true
```

The first resolves a build. The second checks packaged files and tools.
The last boots a guest, enumerates the key and exits without an application
dependency. Use a new directory each time. If the third succeeds, add
your profile, transport, reader and client image one at a time.

## Stop at the first failing step

| Observation | Action |
|---|---|
| The command only works in one terminal | Open the same Nix shell. An interactive Docker function is unavailable to subprocesses and SDKs. |
| Docker on Windows reports an incompatible operating system | Run `docker info --format '{{.OSType}}'` in PowerShell. Select Linux containers in Docker Desktop and retry [the guest shell](docker.md#windows-and-docker-desktop). |
| PowerShell can start a guest but the test archive is missing | Check the current directory and Docker Desktop file sharing. Mount `tests.tar` read-only and use a separate writable directory for reports. |
| Registry returns `denied` | Check access to the package and whether the tag is available. The guest has not started yet. Use a [local build](checkout.md) for an unpublished revision. |
| Docker cannot find a matching platform | Check the launcher and image architectures. Select the corresponding Linux build. |
| macOS rejects the runtime | Compare its `version` output with the launcher. Lab 3.0.0-rc.2 expects API 1 and a matching Linux architecture. |
| Build missing while offline | Use the same backend, board, source and features to [populate the cache](builds.md). Mount the same cache for the offline invocation. |
| Build works but restore fails | Check the selected build hash against the prepared manifest. Keep the original and prepare a fresh snapshot after a build change. |
| Guest succeeds, image fails | Check platform, executable, entrypoint and arguments. Put dependencies into the image before starting the offline guest. |
| No report | Look at launcher stderr first. Failures before a backend starts can leave the results path empty. |

## If the VM stops unexpectedly

Check free disk space and container memory limits on the machine that
runs QEMU. A Linux tmpfs used for `/tmp` competes with the guest for
memory. Try a private disk-backed `TMPDIR` and one VM. Compare each
attempt's elapsed time and exit cause. A SIGKILL alone cannot tell
you which component requested termination.

If only the full program fails, [inspect its streams](results.md).
If it reports no HID node, continue with [USB diagnosis](usb-help.md).
