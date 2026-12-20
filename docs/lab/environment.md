<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Environment and paths

Let the launcher select the virtual interfaces. A hard-coded `hidraw0`
can point to another device. Inspect the assignments from a guest command.

```sh
rs-key-lab exec -- sh -c 'echo "$RSK_LAB_BACKEND $RSK_LAB_HID"'
```

The single quotes keep the host shell from expanding the names.
Expect `native` followed by a device path. The path is valid in that
guest for that attachment. Never carry it to another job.

## Client environment

| Variable | When it is present |
|---|---|
| `RSK_LAB_BACKEND` | Selected backend for this invocation. Even with `both` the client sees only one name at a time. |
| `RSK_LAB_HID` | FIDO interface for the current client. |
| `RSK_LAB_LIVE_HID` | Reopen this path after a controlled replug in an OCI client. Clients that enumerate devices can rediscover the current kernel name. |
| `RSK_LAB_READER` | PC/SC reader name with `--wait-pcsc`. Pass the whole name to the client library. |
| `RSK_LAB_OTP_HID` | Matching OTP keyboard in the guest with `--otp-hid`. |
| `RSK_LAB_USB` | Raw USB device in the guest with `--usb`. |
| `RSK_LAB_CONTROL` | Local control endpoint when provided to a host command. The guest has no control socket. |

An OCI image's existing `RSK_LAB_` entries are cleared before Lab provides
its values. A running process keeps its environment across a disconnect.
Close old handles, wait for the [new attachment](lifecycle.md) and reopen
the live path. A controlled OCI run also updates the selected device
names under `/dev`. Libraries that enumerate HID devices must enumerate
again because the kernel can assign a different number. Lab exposes
standard container devices and the selected interfaces. Other guest
devices stay outside this directory. Use [files and mounts](files.md)
for application data.

## Launcher environment

| Variable | Use |
|---|---|
| `RSK_LAB_CONTROL` | Default socket for local control clients. An explicit `--control` path wins. |
| `XDG_RUNTIME_DIR` | Default CLI socket parent. The fallback is `/tmp`. Under it the path is `rs-key-UID/control`. |
| `XDG_CACHE_HOME` | Default builds directory is `rs-key-lab` under this root, normally `~/.cache`. Use `--cache` to choose a project directory. |
| `RSK_LAB_SOURCE` | Matching Nix flake source for a custom Linux build. |
| `RSK_LAB_IMAGE` | macOS launcher override for the Linux runtime. Use a local image or a pinned digest. |
| `RSK_LAB_BUILDER_IMAGE` | Matching macOS Docker builder for new feature or board combinations. |
| `TMPDIR` | Linux scratch directory for the image and VM files. Choose a private disk-backed location under memory pressure. |

The SDK starts the launcher as a subprocess. Activate the shell or set
`Session(launcher=...)` to an executable path. The SDK's temporary session
directory is under `/tmp`. Use `artifacts` for reports you want to keep.
