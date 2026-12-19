<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Where to run a command

Choose the environment containing **your program**. You can keep the
same environment while switching between emulators.

| Command | Your program runs in | Good first use |
|---|---|---|
| `shell` or no command | Interactive NixOS guest | Inspect the virtual key |
| `exec -- …` | The same guest, noninteractive | Run a small Python or shell client |
| `run IMAGE` | A Linux container in that guest | Bring your dependencies and test command |
| `with-key -- …` | Your Linux or macOS host | Run a test from an existing checkout |
| `device start` | The application is started separately on Linux or macOS | Test an interactive application |
| `device export --usbredir PATH` | Your own VM | Exercise enumeration during boot |

## Walk the paths

Run `rs-key-lab shell`. Now you are in the guest. Try

```sh
echo "$RSK_LAB_BACKEND"
ls -l "$RSK_LAB_HID"
exit
```

Expect `native` and a character device such as `/dev/hidraw1`. The
number can change. Back on the host, do the same check in one command.

```sh
rs-key-lab exec -- sh -c 'echo "$RSK_LAB_BACKEND"; ls -l "$RSK_LAB_HID"'
```

The single quotes leave expansion to the guest shell. The `--` separates
Lab's arguments from the command. The first `sh` is the guest program.
Your host shell's aliases, working directory and environment are absent.

## Bring more than one file

For a project with dependencies, [build a client image](project.md). An
existing image works too. To replace its command while preserving its
entrypoint, pass arguments after `--`.

```sh
rs-key-lab run my-tests -- pytest -q
```

This example assumes the image can start `pytest` directly. An image
with `ENTRYPOINT ["pytest"]` needs just `-- -q`. Print the effective
command locally with `docker image inspect my-tests` if arguments appear
twice. To run from a checkout, see [Linux](linux.md) or [macOS](macos.md).
