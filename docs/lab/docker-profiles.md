<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Prepare and restore a key with Docker

You can start several tests with the same configured key using Docker
alone. This exercise uses the standard button and a disposable FIDO PIN.
Only the preparation container receives the input file. A later client
checks whether the key has a PIN configured.

Start with [the PIN profile](profiles.md#start-with-a-pin). Save
`pin.toml` and `pin_status.py` in your working directory and the private
input file at `~/.lab/secrets.toml`. Use the same Lab image for both
commands. Check it with [version and doctor](install.md#docker-alone).

These shell examples use Bash or Zsh and Unix permissions. From
Windows, check that the runtime sees a private secrets file. If a
shared drive exposes group or other permissions, use a Linux filesystem
with owner-only access, for example inside a Docker-integrated WSL 2
distribution. Lab rejects broadly readable input files.

## Prepare once

Create a private output directory on the host. Mount just the files
the command consumes. Run the container with your numeric user and
group so it can read the restricted file and write the snapshot.

```sh
mkdir -m 700 ~/.lab/docker-keys
docker run --rm --network none \
  --user "$(id -u):$(id -g)" \
  -v "$PWD/pin.toml:/profile.toml:ro" \
  -v "$HOME/.lab/secrets.toml:/inputs.toml:ro" \
  -v "$HOME/.lab/docker-keys:/keys" \
  ghcr.io/themaxmur/rs-key-lab \
  --backend both --profile /profile.toml --secrets /inputs.toml prepare /keys/pair
```

Wait for the command to finish. Check for
`~/.lab/docker-keys/pair/manifest.json`. The parent is writable during
preparation. Keep the whole directory together, including its hidden
marker and the emulator state. Use a new destination for a new profile.

## Use a read-only snapshot

The next invocation receives only the prepared directory. Your shell
passes the short Python source as an argument. Neither the profile nor
its input file is mounted.

```sh
docker run --rm --network none \
  --user "$(id -u):$(id -g)" \
  -v "$HOME/.lab/docker-keys/pair:/pair:ro" \
  ghcr.io/themaxmur/rs-key-lab \
  --backend both --restore /pair exec -- python3 -c "$(cat pin_status.py)"
```

Expect `True` from native and `True` from picoem. Each backend gets a
temporary copy of its own starting state. Repeat the command to start
fresh. For a control run omit the snapshot mount and `--restore /pair`.
Expect `False` from both clean keys.

## Adapt it to a client image

Add the test archive mount from [the Docker guide](docker.md#start-lab)
and replace `exec -- …` with `run --docker-archive /tests.tar`. If the
application needs Client PIN input at runtime, supply a separate test
input through your application's own interface. The prepared key can
verify a value. Its snapshot is private and does not provide that value
to the client.

For builds beyond the bundled button image, also mount the matching
[build cache](builds.md). See [prepared state](prepare.md) for what
changes across runs.
