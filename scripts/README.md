<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Repository scripts

Run the commands below from the repository root inside `nix develop`.

| Command | Purpose |
|---|---|
| `./scripts/build.sh` | Build the combined TrustZone firmware |
| `nix develop .#web -c ./scripts/build-web.sh` | Build the [browser emulator](../docs/emulator/web.md) into `target/web` |
| `./scripts/check.sh` | Run the main quality gate |
| `./scripts/check-assurance.sh` | Check models, registries and supporting evidence |
| `./scripts/docs.sh check` | Build the book and check internal links |
| `./scripts/reproduce.sh --list` | List the local verification phases |

## Where to make changes

| Directory | Contents |
|---|---|
| [checks](checks/) | Checks called by the gates and their shared Python modules |
| [tests](tests/) | Tests for the scripts, including gate failure cases |
| [ci](ci/) | Job selection, build settings and shared shell functions |
| [testing](testing/) | Emulator and USB suites, Kani, Miri and coverage runners |
| [formal](formal/) | Trace processing, model exports and token refinement |
| [fuzz](fuzz/) | Corpus management, runners and coverage |
| [mutants](mutants/) | Mutation testing and the accepted survivor list |
| [generators](generators/) | Font and test vector generators |
| [metrics](metrics/) | Complexity and coverage measurements |
| [hooks](hooks/) | Git hooks |
| [pages](pages/) | Documentation site build |

To run a single check with its tests, use the same file names in both directories.

```sh
python scripts/checks/roster_gate.py
python -m pytest scripts/tests/test_roster_gate.py
```

Emulator utilities live in [tools/emu/scripts](../tools/emu/scripts/) alongside
[their tests](../tools/emu/tests/). The [compatibility suite](../tests/compat/)
exercises RS-Key through the public Lab interface.
