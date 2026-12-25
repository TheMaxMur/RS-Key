<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Run another device build

Keep the installed `cfbk-emu`. Changing a PIN, the LED or the set of
USB interfaces uses the [profile](profiles.md) at creation. Changing
a Cargo feature or testing a different revision can require new device
code. Native runs a host worker. Picoem boots a combined firmware ELF.

[![Build from bundled sources, a checkout or a Git revision. At launch select a bundled build, cached artifact or external Picoem ELF](../images/emulator/builds.svg)](../images/emulator/builds.svg)

**Build** prepares the device code and puts it in the cache. **Start**
opens an existing build. A working default key needs no compiler.
If you are building the desktop application itself, use
[Build from source](install/source.md).

## Try a feature on both backends

The `strict-up` feature requires presence even on an assertion where
the client asked to skip it. A browser's preliminary credential check
can now prompt for a touch. Keep manual confirmation on when comparing
the two builds.

Save this as `strict.toml`. The same profile works for
both engines.

```toml
version = 1

[build]
features = ["strict-up"]
```

### In the desktop

1. Open **New key → Create profile → Firmware**. Leave **cfb-Key revision**
   empty for the bundled sources. Expand [**Cargo features**](../images/emulator/features.png).
2. Under **Verification**, select **strict-up**. The **Review** line
   should list `strict-up`. Save the profile as `strict.toml`.
3. In **New key**, select the backend and expand **Device version & build**.
   Choose **Check prerequisites**, then **Build from source**.
   A successful build fills **Build ID**. Start the key and check
   **Device & build**.

[![The Firmware tab with strict-up checked under Verification and strict-up named in Review](../images/emulator/strict-up.png)](../images/emulator/strict-up.png)

If you already selected a profile, use **Edit a copy** to change its
features. Without a profile the feature picker appears directly in
**Device version & build**. Use **Reset to defaults** to clear manual
feature choices.

[![Device version and build with the revision, local source, build ID and offline build controls visible](../images/emulator/source-form.png)](../images/emulator/source-form.png)

With a profile selected, **Device version & build** points you back to
**Edit a copy**. You can still choose the source and check prerequisites here.

### In a terminal

Start in the directory containing the profile. Use just `native` or
`picoem` instead of `both` if you only need one.

```sh
cfbk-emu doctor --build --backend both --profile strict.toml
```

On a Mac with a fresh cache, the relevant lines read as follows.

```text
native  run false  build true  sources "builtin"
picoem  run false  build true  sources "builtin"
```

**Build true** means the build prerequisites passed. **Run false**
here came with `offline build not found`. The requested feature had
no cached artifact yet. Other causes include a missing USB client.
Read the issue under each backend.

```sh
cfbk-emu build --backend both --profile strict.toml
cfbk-emu cache list
```

Only build sources you trust. Cargo build scripts and Native workers
run with your permissions. To prevent downloads, add `--offline` to
**both** the doctor and build commands. Offline doctor checks that
Cargo can resolve dependencies locally. On a prepared machine these
commands work without a network connection.

```sh
cfbk-emu doctor --build --backend both --profile strict.toml --offline
cfbk-emu build --backend both --profile strict.toml --offline
```

The two results have different `build_id` values. Check both even if
the command failed. One artifact can remain cached when the other
build fails.

### Check the selected build

Start one key at a time. These commands use an unattached USB export
so you can inspect the selected build without a host USB driver.

```sh
cfbk-emu start --name trial --backend native --profile strict.toml --export-only
cfbk-emu status trial
cfbk-emu stop trial
```

```sh
cfbk-emu start --name trial --backend picoem --profile strict.toml --export-only
cfbk-emu status trial
cfbk-emu stop trial
```

Before stopping, open the key in the desktop to see the same metadata.
For a browser test, omit `--export-only` and [attach locally](connections.md).

[![Device and build shows the Native build ID and strict-up under both Requested features and Active features](../images/emulator/id.png)](../images/emulator/id.png)

| In **Device & build** | In `status.build` | Check |
| --- | --- | --- |
| Requested features | `features` | `["strict-up"]` for this profile |
| Active features | `enabled` | Includes dependencies. Here it also reads `["strict-up"]` |
| Build ID | `build_id` | Matches the cache entry for this backend and target |
| SHA-256 | `sha256` | Digest of the worker or ELF |
| cfb-Key revision | `revision` | The resolved source revision, which may differ from the requested branch name |

Click a value to copy its full text. The missing local reader and HID
paths in this screenshot are expected for an unattached export.

## Pin the result

Choose the input that matches what you want to repeat. Replace
`REF` and `BUILD_ID` with your revision or the full 64-digit hex ID.

| Input | How to select it | What to keep |
| --- | --- | --- |
| Bundled device | `cfbk-emu start` or `cfbk-emu start --backend picoem` | Package and board |
| Git tag, branch or commit | `cfbk-emu build --revision REF`, then `cfbk-emu start --revision REF` | Resolved revision and source hash. Branches can move |
| Local checkout | `cfbk-emu build --source ./cfb-Key` | Build ID and source hash, especially when the checkout has local edits |
| Cached build | `cfbk-emu cache info BUILD_ID`, then `cfbk-emu start --build-id BUILD_ID` | Matching backend, host target and cache |
| Supplied ELF | `cfbk-emu start --backend picoem --image combined.elf` | Matching board, ROM and image hash. Omit revision, custom USB settings and feature claims |

The commands use Native by default. For a cached Picoem ID, include
`--backend picoem`. A build ID selects the device code. To initialize
app settings too, include the compatible profile. The launcher checks
that the selected board, backend, target and features agree.

A build ID points to a local artifact. Copying that string to a
different machine does not install the artifact. For CI, keep the
source revision, profile and toolchain details so the runner can
rebuild for its target.

## Read the selection before building

In **Device profile → Firmware**, try selecting `pqc-long-attestation`
on a revision that offers it. The editor counts one explicit selection.
The grey tick beside `pqc-attestation` shows the dependency.

[![One explicit selection pulls in pqc-attestation, marked Required by another selection](../images/emulator/dependent.png)](../images/emulator/dependent.png)

Clear the feature that requires the dependency to remove the grey
tick. Another example is `fido-conformance`, which also enables
`strict-up` on the revision tested here. Run
`cfbk-emu doctor --build --json --profile strict.toml` to inspect
`backends.native.available_features` and the Picoem equivalent.

Changing **cfb-Key revision** changes the available choices. Use **Load
features from cache** in the profile editor for a prepared revision.
Only an explicit build can fetch a revision. Until the editor has the
source metadata it cannot check a typed feature name against that tree.

[![The Firmware tab with v0.5.0 entered and a feature awaiting a compatibility check](../images/emulator/revision.png)](../images/emulator/revision.png)

### Resolve a revision conflict

Save this as `old.toml` to try the conflict without fetching anything.

```toml
version = 1

[build]
revision = "v0.5.0"
```

```sh
cfbk-emu build --revision develop --profile old.toml --offline
```

[![The launcher reports conflicting build.revision and --revision before starting a build](../images/emulator/revision-conflict.png)](../images/emulator/revision-conflict.png)

Remove one revision selector or make them agree. If the launcher says
`choose one feature source`, remove either `--features` or the profile's
`features` line. Clearing the cache cannot fix either disagreement.

### Check an older checkout

Point `--source` at a trusted checkout of the exact tag. If you also
request a revision, it must resolve to that checkout's HEAD.

```sh
cfbk-emu build --source ../old --profile old.toml --offline
```

The local `v0.5.0` checkout failed at source packaging on both backends.
The launcher reported `could not package the cfb-Key worker and firmware
sources in the local cache`. That tree predates the current worker
layout. No compiler ran. For Picoem, an existing compatible combined
ELF can still be useful. Native requires the worker sources and the
protocol expected by the launcher.

## Diagnose a failed build

| Symptom | First check |
| --- | --- |
| Native tool missing | Cargo, Rust 1.90 or later, the host target and a linker. Check [the host toolchain](install/source.md) |
| Picoem tool missing | Also check `thumbv8m.main-none-eabihf`, `flip-link`, `arm-none-eabi-objcopy`, `arm-none-eabi-nm` and `picotool` |
| Offline dependency failure | Check the selected source and Cargo cache. Bundled device sources can still require downloaded dependencies |
| More than one match | Compare `cache list` entries. Select the intended artifact with `--build-id` |
| Interrupted build or full disk | Let the active build exit, check free space in the cache and temporary directory, then retry with the same inputs |
| A copied or damaged entry fails validation | Check the ID and artifact digest. Rebuild from the recorded sources in a fresh cache before replacing anything |

Use the same `--cache PATH` on build, inspection and startup if you
override the cache location. Run `cfbk-emu cache clean BUILD_ID` to
preview removal. An unused build shows `would-remove`. A running
worker, a saved device or a named snapshot can keep it `in-use`.
Even a stopped saved key held its build in our test. Add `--apply`
only after checking the preview. Keep any external stores in mind
before deleting the build they need.
