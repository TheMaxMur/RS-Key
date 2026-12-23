<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Run another device build

Keep the same installed `rsk-emu`. Select a different Native worker or
combined firmware ELF only when you need different device code.

[![Select a built-in image, a source build or an exact artifact](../images/emulator/builds.svg)](../images/emulator/builds.svg)

[![Firmware selection and available Cargo features in the profile editor](../images/emulator/features.png)](../images/emulator/features.png)

## Try a feature on both backends

Save this as `strict.toml`. In **New key → Device version & build** choose
the matching sources. **Check prerequisites** reports missing tools.
The feature list follows the selected revision. For example, on this
revision `fido-conformance` also enables `strict-up`. Inspect the
effective set before starting.

```toml
version = 1
[build]
features = ["strict-up"]
```

```sh
rsk-emu doctor --build --backend both --profile strict.toml
rsk-emu build --backend both --profile strict.toml --offline
rsk-emu cache list
rsk-emu start --backend native --profile strict.toml
rsk-emu stop
rsk-emu start --backend picoem --profile strict.toml
rsk-emu stop
```

Offline builds need local sources and cached Cargo dependencies.
Omit `--offline` only when you intend to fetch dependencies. A package
can include device sources and still need a compiler. Native needs
Cargo, Rust 1.90 or later, the host target and a linker. Picoem also needs
`thumbv8m.main-none-eabihf`, `flip-link`, `arm-none-eabi-objcopy`,
`arm-none-eabi-nm` and `picotool`. Choose one backend when starting.
If a two-backend build fails, check both results. A successful artifact
can stay cached.

Use **Load features from cache** in the profile editor to read the
options for a prepared revision. Use **Reset to defaults** to discard
manual feature changes. Validate the resulting profile before building.

## Pin the result

| Input | How to select it | What to keep |
| --- | --- | --- |
| Bundled board | `rsk-emu start` or add `--backend picoem` | Package and board identity |
| Tag, branch or commit | `rsk-emu build --revision REF`, then `rsk-emu start --revision REF` | Resolved commit and source hash. Mutable refs can move |
| Local checkout | `rsk-emu build --source ./RS-Key` | Exact `build_id`, especially for a modified checkout |
| Cached build | `rsk-emu cache info BUILD_ID` then `rsk-emu start --build-id BUILD_ID` | Matching target and cache directory |
| Supplied image | `rsk-emu start --backend picoem --image combined.elf` | Matching board and ROM plus ELF hash. Omit revision, custom USB and feature claims |

Replace the capitalized arguments. Only `build` can fetch a selected
revision. Combining a checkout and a revision requires that revision
to resolve to its HEAD. Building executes code from that source.
Use sources you trust. Older trees may lack the worker manifest or
protocol. Record the failure with the revision instead of silently
substituting current code.

**Build from source** fills the exact ID in the window. Check **Device &
build** or `status.build` for requested and effective features. Use
`--cache PATH` consistently. `cache clean BUILD_ID` previews removal.
Add `--apply` only after checking that saved keys and snapshots no longer
need the build. Active workers can hold leases. Stopped copies cannot
keep an arbitrary cache available.

[![Device and build shows the selected Native build ID, requested strict-up and active strict-up](../images/emulator/id.png)](../images/emulator/id.png)

This export uses the Native build from the example. Compare **Requested
features** with **Active features**. Use the copy button for the full ID.
The USB paths remain empty while the export has no consumer.

On interruption let the active tool exit, check free space, inspect the
cache entry and retry the same build. [Diagnose failures](troubleshooting.md)
before deleting anything.
