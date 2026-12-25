# Contributing

Patches welcome — protocol features, board support, host tooling, docs, test
coverage. This file is the short version of how changes land without friction.
If something here contradicts what you see in the tree, the tree wins; send a
fix for this file too.

One thing before anything else: **exploitable bugs go through
[private reporting](SECURITY.md), not a public issue or PR.**

## AI-assisted contributions

Using an AI agent (Claude Code, Cursor, Codex, …) to write a patch is fine —
several already have. Two expectations. **You own the diff:** you understand it
and can defend it in review; the agent is a tool (a `Co-Authored-By:` trailer is
welcome), you are the contributor. Run [the checks for your change](#the-gate),
bump `bcdDevice` if firmware behaviour changed, test where the change is
visible and keep the docs in sync.

Point your agent at [AGENTS.md](AGENTS.md) — the condensed rules plus the gotchas
agents reliably trip on (the `no_std` host-test split, the bcdDevice bump, keeping
`docs/protocol.md` in sync). Disclosing that a change was AI-assisted is welcome,
not required.

## Setup

```sh
nix develop
```

That is the whole setup: Rust stable with the `thumbv8m.main-none-eabihf`
target, picotool, Betterleaks, cargo-audit/deny, the Python stack for `cfbk` and
the device tests. Entering the shell also symlinks the repo's pre-commit hook
into `.git/hooks`. Commit inside the shell. The hook runs Betterleaks on every
staged diff. For [docs-only commits](#the-gate) it stops there. Otherwise it
also checks formatting, builds the firmware and runs Clippy. Both `check.sh`
and the CI docs job scan Git history with the same [.betterleaks.toml](.betterleaks.toml).
[.betterleaksignore](.betterleaksignore) lists individual false positives
from past commits. New changes to those files still get scanned.

After Clippy, `scripts/checks/impact.py` lists callers left unchanged when
a constant's value changes. This report is advisory and never blocks a commit.

No Nix? `rust-toolchain.toml` pins the toolchain, target and components for
rustup, and you're on your own for picotool, Betterleaks and the Python
dependencies. It works; it's just more moving parts to keep in sync.

## The gate

Inside `nix develop`, stage the whole change and check its scope with the
same script [CI](.github/workflows/ci.yml) uses.

```sh
git diff --cached --name-only --no-renames | ./scripts/ci/ci-scope.sh
```

**If `docs_only=true`**, skip `./scripts/check.sh` and run the three checks
from the CI `docs` job. [ci-scope.sh](scripts/ci/ci-scope.sh) covers `docs/`,
`assets/`, root-level `*.md` files, `book.toml` and `.github/workflows/pages.yml`.
Run the history scan after committing so it includes the new commit.

```sh
./scripts/docs.sh check
betterleaks git --config .betterleaks.toml --redact --no-banner
actionlint -no-color -oneline
```

**For every other commit**, including mixed changes or an unknown scope,
run `./scripts/check.sh`. It checks formatting, Clippy, host tests, the
FIPS profile, firmware and wipe images, dependencies and Git history.
The default host target is `aarch64-apple-darwin`. On x86-64 Linux run
`HOST_TARGET=x86_64-unknown-linux-gnu ./scripts/check.sh`.

**Before opening any PR**, run `./scripts/check-assurance.sh` once. This
checks the models, evidence, toolchain and release recipe. CI uses the
whole PR diff from the merge base. For edits to existing `docs/guides/*.md`
files alone, the docs job checks claims, reports and platform assumptions
when it builds the book. Additions, deletions, renames and all other PRs
also run the full assurance job. An unknown path selects every component. See
[Testing](docs/testing.md#mutation-and-negative-controls) for the PR mutation checks.

The standard firmware build is `bash scripts/build.sh` inside the
dev shell, or `nix build .#firmware`. Both produce a combined Secure/Non-secure
image with the partition table. TrustZone is mandatory: bare Cargo refuses to
build the authenticator outside the S/NS link stages. `check.sh` leaves a
combined no-touch test image. Rebuild with no test features before flashing;
the builder outputs are
`target/trustzone/combined.elf` and `combined.uf2`.

The full gate enters `nix develop .#tui` for TUI checks.

## Code

The firmware crates are `no_std`, no alloc. If a change needs a heap, the
change is wrong.

Clippy runs with `-D warnings` on both profiles. Don't silence a lint without
saying why on the `#[allow]` line — and silence it at the smallest scope that
works. The policy itself lives once, in `[workspace.lints]` of the root
`Cargo.toml`; a new crate opts in with `[lints] workspace = true`.

`unsafe` is the expensive keyword. The workspace denies it everywhere but the
three crates that need it — `firmware`, `cfbk-wipe` and `cfbk-rsa` — and each
of their sites is documented in [docs/unsafe.md](docs/unsafe.md); a new
`unsafe` site needs an entry there explaining why safe Rust can't do the job,
and a new `unsafe` block or `unsafe impl` a `// SAFETY:` comment, which clippy
refuses to build without. PRs that add undocumented `unsafe` don't get merged,
full stop.

Key-grade bytes live in `cfbk_secret::Secret` (or under a `WipeGuard` when the
buffer outlives the scope), which wipes on every exit, a `?` included; the root
`clippy.toml` refuses a bare `Zeroize::zeroize` or a `Zeroizing` in every crate.
A wipe written by hand at the end of a function is the bug that type exists to
remove. The rest follows from what the type can and cannot see:

- A function that produces key-grade bytes hands them out in a `Secret`, or
  writes them into the caller's `&mut Secret<[u8; N]>`, so a caller that brings
  a bare array does not compile.
- A move is a `memcpy` whose source is not wiped: build a secret in place
  (`Secret::zeroed()`, then `expose_mut()`) and hand it on by reference.
  `drop(secret)` is such a move; `.wipe()` wipes in place.
- A wipe no `Secret` can make — state that outlives a command (a struct field,
  a static), a key type's own `Drop` — stays bare at its wipe point under
  `#[expect(clippy::disallowed_methods, reason = "…")]` naming that point, and
  rustc holds the list both ways: a new bare wipe fails clippy, and so does an
  `#[expect]` whose wipe is gone.
- A hand-written wipe of a whole value — a type's `Drop`, a long-lived value's
  `scrub`, a session's reset — names every field and variant of it:
  `let Self { … } = self;` lists each field (`_` for one that holds no secret,
  wipes itself or is cleared by a helper the wipe calls), and a `match` over the
  variants has no `_` arm. A field or variant added later then does not compile
  until someone decides how it is wiped, and a deleted wipe of a bound field leaves
  its binding unused, which clippy refuses. A wipe of named buffers (a response or
  chaining buffer, a challenge) covers those, not the struct around them.

Resets are held the same way: `clippy.toml` refuses `SCB::sys_reset`,
`rom_data::reset_to_usb_boot`, `reboot`, `reboot_ns` and
`Watchdog::trigger_reset`, because a reset that skips `Worker::reboot` skips its
scrub of the RAM secrets. The secure reboot and `cfbk-wipe` (a RAM-only image with
no secret to lose) keep their calls under an `#[expect]`.

Host bytes cannot panic a parser: under `panic-halt` a panic is a board that
answers nothing until it is unplugged. A module that reads what a host sent —
the CTAPHID and CCID transports, the APDU, TLV and CBOR parsers, the record
codecs, each applet crate and each CTAP command handler — denies
`clippy::indexing_slicing`, `unwrap_used`, `expect_used`, `panic` and
`cast_possible_truncation` at its top; an applet crate does it on its root, so
the whole crate. An access there is checked — `get`, `first_chunk`, a fixed-size
array, `try_from` — and fails to the status word or CTAP error its path already
answers, never to a silent default. The test modules keep their fixtures'
indexing under an `#[allow]` with a reason. An exemption is an
`#[expect(…, reason = …)]` on the smallest item, where the truncation is the
behaviour kept or a checked form costs a proof; a byte picked out of
`to_le_bytes()` is not one, because it hides the narrowing from the lint.

Every file starts with the SPDX header:

```rust
// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors
```

Comments explain constraints, not mechanics — the reader can see *what* the
line does. Keep them short: three lines is the ceiling, and if a comment needs
more, the code or the design is the thing to fix. Flash-layout decisions,
spec-section references (`// CTAP 2.1 §6.5.5.7`), power-cut ordering, those are
worth words.

New dependencies are a conversation, not a default. cargo-deny enforces
licenses and advisories mechanically, but the real bar is: does this belong
in an authenticator's trust base? Say in the PR what the crate buys us.

For the Python side (`tools/cfbk`): match the neighbouring modules — argparse
subcommand groups via `register(sub)`, `die()` for errors, 4-space indents,
dependencies provided by the flake (don't reach for pip).

## Firmware changes bump bcdDevice

Any change to device behavior bumps `config.device_release` in
`firmware/src/main.rs` by one (hex). It's the build counter: `cfbk inventory
list` reports it, fleet records key on it, and "which build is this key
actually running" stops being archaeology. Host-only changes (CLI, docs, CI)
don't bump it — but a user-facing change to `tools/cfbk` (the Python CLI) or
`tools/tui` (the Rust TUI) **does** bump that package's own version
(`tools/cfbk/__init__.py`'s `__version__` / `tools/tui/Cargo.toml`'s `version`):
`pipx` / `pip` / a published `uvx` install key off it, so an unbumped tool change
leaves those users on a stale build — e.g. an old `cfbk led` silently mis-parsing
a new device's config block. (For local dev, run current source with `uv run
--project tools cfbk …` or `nix develop` → `cfbk`; `uvx --from tools/` caches the
built env regardless of version — `uv cache clean` busts it.)

Don't confuse it with the **anti-rollback epoch** — a separate, much coarser
number that is *not* in `main.rs`. The epoch is a `picotool seal --rollback N`
argument applied when you flash, and it advances only for a release a
downgrade would reopen (a fixed exploitable bug), never per change: the OTP
thermometer has 48 steps for the board's life. So a PR doesn't "bump" it —
at most it flags that the next release should. See
[docs/production.md](docs/production.md#stage-3--anti-rollback-optional),
stage 3.

## Tests

- **Host**: `cargo test` across the workspace crates — part of the gate, runs
  everywhere, no hardware.
- **On-device**: `tests/*.py`. Most of them need no board — the emulator
  (`tools/emu`) runs the same applet crates on a socket, and one command sweeps
  every suite that does not need real USB:

  ```sh
  nix develop -c ./scripts/testing/emu-suites.sh
  ```

  CI runs this suite for PRs that affect the emulator. Against a board, flash
  the **no-touch test build** first (otherwise every makeCredential waits for
  a finger that never comes). See [docs/testing.md](docs/testing.md) and
  `tools/emu/README.md`.
- **Fuzzing**: every external-facing parser has a target —
  `nix develop .#fuzz -c cargo fuzz run <target>`. New parser, new target;
  a fuzz target that found nothing is still evidence.

A protocol-visible change should come with a test at the level where it's
visible: a host test if the logic is host-testable, a `tests/` script if only
the real USB stack exercises it.

## Docs

The prose docs live in `docs/` (plain Markdown) and are also published as an
mdBook site — `docs/SUMMARY.md` is the nav, `book.toml` is the config. Diagrams
are Mermaid code blocks. Preview and check them from the dev shell:

```sh
./scripts/docs.sh serve     # live preview at localhost:3000
./scripts/docs.sh check     # build + offline broken-link check (run before a docs PR)
```

Keep the README short — it's the entry point; put detail in `docs/` and link to
it. The site deploys on push to `main` via `.github/workflows/pages.yml`.

## Commits and PRs

Commit subjects use the zone prefix you see in `git log` — `fido:`, `piv:`,
`cfbk:` (host CLI), `docs:`, a crate or area name for anything else
(`fido,piv:` when one change genuinely spans two). History reads as a
changelog; keep it that way. Signed commits are appreciated but not required.

Small PRs merge fast. One topic per PR; refactors separate from behavior
changes; the PR template's checklist is short on purpose — if a box doesn't
apply, delete it rather than ticking it on faith.

If a change touches the protocol surface or persistent flash layout, expect
questions about upgrade behavior: what happens to a device that already has
data written by the previous build? "It keeps working" needs to be true and
ideally demonstrated.

## License

AGPL-3.0-only, same as upstream pico-keys. By contributing you agree your
work is licensed under it. Keep the SPDX headers, don't vendor incompatible
code, and if a file derives from someone else's work, say so where the file
says it.
