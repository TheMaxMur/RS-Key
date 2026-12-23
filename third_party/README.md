# third_party — code from elsewhere

Code that is not RS-Key's, kept in the tree so a checkout has what it needs. Seven
unrelated kinds live here:

- **Four external conformance suites** — `pico-fido-tests/`,
  `openpgp-card-tests/`, `ykman-tests/`, `python-fido2-tests/` — vendored so the firmware can be
  validated without checking out the upstream repos. They are **not** part of RS-Key's own test
  suite (`tests/`, `cargo test`) — they are the upstream ecosystems' own tests,
  kept runnable against this implementation. Everything below is about them.
- **Vendored crates carrying local forks** — `sequential-storage/` plus
  `sequential-storage.patch`, wired into `[patch.crates-io]` by the root,
  `fuzz/` and `tools/emu/` manifests. All three, or the emulator runs a
  different KV store from the firmware. The patch file's own header is the
  record of the map/item repairs and the const cache constructor used for static
  store initialization; `src/cache/mod.rs` changes no runtime cache behavior.
  `p384/` plus `p384.patch` specialize 32-bit P-384 field products with a
  constant-time CIOS product and symmetric square kernels; the same three
  workspaces resolve that fork.
  The patch records its origin, unchanged surfaces and host/ARM verification.
  `p256/` plus `p256.patch` remove repeated borrow-mask conversions from the
  32-bit field backend and inline its correction, retaining ctutils barriers.
  Field squaring specializes the upstream symmetric product for eight words
  with constant cross-term indices and unchanged reduction.
  All four workspaces, including the TUI, resolve this fork; the patch records
  its provenance.
  `crypto-bigint/` plus `crypto-bigint.patch` propagate the protected borrow
  across P-521's 17-word integers on 32-bit targets without intermediate masks.
  Other widths keep the upstream word loop. All four workspaces use this fork of 0.7.6; its security fixes and ctutils primitives are retained.
- **The image emulator** — `tools/emu` pins the picoem fork in
  [its Cargo manifest](../tools/emu/Cargo.toml). See the
  [emulator isolation report](../assurance/reports/trustzone-evidence.md#emulator-source-and-isolation-checks)
  for the ROM and isolation checks.
- **MC/DC tooling patches** — `mcdc-supercov-*.patch` and
  `mcdc-picoem-cps.patch` support coverage experiments. The
  [MC/DC reports](../assurance/reports/README.md) record the application order
  and the measurement scope.
- **Base16 palettes** — `base16/` contains seven MIT-licensed colour schemes
  from [Tinted Theming](https://github.com/tinted-theming/schemes/tree/6f92e2d42f1ecff784a7a7b2e1dc9da00a97b8b6/base16).
  Each file keeps its author and uses the `.yml` extension. See the
  [theme authoring guide](base16/README.md) for regeneration.
- **Generated font data** — `ibm-plex/`, the four-bit coverage tables the
  trusted display draws its text from, emitted by
  `scripts/generate_ui_fonts.py` from the Nix-pinned IBM Plex Sans/Mono files
  (`scripts/check.sh` re-runs the generator and fails when the committed copy
  drifted). Unlike the two above, this one **is compiled into the firmware** —
  the display flavor links it — under **OFL-1.1**, which `ibm-plex/LICENSE.txt`
  carries. OFL governs the font data, AGPL-3.0-only the rest of the image; the
  two coexist because neither is a derivative of the other.
- **Test vectors** — `acvp/`, NIST's ACVP-Server ML-DSA keyGen/sigGen/sigVer
  and ML-KEM-768 keyGen/encapsulation/decapsulation
  cases, filtered to what `crates/rsk-mldsa` can express and written one line of
  hex per case by `scripts/acvp_vectors.py`; and `wycheproof/`, C2SP
  Wycheproof's RSA PKCS#1 v1.5 decryption and signing cases and its ECDH and
  X25519 cases, plus AES-256-GCM, HMAC and HKDF cases, written the same way by
  `scripts/wycheproof_vectors.py`. Read
  only by host tests (`include_str!` under `#[cfg(test)]` or `rsk-rsa`'s
  dev-only `test-util`), never by the firmware. ACVP-Server keeps its terms in a
  README notice rather than a licence file, so `acvp/LICENSE` carries that
  notice intact, with the origin and what was changed; `wycheproof/LICENSE` is
  upstream's Apache-2.0, and each file's header says what was changed.
- **Parser seeds** — `corpus/`, the Google CTAP2, OpenSK and CanoKey inputs
  replayed by the existing fuzz targets. Its README records the revisions,
  byte-preserving archive changes and harness adapters; Apache-2.0 licenses
  are retained beside the JSON and inside the archives.

The suite directories carry their own licenses, distinct from the repository's own
AGPL-3.0-only. Note the split between each file's **per-file header** (the
operative license for that file) and the **bundled `LICENSE`** (the upstream
repo's top-level license file):

| Directory | Origin | License (per-file headers) | Bundled `LICENSE` |
|---|---|---|---|
| `pico-fido-tests/` | [polhenarejos/pico-fido](https://github.com/polhenarejos/pico-fido) `tests/` | **GPL-3.0-only** (headers read "GNU General Public License … version 3") | AGPL-3.0 (pico-fido's repo LICENSE) |
| `openpgp-card-tests/` | [polhenarejos/pico-openpgp](https://github.com/polhenarejos/pico-openpgp) `tests/`, derived from [Gnuk](https://www.fsij.org/gnuk/) (NIIBE Yutaka / g10 Code GmbH) | **GPL-3.0-or-later** (Gnuk headers: "either version 3 … or any later version") | AGPL-3.0 |
| `ykman-tests/` | [Yubico/yubikey-manager](https://github.com/Yubico/yubikey-manager) `tests/device/` with the `tests/` conftest, `util.py` and `files/` it imports | none, but `device/cli/test_otp.py` carries Yubico's BSD-2-Clause header | **BSD-2-Clause**, upstream's `COPYING` (Yubico AB) |
| `python-fido2-tests/` | [Yubico/python-fido2](https://github.com/Yubico/python-fido2) selected `tests/device/` with its parent fixtures | none | **BSD-2-Clause**, upstream's `COPYING` |

Vendored from upstream at:

| Directory | Upstream commit | Dated |
|---|---|---|
| `pico-fido-tests/` | `b1bacec29db76f6944f9db9ffb595934a89c5a41` | 2026-08-02 |
| `openpgp-card-tests/` | `1472b26574b2e74d371fe052c7e5f5e30cd2a997` | 2026-07-27 |
| `ykman-tests/` | `bc866e83129193f0c57f4fd2e14da8fbf05f3916` (tag `5.9.1`) | 2026-04-15 |
| `python-fido2-tests/` | `d1fd71182a7b677a34e15b8b221f272c9e72d77f` | 2026-10-03 |
| `acvp/` | `975de31eb83d87039ec88934fdc47d8c312b892d` (ACVP-Server `v1.1.0.43`) | 2026-08-12 |
| `wycheproof/` | `3fa63dd0344abb611f1fb1d77e119938603ea230` | 2026-09-02 |

Only the pytest part is taken — the docker scripts, build wrappers and C sources
that sit beside them upstream are not vendored. Record the commit when you
refresh, or the next refresh has nothing to diff against. `ykman-tests/` must
match the devshell's `yubikey-manager` release: its tests reach into ykman's
private internals, so a newer ykman under an older copy breaks them. Its PEM
fixtures are re-included past the tree-wide `*.pem` ignore in `.gitignore`.

`python-fido2-tests/` contains the device modules `client`, `credentials`,
`credman`, `credblob`, `info`, `largeblobs` and `prf`, with unmodified assertions
and fixtures. Its USB/IP guest run uses the flake's python-fido2; selection and
reconnect are supplied by `tests/third_party.py`, outside the vendored files.

These suites are **run-only** (pytest/pyscard) — they are never compiled or
linked into the firmware, and every upstream header is preserved verbatim, so
the GPL/AGPL split above does not interact with RS-Key's own AGPL-3.0-only
build.

Local modifications are minimal and marked in-place. **No assertion is ever
edited** — a disagreement about behaviour goes in `tests/third_party.py`'s
divergence list, where it stays visible and a strict xfail catches it being
fixed. What is repaired here is the other case: a test that raises in its own
Python before a byte reaches the device measures nothing, so listing it would
only record that it is broken.

| File | Change |
|---|---|
| `pico-fido-tests/conftest.py` | filters the relying-party's allowed algorithms to those the installed python-fido2 can actually verify (the firmware can lead with ML-DSA-44, which older fido2 libraries parse but cannot check) |
| `openpgp-card-tests/card_test_empty_card.py` | `test_key_attributes_1..3` save the default attribute before their GET DATA and the attribute they read before asserting on it, not after. With the assertion or the read a listed divergence (a card answering `6B00` to C1 alone, as a YubiKey 5.8.0 does) the save never ran, and `test_091_reset_attr`'s three tests then PUT `None` and raised `TypeError` before a byte reached the card |
| `pico-fido-tests/pico-fido/test_021_authenticate.py` | `test_option_up` / `test_option_uv` called `doGA(options=…)`; that helper is the WebAuthn-level one and takes no such argument, so both raised `TypeError`. They call `GA()` — the raw CTAP2 helper their neighbours use — with the credential named. Unreachable upstream, whose own getInfo omits `"up"` |

## Running them

The supported way is `tests/third_party.py`, which runs them **against RS-Key**
rather than against the device they were written for:

```sh
python tests/third_party.py fido       # the pico-fido suite
python tests/third_party.py openpgp    # the OpenPGP card suite
python tests/third_party.py python-fido2 # Yubico's FIDO device tests, USB/IP guest
```

It touches nothing in these directories at run time — the run is steered from
outside by a pytest plugin (the in-place repairs above are the separate, listed
exception). Four things it supplies that the suites cannot ask for themselves:

- **the power cycle.** RS-Key takes `authenticatorReset` only inside the CTAP 2.1
  §6.6 power-up window, which an operator reopens by unplugging. pico-fido has no
  such window and resets in fixtures, so on a board a human is the missing piece
  and against `tools/emu` one message on the card socket is. Without it, 61 of the
  suite's tests error in setup.
- **the divergence list.** Everything RS-Key deliberately does not do for these
  suites is named in `DIVERGENCES` with its reason, as `xfail(strict=True)` — so a
  divergence that gets fixed *fails* the run instead of quietly staying listed.
- **the inapplicable list.** Whole modules exercising a *vendor extension* RS-Key
  does not implement — Gnuk's admin-less mode, and clearing PW3 to the empty
  string — are removed at collection rather than xfailed, because an xfailed test
  still runs: those modules expect PW3 verification to fail, which on a card
  without admin-less mode is three wrong admin PINs, and the blocked counter takes
  every later module with it. This is upstream's own `skip_gnuk_only_tests`
  fixture, reinstated from outside after upstream deleted it.
- **the ordering.** `040_pcsc_extra` selects the PIV and Management applets and
  restores the OpenPGP selection on its last line — a line an xfailed test never
  reaches. It runs last, so a listed divergence cannot leave the next section
  talking to the wrong applet.

The two suites need different amounts of machine. `openpgp` reaches the card
through pyscard alone, so the emulator's card socket stands in for the reader —
no PC/SC, no USB, no root, and it runs wherever the emulator does. `fido` is
driven by python-fido2's own HID transport, which wants a real device: point it
at `tools/emu --usbip` attached to a Linux host, or at a board.

Running pytest directly still works, and is what the commands below do.

## Running them by hand

Flash the **no-touch test build** first (the suites cannot press the
button); if your board enforces secure boot, sign it
([docs/production.md](../docs/production.md)).

```sh
# FIDO suite (pytest + python-fido2):
nix develop -c python -m pytest third_party/pico-fido-tests/pico-fido -v

# OpenPGP card suite (pytest + pyscard) — DESTRUCTIVE: resets the card,
# exercises factory PINs/KDF setup. Run section by section:
nix develop -c python -m pytest third_party/openpgp-card-tests/020_kdffull -v
```

Read a suite's conftest before running it: parts are destructive
(authenticator resets, card terminate/activate cycles) and assume factory
default PINs.
